package adminmcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
)

// Background jobs (ADR 0033, point 9). The long tools answer at once with a
// job ID; the work runs in a goroutine and the outcome is stored in the
// table admin_jobs, so it survives a client time-out and a restart of wsm.

const (
	// maxJobWait is the longest wait_seconds of job_status. It stays well
	// under the time-outs MCP clients usually have.
	maxJobWait = 50
	// jobsListDefault and jobsListMax bound jobs_list.
	jobsListDefault = 20
	jobsListMax     = 100
	// jobRetention is how long finished jobs are kept.
	jobRetention = 7 * 24 * time.Hour
	// maxJobDetail bounds what the end event of a job says of the result.
	maxJobDetail = 200
)

var jobIDPattern = regexp.MustCompile(`^job_[a-z0-9]{12}$`)

// jobState is the shared state of the runner: the lock that makes the
// duplicate check and the insert one step, the jobs in flight, and the
// channels that tell a waiting job_status that a job is done.
type jobState struct {
	mu   sync.Mutex
	done map[string]chan struct{}
	wg   sync.WaitGroup
}

// prepared is the work of a long tool, after its arguments were validated.
type prepared func(ctx context.Context) (any, error)

// jobContext is the context the work of a job runs on: apart from the
// request, so a client that goes away does not stop it.
func (s *Server) jobContext() context.Context {
	if s.JobContext != nil {
		return s.JobContext
	}
	return context.Background()
}

// canonicalArgs returns raw as compact JSON with sorted keys, so two calls
// with the same arguments compare equal. Missing arguments count as {}.
func canonicalArgs(raw json.RawMessage) (string, error) {
	var v any
	if len(raw) == 0 {
		v = map[string]any{}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return "", err
	}
	if v == nil {
		v = map[string]any{}
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// jobAnswer is what a long tool returns at once.
type jobAnswer struct {
	Job          string `json:"job"`
	State        string `json:"state"`
	Tool         string `json:"tool"`
	Deduplicated bool   `json:"already_running,omitempty"`
	Next         string `json:"next"`
}

// startJob stores a job for work and runs it in the background. When a job
// of the same tool and arguments is running, it returns that one.
func (s *Server) startJob(ctx context.Context, toolName, tokenName string, requestEvent <-chan struct{}, raw json.RawMessage, work prepared) (jobAnswer, error) {
	args, err := canonicalArgs(raw)
	if err != nil {
		return jobAnswer{}, argErr("%v", err)
	}
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	if j, err := s.Store.RunningAdminJob(ctx, toolName, args); err == nil {
		return answerFor(j, true), nil
	} else if !errors.Is(err, db.ErrNotFound) {
		return jobAnswer{}, fmt.Errorf("look for a running job: %w", err)
	}
	if _, err := s.Store.PruneAdminJobs(ctx, jobRetention); err != nil {
		s.logf("admin mcp: prune jobs: %v", err)
	}
	j, err := s.Store.CreateAdminJob(ctx, toolName, args, tokenName)
	if err != nil {
		return jobAnswer{}, fmt.Errorf("store job: %w", err)
	}
	if s.jobs.done == nil {
		s.jobs.done = map[string]chan struct{}{}
	}
	finished := make(chan struct{})
	s.jobs.done[j.ID] = finished
	s.jobs.wg.Add(1)
	go s.runJob(j, work, requestEvent, finished)
	return answerFor(j, false), nil
}

func answerFor(j db.AdminJob, dup bool) jobAnswer {
	return jobAnswer{Job: j.ID, State: j.State, Tool: j.Tool, Deduplicated: dup,
		Next: "call job_status with this job (wait_seconds up to 50) for the result"}
}

// runJob does the work of j, then records how it went: first the audit
// event, then the row.
func (s *Server) runJob(j db.AdminJob, work prepared, requestEvent <-chan struct{}, finished chan struct{}) {
	defer s.jobs.wg.Done()
	defer func() {
		s.jobs.mu.Lock()
		delete(s.jobs.done, j.ID)
		s.jobs.mu.Unlock()
		close(finished)
	}()

	base := s.jobContext()
	ctx, cancel := context.WithTimeout(base, maxToolRun)
	defer cancel()

	out, err := runWork(ctx, work)
	if base.Err() != nil {
		// wsm is going down: the row stays running and the next start marks
		// it interrupted.
		s.logf("admin mcp: job %s (%s) was cut off by the shutdown", j.ID, j.Tool)
		return
	}

	state, resultJSON, errMsg, detail := db.AdminJobSucceeded, "", "", ""
	if err == nil {
		b, merr := json.Marshal(out)
		if merr != nil {
			err = fmt.Errorf("encode result: %w", merr)
		} else {
			resultJSON = string(b)
			detail = "succeeded: " + shortenTo(resultJSON, maxJobDetail)
		}
	}
	if err != nil {
		state, resultJSON = db.AdminJobFailed, ""
		errMsg = shorten(err.Error())
		detail = "failed: " + errMsg
		s.logf("admin mcp: job %s (%s): %v", j.ID, j.Tool, err)
	}

	// The event of the request that started the job goes first.
	if requestEvent != nil {
		select {
		case <-requestEvent:
		case <-time.After(time.Minute):
		}
	}
	// The audit event first, then the row: nobody sees a finished job that
	// the audit log does not know of.
	ev := audit.Event{Actor: actorPrefix + j.TokenName, Tool: j.Tool, Result: audit.ResultOK,
		Detail: "job " + j.ID + ": " + detail}
	if state == db.AdminJobFailed {
		ev.Result = audit.ResultError
	}
	ev.Args, _ = json.Marshal(map[string]string{"job": j.ID})
	// The server may be shutting down; the event must still be stored.
	if _, aerr := s.Audit.Append(context.WithoutCancel(ctx), ev); aerr != nil {
		s.logf("admin mcp: audit append for job %s failed: %v", j.ID, aerr)
	}
	if ferr := s.Store.FinishAdminJob(context.WithoutCancel(ctx), j.ID, state, resultJSON, errMsg); ferr != nil {
		s.logf("admin mcp: finish job %s: %v", j.ID, ferr)
	}
}

// runWork runs work and turns a panic into an error, so a bug in one job
// does not take wsm down.
func runWork(ctx context.Context, work prepared) (out any, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("internal error: %v", r)
		}
	}()
	return work(ctx)
}

// shortenTo is shorten with a limit of n bytes.
func shortenTo(s string, n int) string {
	if len(s) > n {
		s = s[:n] + "..."
	}
	return shorten(s)
}

// Recover is for the start of the admin MCP. Jobs that were running when
// wsm stopped cannot be continued: it marks them interrupted, with an audit
// event each, and deletes old finished jobs.
func (s *Server) Recover(ctx context.Context) error {
	jobs, err := s.Store.InterruptRunningAdminJobs(ctx)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		ev := audit.Event{Actor: actorPrefix + j.TokenName, Tool: j.Tool, Result: audit.ResultError,
			Detail: "job " + j.ID + ": interrupted: " + j.Error}
		ev.Args, _ = json.Marshal(map[string]string{"job": j.ID})
		if _, err := s.Audit.Append(ctx, ev); err != nil {
			return fmt.Errorf("audit interrupted job %s: %w", j.ID, err)
		}
	}
	if n, err := s.Store.PruneAdminJobs(ctx, jobRetention); err != nil {
		return err
	} else if n > 0 {
		s.logf("admin mcp: deleted %d finished jobs older than %s", n, jobRetention)
	}
	return nil
}

// WaitJobs waits until no job is running or ctx is done. It returns false
// when jobs are still running.
func (s *Server) WaitJobs(ctx context.Context) bool {
	idle := make(chan struct{})
	go func() { s.jobs.wg.Wait(); close(idle) }()
	select {
	case <-idle:
		return true
	case <-ctx.Done():
		return false
	}
}

// jobView is a job as job_status and jobs_list show it.
type jobView struct {
	Job        string          `json:"job"`
	Tool       string          `json:"tool"`
	State      string          `json:"state"`
	CreatedAt  string          `json:"created_at"`
	FinishedAt string          `json:"finished_at,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
}

func viewOf(j db.AdminJob, withResult bool) jobView {
	v := jobView{Job: j.ID, Tool: j.Tool, State: j.State, CreatedAt: j.CreatedAt.UTC().Format(time.RFC3339), Error: j.Error}
	if j.FinishedAt != nil {
		v.FinishedAt = j.FinishedAt.UTC().Format(time.RFC3339)
	}
	if withResult && j.ResultJSON != "" {
		v.Result = json.RawMessage(j.ResultJSON)
	}
	return v
}

// jobStatus is the tool job_status.
func (s *Server) jobStatus(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Job         string `json:"job"`
		WaitSeconds int    `json:"wait_seconds"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if !jobIDPattern.MatchString(a.Job) {
		return nil, argErr("job must be a job ID, as a long tool returned it")
	}
	if a.WaitSeconds < 0 || a.WaitSeconds > maxJobWait {
		return nil, argErr("wait_seconds must be 0 to %d", maxJobWait)
	}
	j, err := s.Store.AdminJob(ctx, a.Job)
	if errors.Is(err, db.ErrNotFound) {
		return nil, argErr("no such job")
	}
	if err != nil {
		return nil, err
	}
	if j.State == db.AdminJobRunning && a.WaitSeconds > 0 {
		s.jobs.mu.Lock()
		ch := s.jobs.done[j.ID]
		s.jobs.mu.Unlock()
		if ch != nil {
			timer := time.NewTimer(time.Duration(a.WaitSeconds) * time.Second)
			defer timer.Stop()
			select {
			case <-ch:
			case <-timer.C:
			case <-ctx.Done():
			}
		}
		if j, err = s.Store.AdminJob(ctx, a.Job); err != nil {
			return nil, err
		}
	}
	return viewOf(j, true), nil
}

// jobsList is the tool jobs_list.
func (s *Server) jobsList(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Limit int `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Limit == 0 {
		a.Limit = jobsListDefault
	}
	if a.Limit < 1 || a.Limit > jobsListMax {
		return nil, argErr("limit must be 1 to %d", jobsListMax)
	}
	js, err := s.Store.AdminJobs(ctx, a.Limit)
	if err != nil {
		return nil, err
	}
	views := make([]jobView, 0, len(js))
	for _, j := range js {
		views = append(views, viewOf(j, false))
	}
	return map[string]any{"jobs": views}, nil
}
