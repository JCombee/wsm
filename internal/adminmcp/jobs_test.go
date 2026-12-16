package adminmcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/audit"
	"github.com/JCombee/wsm/internal/db"
)

// gate makes the long tools of the fake backend wait until release is
// called, so a test decides when a job ends.
func (e *testEnv) gate() (release func()) {
	e.t.Helper()
	g := make(chan struct{})
	e.backend.mu.Lock()
	e.backend.gate = g
	e.backend.mu.Unlock()
	var once = make(chan struct{}, 1)
	once <- struct{}{}
	return func() {
		select {
		case <-once:
			close(g)
		default:
		}
	}
}

type jobReply struct {
	Job          string          `json:"job"`
	State        string          `json:"state"`
	Tool         string          `json:"tool"`
	Deduplicated bool            `json:"already_running"`
	Result       json.RawMessage `json:"result"`
	Error        string          `json:"error"`
}

func (e *testEnv) startJob(tool, args string) jobReply {
	e.t.Helper()
	r := e.call(tool, args)
	if r.IsError {
		e.t.Fatalf("%s: %s", tool, r.text())
	}
	var j jobReply
	if err := json.Unmarshal([]byte(r.text()), &j); err != nil || !strings.HasPrefix(j.Job, "job_") {
		e.t.Fatalf("%s: not a job answer: %q (%v)", tool, r.text(), err)
	}
	return j
}

func (e *testEnv) jobStatus(job string, wait int) (jobReply, toolResult) {
	e.t.Helper()
	r := e.call("job_status", `{"job":"`+job+`","wait_seconds":`+itoa(wait)+`}`)
	var j jobReply
	if !r.IsError {
		if err := json.Unmarshal([]byte(r.text()), &j); err != nil {
			e.t.Fatalf("job_status: %q (%v)", r.text(), err)
		}
	}
	return j, r
}

func itoa(n int) string { return sprintf("%d", n) }

// finished waits for the job and returns its final state.
func (e *testEnv) finished(job string) jobReply {
	e.t.Helper()
	for i := 0; i < 3; i++ {
		if j, _ := e.jobStatus(job, 50); j.State != db.AdminJobRunning {
			return j
		}
	}
	e.t.Fatalf("job %s still running", job)
	return jobReply{}
}

func TestJobResultViaStatus(t *testing.T) {
	e := newTestEnv(t)
	seq := e.lastSeq()
	j := e.startJob("controlroom_build", `{}`)
	if j.State != "running" || j.Tool != "controlroom_build" {
		t.Fatalf("answer %+v", j)
	}
	done := e.finished(j.Job)
	if done.State != "succeeded" || done.Error != "" {
		t.Fatalf("job %+v", done)
	}
	var res struct {
		Image   string `json:"image"`
		S3Image string `json:"s3_image"`
	}
	if err := json.Unmarshal(done.Result, &res); err != nil ||
		res.Image != strings.Repeat("a", 64) || res.S3Image != strings.Repeat("b", 64) {
		t.Errorf("result %s (%v)", done.Result, err)
	}

	// The start and the end are two audit events: the request says
	// "job <id>", the end says how it went. Both name the token.
	var start, end *audit.Record
	evs := e.eventsAfter(seq)
	for i, ev := range evs {
		if ev.Tool != "controlroom_build" {
			continue
		}
		if ev.Actor != "admin-mcp:laptop" {
			t.Errorf("actor %q", ev.Actor)
		}
		if strings.HasPrefix(ev.Detail, "job "+j.Job+": succeeded") {
			end = &evs[i]
		} else if ev.Detail == "job "+j.Job {
			start = &evs[i]
		}
	}
	if start == nil || end == nil {
		t.Fatalf("audit events %+v", evs)
	}
	if end.Result != audit.ResultOK || start.Seq > end.Seq {
		t.Errorf("start %+v, end %+v", start, end)
	}
}

// controlroom_start copies the images before the pod starts, which takes
// minutes, so it is a job too.
func TestControlRoomStartIsJob(t *testing.T) {
	e := newTestEnv(t)
	j := e.startJob("controlroom_start", `{"project":"app"}`)
	done := e.finished(j.Job)
	if done.State != "succeeded" || !strings.Contains(string(done.Result), `"starting"`) {
		t.Fatalf("job %+v", done)
	}
	if calls := e.backend.called(); len(calls) != 1 || calls[0] != "start_controlroom app" {
		t.Errorf("backend calls %q", calls)
	}
}

func TestJobFailureViaStatus(t *testing.T) {
	e := newTestEnv(t)
	e.backend.err = errors.New("podman build failed: exit 1")
	seq := e.lastSeq()
	j := e.startJob("project_image", `{"project":"app"}`)
	done := e.finished(j.Job)
	if done.State != "failed" || !strings.Contains(done.Error, "podman build failed") || len(done.Result) != 0 {
		t.Fatalf("job %+v", done)
	}
	var end *audit.Record
	for _, ev := range e.eventsAfter(seq) {
		if strings.HasPrefix(ev.Detail, "job "+j.Job+": failed") {
			ev := ev
			end = &ev
		}
	}
	if end == nil || end.Result != audit.ResultError || end.Actor != "admin-mcp:laptop" {
		t.Errorf("end event %+v", end)
	}
}

func TestJobInvalidArgsMakeNoJob(t *testing.T) {
	e := newTestEnv(t)
	for _, tc := range []struct{ tool, args string }{
		{"controlroom_build", `{"x":1}`},
		{"project_image", `{}`},
		{"controlroom_provision", `{"project":"app","wait_seconds":1801}`},
		{"sandbox_start", `{"project":"app"}`},
		{"controlroom_start", `{}`},
	} {
		r := e.call(tc.tool, tc.args)
		if !r.IsError || !strings.HasPrefix(r.text(), "denied:") {
			t.Errorf("%s %s: %+v", tc.tool, tc.args, r)
		}
	}
	jobs, err := e.store.AdminJobs(context.Background(), 10)
	if err != nil || len(jobs) != 0 {
		t.Errorf("jobs %+v, %v", jobs, err)
	}
	if calls := e.backend.called(); len(calls) != 0 {
		t.Errorf("backend calls %v", calls)
	}
}

func TestJobDedup(t *testing.T) {
	e := newTestEnv(t)
	release := e.gate()
	defer release()
	a := e.startJob("controlroom_build", `{}`)
	b := e.startJob("controlroom_build", ` { } `)
	if a.Job != b.Job || !b.Deduplicated || a.Deduplicated {
		t.Fatalf("a %+v, b %+v", a, b)
	}
	// The same arguments in another order, and other arguments, are not
	// mixed up.
	p1 := e.startJob("controlroom_provision", `{"project":"app","wait_seconds":5}`)
	p2 := e.startJob("controlroom_provision", `{"wait_seconds":5,"project":"app"}`)
	p3 := e.startJob("controlroom_provision", `{"project":"other"}`)
	if p1.Job != p2.Job || p3.Job == p1.Job {
		t.Errorf("p1 %+v, p2 %+v, p3 %+v", p1, p2, p3)
	}
	release()
	for _, j := range []string{a.Job, p1.Job, p3.Job} {
		if e.finished(j).State != "succeeded" {
			t.Errorf("job %s", j)
		}
	}
	n := 0
	for _, c := range e.backend.called() {
		if c == "build_images" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the build ran %d times", n)
	}
	// Once it is done a new call starts a new job.
	if c := e.startJob("controlroom_build", `{}`); c.Job == a.Job {
		t.Errorf("a finished job was reused")
	}
}

func TestJobWait(t *testing.T) {
	e := newTestEnv(t)
	release := e.gate()
	defer release()
	j := e.startJob("sandbox_start", `{"project":"app","sandbox":"main"}`)

	got := make(chan jobReply, 1)
	go func() {
		r, _ := e.jobStatus(j.Job, 50)
		got <- r
	}()
	select {
	case r := <-got:
		t.Fatalf("job_status returned while the job runs: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	// Without wait_seconds it answers at once.
	if r, _ := e.jobStatus(j.Job, 0); r.State != "running" {
		t.Errorf("state %q", r.State)
	}
	release()
	select {
	case r := <-got:
		if r.State != "succeeded" || !strings.Contains(string(r.Result), `"started"`) {
			t.Errorf("job %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("job_status did not return after the job ended")
	}
}

func TestJobStatusArguments(t *testing.T) {
	e := newTestEnv(t)
	for _, tc := range []struct{ args, want string }{
		{`{"job":"job_abcdefghjkmn","wait_seconds":51}`, "wait_seconds"},
		{`{"job":"job_abcdefghjkmn","wait_seconds":-1}`, "wait_seconds"},
		{`{"job":"job_abcdefghjkmn"}`, "no such job"},
		{`{"job":"nope"}`, "job ID"},
		{`{}`, "job ID"},
		{`{"job":"job_abcdefghjkmn","x":1}`, "unknown field"},
	} {
		r := e.call("job_status", tc.args)
		if !r.IsError || !strings.HasPrefix(r.text(), "denied:") || !strings.Contains(r.text(), tc.want) {
			t.Errorf("%s: %+v", tc.args, r)
		}
	}
}

func TestJobsList(t *testing.T) {
	e := newTestEnv(t)
	first := e.startJob("controlroom_build", `{}`)
	e.finished(first.Job)
	second := e.startJob("sandbox_start", `{"project":"app","sandbox":"main"}`)
	e.finished(second.Job)

	r := e.call("jobs_list", `{}`)
	var out struct {
		Jobs []map[string]any `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(r.text()), &out); err != nil || len(out.Jobs) != 2 {
		t.Fatalf("jobs_list: %q (%v)", r.text(), err)
	}
	if out.Jobs[0]["job"] != second.Job || out.Jobs[1]["job"] != first.Job {
		t.Errorf("order %v", out.Jobs)
	}
	for _, j := range out.Jobs {
		if _, ok := j["result"]; ok {
			t.Errorf("a list entry has a result: %v", j)
		}
	}
	if r := e.call("jobs_list", `{"limit":1}`); !strings.Contains(r.text(), second.Job) || strings.Contains(r.text(), first.Job) {
		t.Errorf("limit 1: %s", r.text())
	}
	for _, args := range []string{`{"limit":101}`, `{"limit":-1}`} {
		if r := e.call("jobs_list", args); !r.IsError || !strings.HasPrefix(r.text(), "denied:") {
			t.Errorf("%s: %+v", args, r)
		}
	}
}

// TestJobSurvivesClient: a client that goes away does not stop the job, and
// the result is there for the next call.
func TestJobSurvivesClient(t *testing.T) {
	e := newTestEnv(t)
	release := e.gate()
	defer release()
	j := e.startJob("controlroom_build", `{}`)

	// A client waits on the job and drops the connection.
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.ts.URL+Path,
		strings.NewReader(callBody("job_status", `{"job":"`+j.Job+`","wait_seconds":50}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", bearer(e.token))
	errc := make(chan error, 1)
	go func() {
		resp, err := e.ts.Client().Do(req)
		if err == nil {
			resp.Body.Close()
		}
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-errc; err == nil {
		t.Log("the request finished before it was cancelled")
	}

	release()
	if done := e.finished(j.Job); done.State != "succeeded" {
		t.Fatalf("job %+v", done)
	}
}

func TestJobOutlivesRequestContext(t *testing.T) {
	// The job's context is not the request's: stopping the base context is
	// what stops a job, and then the row stays running.
	e := newTestEnv(t)
	base, stop := context.WithCancel(context.Background())
	e.srv.JobContext = base
	release := e.gate()
	defer release()
	j := e.startJob("controlroom_build", `{}`)
	stop()
	if !e.srv.WaitJobs(context.Background()) {
		t.Fatal("jobs still running")
	}
	row, err := e.store.AdminJob(context.Background(), j.Job)
	if err != nil || row.State != db.AdminJobRunning {
		t.Fatalf("row %+v, %v", row, err)
	}
	// The next start marks it interrupted, with an audit event.
	seq := e.lastSeq()
	if err := e.srv.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	row, _ = e.store.AdminJob(context.Background(), j.Job)
	if row.State != db.AdminJobInterrupted {
		t.Errorf("state %q", row.State)
	}
	evs := e.eventsAfter(seq)
	if len(evs) != 1 || evs[0].Actor != "admin-mcp:laptop" || evs[0].Tool != "controlroom_build" ||
		!strings.HasPrefix(evs[0].Detail, "job "+j.Job+": interrupted") {
		t.Errorf("audit events %+v", evs)
	}
	if done, _ := e.jobStatus(j.Job, 0); done.State != "interrupted" || done.Error == "" {
		t.Errorf("job %+v", done)
	}
}

func TestRecoverPrunesOldJobs(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	now := time.Now()
	e.store.Now = func() time.Time { return now }
	old, _ := e.store.CreateAdminJob(ctx, "controlroom_build", `{}`, "laptop")
	if err := e.store.FinishAdminJob(ctx, old.ID, db.AdminJobSucceeded, `{}`, ""); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * 24 * time.Hour)
	recent, _ := e.store.CreateAdminJob(ctx, "controlroom_build", `{"a":1}`, "laptop")
	if err := e.store.FinishAdminJob(ctx, recent.ID, db.AdminJobFailed, "", "x"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * 24 * time.Hour) // old ended 8 days ago, recent 2 days ago
	if err := e.srv.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AdminJob(ctx, old.ID); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("old job: %v", err)
	}
	if _, err := e.store.AdminJob(ctx, recent.ID); err != nil {
		t.Errorf("recent job: %v", err)
	}
}
