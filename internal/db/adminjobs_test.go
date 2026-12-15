package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAdminJobs(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	a, err := s.CreateAdminJob(ctx, "controlroom_build", `{}`, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.ID) != 16 || a.ID[:4] != AdminJobPrefix || a.State != AdminJobRunning {
		t.Fatalf("job %+v", a)
	}
	if _, err := s.CreateAdminJob(ctx, "", `{}`, "laptop"); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty tool: %v", err)
	}

	// A running job of the same tool and arguments is found.
	if got, err := s.RunningAdminJob(ctx, "controlroom_build", `{}`); err != nil || got.ID != a.ID {
		t.Errorf("running job: %+v, %v", got, err)
	}
	if _, err := s.RunningAdminJob(ctx, "controlroom_build", `{"x":1}`); !errors.Is(err, ErrNotFound) {
		t.Errorf("other args: %v", err)
	}

	// Finish: result stored, a second finish refused.
	now = now.Add(time.Minute)
	if err := s.FinishAdminJob(ctx, a.ID, AdminJobSucceeded, `{"image":"x"}`, ""); err != nil {
		t.Fatal(err)
	}
	got, err := s.AdminJob(ctx, a.ID)
	if err != nil || got.State != AdminJobSucceeded || got.ResultJSON != `{"image":"x"}` || got.Error != "" ||
		got.FinishedAt == nil || !got.FinishedAt.Equal(now) {
		t.Errorf("finished job: %+v, %v", got, err)
	}
	if err := s.FinishAdminJob(ctx, a.ID, AdminJobFailed, "", "late"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second finish: %v", err)
	}
	if err := s.FinishAdminJob(ctx, a.ID, AdminJobRunning, "", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("finish as running: %v", err)
	}
	if _, err := s.RunningAdminJob(ctx, "controlroom_build", `{}`); !errors.Is(err, ErrNotFound) {
		t.Errorf("finished job still running: %v", err)
	}
	if _, err := s.AdminJob(ctx, "job_nonexistent0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown job: %v", err)
	}

	// List: newest first, with a limit.
	now = now.Add(time.Minute)
	b, _ := s.CreateAdminJob(ctx, "sandbox_start", `{"project":"app","sandbox":"main"}`, "laptop")
	now = now.Add(time.Minute)
	c, _ := s.CreateAdminJob(ctx, "project_image", `{"project":"app"}`, "laptop")
	list, err := s.AdminJobs(ctx, 2)
	if err != nil || len(list) != 2 || list[0].ID != c.ID || list[1].ID != b.ID {
		t.Errorf("list: %+v, %v", list, err)
	}

	// Failed job keeps its error.
	if err := s.FinishAdminJob(ctx, c.ID, AdminJobFailed, "", "boom"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.AdminJob(ctx, c.ID); got.State != AdminJobFailed || got.Error != "boom" || got.ResultJSON != "" {
		t.Errorf("failed job: %+v", got)
	}

	// A restart interrupts the running job (b) and only that one.
	changed, err := s.InterruptRunningAdminJobs(ctx)
	if err != nil || len(changed) != 1 || changed[0].ID != b.ID || changed[0].State != AdminJobInterrupted {
		t.Fatalf("interrupt: %+v, %v", changed, err)
	}
	if got, _ := s.AdminJob(ctx, b.ID); got.State != AdminJobInterrupted || got.Error == "" || got.FinishedAt == nil {
		t.Errorf("interrupted job: %+v", got)
	}
	if err := s.FinishAdminJob(ctx, b.ID, AdminJobSucceeded, `{}`, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("finish after interrupt: %v", err)
	}
	if again, _ := s.InterruptRunningAdminJobs(ctx); len(again) != 0 {
		t.Errorf("second interrupt: %+v", again)
	}

	// Prune: nothing is 7 days old yet; after 7 days and a bit, all go.
	if n, err := s.PruneAdminJobs(ctx, 7*24*time.Hour); err != nil || n != 0 {
		t.Errorf("early prune: %d, %v", n, err)
	}
	now = now.Add(7*24*time.Hour + time.Hour)
	run, _ := s.CreateAdminJob(ctx, "sandbox_start", `{}`, "laptop") // running jobs are never pruned
	if n, err := s.PruneAdminJobs(ctx, 7*24*time.Hour); err != nil || n != 3 {
		t.Errorf("prune: %d, %v", n, err)
	}
	if list, _ := s.AdminJobs(ctx, 100); len(list) != 1 || list[0].ID != run.ID {
		t.Errorf("after prune: %+v", list)
	}
}
