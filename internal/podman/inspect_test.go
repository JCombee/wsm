package podman_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/JCombee/wsm/internal/podman"
	"github.com/JCombee/wsm/internal/podman/podmantest"
)

func TestPodInspect(t *testing.T) {
	big := `{"Name":"` + strings.Repeat("x", podman.MaxResponse) + `"}`
	srv := podmantest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/pods/sbx-a/json"):
			io.WriteString(w, `{"Name":"sbx-a","State":"Running","Extra":{"x":1},"Containers":[
				{"Id":"i","Name":"sbx-a-infra","State":"running"},
				{"Id":"w","Name":"sbx-a-work","State":"Weird"},
				{"Id":"g","Name":"sbx-a-gone","State":"running"}]}`)
		case strings.HasSuffix(r.URL.Path, "/pods/sbx-bad/json"):
			io.WriteString(w, `{"Name":"sbx-bad","State":"Running","Containers":[{"Name":"../etc","State":"running"}]}`)
		case strings.HasSuffix(r.URL.Path, "/pods/sbx-big/json"):
			io.WriteString(w, big)
		case strings.HasSuffix(r.URL.Path, "/pods/sbx-junk/json"):
			io.WriteString(w, `{"Name":"sbx-junk"} trailing`)
		case strings.HasSuffix(r.URL.Path, "/containers/sbx-a-infra/json"):
			io.WriteString(w, `{"State":{"Status":"running","ExitCode":0,"StartedAt":"2026-12-19T10:00:00.5Z"}}`)
		case strings.HasSuffix(r.URL.Path, "/containers/sbx-a-work/json"):
			io.WriteString(w, `{"State":{"Status":"exited","ExitCode":137,"StartedAt":"0001-01-01T00:00:00Z"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"message":"no such pod","response":404}`)
		}
	}))
	c := srv.Client()
	ctx := context.Background()

	st, err := c.PodInspect(ctx, "sbx-a")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "running" || len(st.Containers) != 3 {
		t.Fatalf("pod: %+v", st)
	}
	if ct := st.Containers[0]; ct.Name != "sbx-a-infra" || ct.State != "running" || ct.StartedAt.IsZero() {
		t.Errorf("infra container: %+v", ct)
	}
	if ct := st.Containers[1]; ct.State != "exited" || ct.ExitCode != 137 || !ct.StartedAt.IsZero() {
		t.Errorf("work container: %+v", ct)
	}
	if ct := st.Containers[2]; ct.State != podman.StateMissing {
		t.Errorf("a container Podman does not have: %+v", ct)
	}

	if _, err := c.PodInspect(ctx, "sbx-none"); !errors.Is(err, podman.ErrNotFound) {
		t.Errorf("missing pod: %v", err)
	}
	for _, name := range []string{"sbx-bad", "sbx-big", "sbx-junk"} {
		if _, err := c.PodInspect(ctx, name); err == nil || errors.Is(err, podman.ErrNotFound) {
			t.Errorf("PodInspect(%s) = %v, want a rejection", name, err)
		}
	}
}
