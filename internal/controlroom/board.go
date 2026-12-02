package controlroom

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The owner as wsm presents it to every control room's Paperclip (ADR 0023
// §3). Paperclip lowercases the email; .invalid is reserved and reaches no
// one.
const (
	OwnerUserID = "wsm-owner"
	OwnerEmail  = "owner@wsm.invalid"
	OwnerName   = "wsm owner"
)

// OwnerOperator returns the operator for a project's control room: the
// owner, with the project's ID as the stack ID, so the company's ID never
// changes. A name that is no valid header value falls back to fallback,
// such as the slug.
func OwnerOperator(projectID, name, fallback string) Operator {
	if !headerValue.MatchString(name) {
		name = fallback
	}
	return Operator{StackID: projectID, CompanyName: name, UserID: OwnerUserID, Email: OwnerEmail, Name: OwnerName}
}

// Board is a client of a control room's Paperclip on its board port on
// 127.0.0.1. Paperclip runs work that agents steer, so its answers are
// bounded and parsed strictly.
type Board struct {
	// UID is the control room's UID; it gives the port, and it must own
	// the socket that listens there before a request carries the tenant
	// token.
	UID int
	// HTTP is the client to use; nil means one with a 10 s timeout that
	// follows no redirects.
	HTTP *http.Client
	// procNetTCP is /proc/net/tcp, or a test's copy; base replaces the
	// board's URL in tests.
	procNetTCP string
	base       string
}

// maxBoardBody caps an answer of Paperclip.
const maxBoardBody = 1 << 20

// ErrBoardNotReady means Paperclip does not answer as ready yet: it is down
// or still starting. A first start can take minutes (spike 07).
var ErrBoardNotReady = errors.New("the board is not ready")

func (b Board) client() *http.Client {
	if b.HTTP != nil {
		return b.HTTP
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (b Board) url(path string) (string, error) {
	if b.base != "" {
		return b.base + path, nil
	}
	port, err := BoardPort(b.UID)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil
}

// Health returns Paperclip's health status: "ok" when it is ready,
// "starting" while it recovers at startup. It sends no credentials.
func (b Board) Health(ctx context.Context) (string, error) {
	var out struct {
		Status string `json:"status"`
	}
	if err := b.get(ctx, "/api/health", nil, &out); err != nil {
		return "", err
	}
	switch out.Status {
	case "ok", "starting":
		return out.Status, nil
	}
	return "", fmt.Errorf("board health: unknown status %.40q", out.Status)
}

// companyID is what a Paperclip company ID may look like.
var companyID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Provision sends the operator's trusted headers, which makes Paperclip
// seed the stack's company and the owner on the first request, and returns
// the company's ID (spike 07). It is idempotent. The board must answer as
// ready, and the socket on the board port must belong to the control
// room's UID: the headers carry the tenant token.
func (b Board) Provision(ctx context.Context, op Operator, s Secrets) (string, error) {
	h, err := op.Headers(s)
	if err != nil {
		return "", err
	}
	status, err := b.Health(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBoardNotReady, err)
	}
	if status != "ok" {
		return "", fmt.Errorf("%w: %s", ErrBoardNotReady, status)
	}
	if err := b.checkListener(); err != nil {
		return "", err
	}
	var companies []struct {
		ID string `json:"id"`
	}
	if err := b.get(ctx, "/api/companies", h, &companies); err != nil {
		return "", err
	}
	if len(companies) != 1 || !companyID.MatchString(companies[0].ID) {
		return "", fmt.Errorf("board: the owner sees %d companies, want exactly the stack's one", len(companies))
	}
	return companies[0].ID, nil
}

// get fetches path with the headers and decodes the JSON answer into v,
// strictly: an answer over maxBoardBody or with trailing data fails.
func (b Board) get(ctx context.Context, path string, h http.Header, v any) error {
	u, err := b.url(path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	for k, vs := range h {
		req.Header[k] = vs
	}
	req.Header.Set("Accept", "application/json")
	resp, err := b.client().Do(req)
	if err != nil {
		// The URL holds no secret; the error may name it.
		return fmt.Errorf("board %s: %w", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBoardBody+1))
	if err != nil {
		return fmt.Errorf("board %s: read: %w", path, err)
	}
	if len(data) > maxBoardBody {
		return fmt.Errorf("board %s: answer exceeds %d bytes", path, maxBoardBody)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("board %s: status %d", path, resp.StatusCode)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("board %s: decode: %w", path, err)
	}
	if dec.More() {
		return fmt.Errorf("board %s: trailing data", path)
	}
	return nil
}

// CheckBoardListener checks that the socket listening on 127.0.0.1 at the
// board port of the control room with uid belongs to uid. Anything that
// sends the tenant token there calls it first (ADR 0028).
func CheckBoardListener(uid int) error { return Board{UID: uid}.checkListener() }

// checkListener checks that the socket listening on 127.0.0.1 at the board
// port belongs to the control room's UID: pasta, run by that user, binds
// it. Another local user that took the port while the pod was down would
// otherwise get the tenant token.
func (b Board) checkListener() error {
	port, err := BoardPort(b.UID)
	if err != nil {
		return err
	}
	path := b.procNetTCP
	if path == "" {
		path = "/proc/net/tcp"
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("board listener: %w", err)
	}
	defer f.Close()
	uid, err := listenerUID(f, port)
	if err != nil {
		return fmt.Errorf("board listener: %w", err)
	}
	if uid != b.UID {
		return fmt.Errorf("board listener: port %d belongs to uid %d, not to the control room's %d", port, uid, b.UID)
	}
	return nil
}

// listenerUID returns the owner of the TCP socket that listens on
// 127.0.0.1:port, from the format of /proc/net/tcp.
func listenerUID(r io.Reader, port int) (int, error) {
	want := fmt.Sprintf("0100007F:%04X", port)
	sc := bufio.NewScanner(r)
	found, uid := 0, -1
	for first := true; sc.Scan(); first = false {
		f := strings.Fields(sc.Text())
		if first {
			continue // the header
		}
		// sl local rem st tx:rx tr:when retrnsmt uid ...
		if len(f) < 8 || f[1] != want || f[3] != "0A" {
			continue
		}
		u, err := strconv.Atoi(f[7])
		if err != nil {
			return 0, fmt.Errorf("uid %q: %w", f[7], err)
		}
		found++
		uid = u
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	switch found {
	case 0:
		return 0, fmt.Errorf("nothing listens on 127.0.0.1:%d", port)
	case 1:
		return uid, nil
	}
	return 0, fmt.Errorf("%d sockets listen on 127.0.0.1:%d", found, port)
}
