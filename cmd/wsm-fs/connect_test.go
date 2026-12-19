package main

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/JCombee/wsm/internal/fsproto"
)

func TestConnectEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Echo until the client half-closes, then close: that is how the
		// Runner's end of a finished stream looks.
		_, _ = io.Copy(c, c)
	}()
	payload := strings.Repeat("0123456789abcdef", 64<<10) // 1 MiB, binary-safe enough
	var out, errb bytes.Buffer
	code := runConnect(nil, ln.Addr().String(), strings.NewReader(payload), &out, &errb, time.Second)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if out.String() != payload {
		t.Fatalf("echo differs: got %d bytes, want %d", out.Len(), len(payload))
	}
}

func TestConnectNothingListens(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	var out, errb bytes.Buffer
	code := runConnect(nil, addr, strings.NewReader(""), &out, &errb, time.Second)
	if code != fsproto.ExitConnectFailed {
		t.Fatalf("exit %d, want %d", code, fsproto.ExitConnectFailed)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout %q", out.String())
	}
}

// The endpoint is a constant and no argument can change it.
func TestConnectTakesNoArgument(t *testing.T) {
	for _, args := range [][]string{{"127.0.0.1:1"}, {"--port", "22"}, {""}} {
		var out, errb bytes.Buffer
		if code := runConnect(args, "127.0.0.1:1", strings.NewReader(""), &out, &errb, time.Second); code != fsproto.ExitSetupFailed {
			t.Errorf("args %q: exit %d, want %d", args, code, fsproto.ExitSetupFailed)
		}
	}
	if fsproto.ConnectAddr != "127.0.0.1:43127" || fsproto.ConnectHost != "127.0.0.1" || fsproto.ConnectPort != 43127 {
		t.Fatalf("connect endpoint changed: %s", fsproto.ConnectAddr)
	}
	if got := fsproto.ConnectArgv(); len(got) != 2 || got[1] != fsproto.OpConnect {
		t.Fatalf("ConnectArgv %q", got)
	}
}

func TestConnectServerClosesFirst(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("hello"))
		c.Close()
	}()
	pr, pw := io.Pipe() // stdin that never ends
	defer pw.Close()
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- runConnect(nil, ln.Addr().String(), pr, &out, &errb, time.Second) }()
	select {
	case code := <-done:
		if code != 0 || out.String() != "hello" {
			t.Fatalf("exit %d out %q", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not return when the server closed")
	}
}

// The fixed endpoint itself: what main passes to runConnect.
func TestConnectFixedEndpoint(t *testing.T) {
	ln, err := net.Listen("tcp", fsproto.ConnectAddr)
	if err != nil {
		t.Skipf("%s is busy: %v", fsproto.ConnectAddr, err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	var out, errb bytes.Buffer
	code := runConnect(nil, fsproto.ConnectAddr, strings.NewReader("ping"), &out, &errb, time.Second)
	if code != 0 || out.String() != "ping" {
		t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
	}
}
