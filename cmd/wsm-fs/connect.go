package main

import (
	"fmt"
	"io"
	"net"
	"time"

	"github.com/JCombee/wsm/internal/fsproto"
)

// connectDialTimeout bounds the connect to the sandbox's Runner listener.
const connectDialTimeout = 5 * time.Second

// runConnect implements "wsm-fs connect": it pipes stdin to addr and addr to
// stdout. It takes no argument; main passes the fixed endpoint
// (fsproto.ConnectAddr), tests pass a local listener. EOF on stdin closes the
// write side of the connection and waits for the other side to finish; the
// other side closing ends the command. It returns the exit code.
func runConnect(args []string, addr string, stdin io.Reader, stdout, stderr io.Writer, dialTimeout time.Duration) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "wsm-fs: connect takes no argument")
		return fsproto.ExitSetupFailed
	}
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "wsm-fs: connect: %v\n", err)
		return fsproto.ExitConnectFailed
	}
	defer conn.Close()
	tcp, _ := conn.(*net.TCPConn)

	go func() {
		// A stdin that ends, or breaks, ends our side of the stream.
		_, _ = io.Copy(conn, stdin)
		if tcp != nil {
			_ = tcp.CloseWrite()
		}
	}()
	// The command is done when the sandbox side is: its bytes are all on
	// stdout then. A read error ends it the same way.
	_, _ = io.Copy(stdout, conn)
	return 0
}
