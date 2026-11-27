package frontdoor

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// WSConn is a minimal WebSocket client connection for the checks: it reads
// text frames and answers pings. It never sends data.
type WSConn struct {
	conn net.Conn
	br   *bufio.Reader
}

// WSDial opens a WebSocket to path on the listener at addr, with Host set to
// host and the extra headers in hdr (cookies, Origin). It returns the
// handshake response; the connection is nil unless the status is 101.
func WSDial(addr, host, path string, hdr http.Header, timeout time.Duration) (*WSConn, *http.Response, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, nil, err
	}
	keyRaw := make([]byte, 16)
	rand.Read(keyRaw)
	key := base64.StdEncoding.EncodeToString(keyRaw)
	req, err := http.NewRequest(http.MethodGet, "http://"+host+path, nil)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	conn.SetDeadline(time.Now().Add(timeout))
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		conn.Close()
		return nil, resp, nil
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != WSAccept(key) {
		conn.Close()
		return nil, resp, errors.New("bad Sec-WebSocket-Accept")
	}
	conn.SetDeadline(time.Time{})
	return &WSConn{conn: conn, br: br}, resp, nil
}

// ReadText returns the next text message, or an error at close or timeout.
func (c *WSConn) ReadText(timeout time.Duration) (string, error) {
	c.conn.SetReadDeadline(time.Now().Add(timeout))
	var msg []byte
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(c.br, h); err != nil {
			return "", err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0f
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			b := make([]byte, 2)
			if _, err := io.ReadFull(c.br, b); err != nil {
				return "", err
			}
			n = uint64(binary.BigEndian.Uint16(b))
		case 127:
			b := make([]byte, 8)
			if _, err := io.ReadFull(c.br, b); err != nil {
				return "", err
			}
			n = binary.BigEndian.Uint64(b)
		}
		if h[1]&0x80 != 0 {
			return "", errors.New("masked server frame")
		}
		if n > 16<<20 {
			return "", fmt.Errorf("frame of %d bytes", n)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return "", err
		}
		switch op {
		case 0x8:
			return "", io.EOF
		case 0x9: // ping: answer with a masked pong
			mask := make([]byte, 4)
			rand.Read(mask)
			c.conn.Write(wsFrame(0xA, payload, mask))
			continue
		case 0xA:
			continue
		}
		msg = append(msg, payload...)
		if fin {
			return string(msg), nil
		}
	}
}

// Close closes the connection.
func (c *WSConn) Close() error { return c.conn.Close() }
