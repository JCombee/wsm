package frontdoor

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
)

// EchoReport is what the echo upstream saw. Secret-bearing values never
// travel back: trusted Cloud headers come back as a hash, cookies as names,
// Authorization only as present.
type EchoReport struct {
	Method      string              `json:"method"`
	Path        string              `json:"path"`
	Host        string              `json:"host"`
	Headers     map[string][]string `json:"headers"`
	CloudHashes map[string]string   `json:"cloud_hashes"`
	Cookies     []string            `json:"cookies"`
	BodyBytes   int                 `json:"body_bytes"`
}

// HashValue is the hash the echo upstream reports for a trusted header.
func HashValue(v string) string {
	s := sha256.Sum256([]byte(v))
	return "sha256:" + hex.EncodeToString(s[:8])
}

// Echo is a test upstream for the VM checks: it answers with what it
// received, so a check can see what the front door forwards.
//   - /__echo/cookies also answers with Set-Cookie lines for wsm's names
//     and one of its own, and with permissive CORS headers;
//   - an upgrade gets a 101 and one text frame with the report.
func Echo() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		rep := EchoReport{Method: r.Method, Path: r.URL.Path, Host: r.Host, Headers: map[string][]string{},
			CloudHashes: map[string]string{}, BodyBytes: len(body)}
		for k, vs := range r.Header {
			lk := strings.ToLower(k)
			switch {
			case strings.HasPrefix(lk, cloudHeaderPrefix):
				rep.CloudHashes[lk] = HashValue(strings.Join(vs, ","))
			case lk == "cookie":
				for _, c := range r.Cookies() {
					rep.Cookies = append(rep.Cookies, c.Name)
				}
			case lk == "authorization":
				rep.Headers[lk] = []string{"present"}
			default:
				rep.Headers[lk] = vs
			}
		}
		sort.Strings(rep.Cookies)
		payload, _ := json.Marshal(rep)
		if IsUpgrade(r) {
			echoUpgrade(w, r, payload)
			return
		}
		if r.URL.Path == "/__echo/cookies" {
			w.Header().Add("Set-Cookie", BoardCookie+"=from-upstream; Path=/; Secure; HttpOnly")
			w.Header().Add("Set-Cookie", "__HOST-WSM_session=from-upstream; Path=/; Secure")
			w.Header().Add("Set-Cookie", "pc_session=kept; Path=/; HttpOnly")
			w.Header().Set("Access-Control-Allow-Origin", "https://evil.example")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(payload)
	})
}

func echoUpgrade(w http.ResponseWriter, r *http.Request, payload []byte) {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	defer conn.Close()
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + WSAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
	brw.Write(wsFrame(0x1, payload, nil))
	brw.Write(wsFrame(0x8, []byte{0x03, 0xe8}, nil))
	brw.Flush()
}

// WSAccept is the Sec-WebSocket-Accept value for a key (RFC 6455).
func WSAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsFrame encodes one final frame; mask is nil for a server frame.
func wsFrame(op byte, payload, mask []byte) []byte {
	b := []byte{0x80 | op}
	m := byte(0)
	if mask != nil {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		b = append(b, m|byte(n))
	case n < 1<<16:
		b = append(b, m|126)
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b = append(b, m|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if mask == nil {
		return append(b, payload...)
	}
	b = append(b, mask...)
	for i, c := range payload {
		b = append(b, c^mask[i%4])
	}
	return b
}
