package frontdoor

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/JCombee/wsm/internal/controlroom"
)

// HookRoutesVersion is the Paperclip release whose source HookRoutes was
// read from (spike 08). A test fails when controlroom.PaperclipVersion
// moves on: read the routes again in the new release (server/src/routes:
// chat-channels.ts, email.ts, voice-sessions.ts, plugins.ts, routines.ts),
// update the list, then this constant.
const HookRoutesVersion = "2026.1117.0"

// seg is one path segment of a webhook route: no escapes, and it can never
// be "." or "..".
const seg = `[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}`

// HookRoutes are Paperclip's webhook routes, all POST: chat and e-mail,
// voice, plugin webhooks and public routine triggers. OAuth returns are no
// webhooks; the owner's browser comes back to them on the board host.
var HookRoutes = []*regexp.Regexp{
	regexp.MustCompile(`^/api/chat-webhooks/` + seg + `/` + seg + `$`),
	regexp.MustCompile(`^/api/voice-webhooks/` + seg + `/(events|tools)$`),
	regexp.MustCompile(`^/api/plugins/` + seg + `/webhooks/` + seg + `$`),
	regexp.MustCompile(`^/api/routine-triggers/public/` + seg + `/fire$`),
}

// HookAllowed reports whether a request may pass the webhook host: POST,
// no upgrade, an unescaped path on one of HookRoutes.
func HookAllowed(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.RawPath != "" || isUpgrade(r) {
		return false
	}
	for _, re := range HookRoutes {
		if re.MatchString(r.URL.Path) {
			return true
		}
	}
	return false
}

// ownerCheck returns check, or the real listener check.
func ownerCheck(check func(uid, port int) error) func(uid, port int) error {
	if check != nil {
		return check
	}
	return func(uid, port int) error {
		want, err := controlroom.BoardPort(uid)
		if err != nil {
			return err
		}
		if port != want {
			return errPort
		}
		return controlroom.CheckBoardListener(uid)
	}
}

var errPort = errors.New("frontdoor: the port is not the control room's board port")
