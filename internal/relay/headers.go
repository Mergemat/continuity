package relay

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"

	"github.com/Mergemat/continuity/internal/flowwire"
)

// Each endpoint independently pads its encrypted control headers. Never
// reflect a received value or use it for authentication or routing. Fresh
// values avoid HPACK replacing repeated padding with a single table index.
func padHeaders(h http.Header, cover *flowwire.Cover) {
	n := cover.ControlBytes()
	if n == 0 {
		return
	}
	var b [144]byte
	raw := b[:(n*3+3)/4]
	rand.Read(raw)
	h.Set("Padding", base64.RawURLEncoding.EncodeToString(raw)[:n])
}
