// SPDX-License-Identifier: AGPL-3.0-or-later

package portal

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Router API keys (docs/API.md). The portal token opens all of Shepherd,
// which is too much to hand another program. These two open only
// /api/v1. Shepherd never makes one: each is off until the owner writes
// its file.
const (
	APIKeyFile     = "api-key"          // reads and changes
	APIReadKeyFile = "api-key-readonly" // reads only
	minAPIKeyLen   = 32
)

// LoadAPIKeys reads the keys in dir. A missing file leaves that key "",
// which matches nothing. A file too short to be a safe key is an error
// and is not used; the other key still is.
func LoadAPIKeys(dir string) (full, readOnly string, err error) {
	read := func(name string) string {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(e, os.ErrNotExist) {
			return ""
		}
		if e != nil {
			err = errors.Join(err, e)
			return ""
		}
		k := strings.TrimSpace(string(b))
		if len(k) < minAPIKeyLen {
			err = errors.Join(err, fmt.Errorf("%s is ignored: a key needs at least %d characters", name, minAPIKeyLen))
			return ""
		}
		return k
	}
	full = read(APIKeyFile)
	readOnly = read(APIReadKeyFile)
	return full, readOnly, err
}

// v1Auth lets a router API key in, and otherwise requires what the rest
// of the portal does. It is used by /api/v1 routes only, which is what
// keeps a key from opening anything else.
func (s *Server) v1Auth(next http.HandlerFunc) http.Handler {
	portal := s.auth(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		is := func(key string) bool {
			return ok && key != "" && subtle.ConstantTimeCompare([]byte(got), []byte(key)) == 1
		}
		full, readOnly := is(s.APIKey), is(s.APIReadKey)
		switch {
		case !full && !readOnly:
			portal.ServeHTTP(w, r)
		case r.Method != http.MethodGet && !full:
			v1Fail(w, http.StatusForbidden, "read_only", "this API key can only read")
		case r.Method != http.MethodGet && r.Header.Get("X-Shepherd") == "":
			http.Error(w, "missing X-Shepherd header", http.StatusForbidden)
		default:
			next(w, r)
		}
	})
}
