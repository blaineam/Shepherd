// SPDX-License-Identifier: AGPL-3.0-or-later

package portal

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestARouterAPIKeyOpensOnlyTheRouterAPI(t *testing.T) {
	h, _ := v1Harness(t, v1Caps...)
	full, ro := strings.Repeat("f", 32), strings.Repeat("r", 32)
	h.srv.APIKey, h.srv.APIReadKey = full, ro
	call := func(key, method, path, body string, header bool) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, h.ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		if header {
			req.Header.Set("X-Shepherd", "1")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	patch := `{"paused":true}`
	for _, c := range []struct {
		name, key, method, path, body string
		header                        bool
		want                          int
	}{
		{"read key reads", ro, "GET", "/api/v1/devices", "", false, 200},
		{"read key reads the description", ro, "GET", "/api/v1/openapi.json", "", false, 200},
		{"read key cannot change", ro, "PATCH", "/api/v1/rules/26", patch, true, 403},
		{"full key changes", full, "PATCH", "/api/v1/rules/26", patch, true, 200},
		{"full key still needs the header", full, "PATCH", "/api/v1/rules/26", patch, false, 403},
		{"full key is not the portal token", full, "GET", "/api/backend", "", false, 401},
		{"read key is not the portal token", ro, "GET", "/api/devices", "", false, 401},
		{"a wrong key is refused", strings.Repeat("x", 32), "GET", "/api/v1/devices", "", false, 401},
	} {
		if code, body := call(c.key, c.method, c.path, c.body, c.header); code != c.want {
			t.Errorf("%s: %d, want %d: %s", c.name, code, c.want, body)
		}
	}
	// With no keys set, an empty bearer must not match the empty key.
	h.srv.APIKey, h.srv.APIReadKey = "", ""
	if code, _ := call("", "GET", "/api/v1/devices", "", false); code != 401 {
		t.Errorf("empty bearer with no keys = %d", code)
	}
}

func TestAPIKeysAreOffUntilTheOwnerWritesThem(t *testing.T) {
	dir := t.TempDir()
	if f, r, err := LoadAPIKeys(dir); f != "" || r != "" || err != nil {
		t.Fatalf("none = %q %q %v", f, r, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("loading must never create a key")
	}
	good := strings.Repeat("k", 32)
	os.WriteFile(filepath.Join(dir, APIReadKeyFile), []byte(good+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, APIKeyFile), []byte("short"), 0o600)
	if f, r, err := LoadAPIKeys(dir); f != "" || r != good || err == nil {
		t.Fatalf("one short, one good = %q %q %v", f, r, err)
	}
	os.Remove(filepath.Join(dir, APIKeyFile))
	os.Mkdir(filepath.Join(dir, APIKeyFile), 0o700)
	if f, _, err := LoadAPIKeys(dir); f != "" || err == nil {
		t.Fatalf("unreadable = %q %v", f, err)
	}
}
