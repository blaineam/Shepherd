// SPDX-License-Identifier: AGPL-3.0-or-later

package namesync

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A value that has since come to mean "none" may already be saved as the
// agreed one. Kept, it is "caught up" onto a place that reads it back as
// nothing, at every sync, for a device no other place lists.
func TestSavedValuesThatNowMeanNoneAreForgotten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := `{"auto":false,
	 "base":{"02005e000001":"Quarantine","02005e000002":"Den"},
	 "seen":{"shepherd":{"02005e000001":"Quarantine","02005e000002":"Den"},"router":{"02005e000001":"Quarantine"}},
	 "pending":{"shepherd":{"02005e000001":{"old":"","at":"2026-01-01T00:00:00Z"}}}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	shepherd := &fake{id: "shepherd", entries: []Entry{{MAC: "02005e000001"}, {MAC: "02005e000002", Name: "Den"}}}
	router := &fake{id: "router"}
	e := New(Options{StatePath: path, ClearIsEdit: true,
		Meaningless: func(v string) bool { return strings.EqualFold(v, "quarantine") },
		Sources:     func() []Source { return []Source{shepherd, router} }})
	for i := 0; i < 2; i++ {
		if _, err := e.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := shepherd.wrote(); len(got) != 0 {
		t.Fatalf("wrote %v", got)
	}
	if e.st.Base["02005e000002"] != "Den" || e.st.Seen["shepherd"]["02005e000002"] != "Den" {
		t.Fatalf("a real value must be kept: %+v", e.st)
	}
}
