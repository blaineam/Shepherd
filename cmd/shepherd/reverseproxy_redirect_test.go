// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedirectToHTTPSOnlyForServedHosts(t *testing.T) {
	h := redirectToHTTPS(func(host string) bool { return host == "app.example.test" })

	req := httptest.NewRequest(http.MethodGet, "/a?b=1", nil)
	req.Host = "app.example.test:80"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "https://app.example.test/a?b=1" {
		t.Fatalf("served host: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "evil.example.net"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest || strings.Contains(rec.Header().Get("Location"), "evil") {
		t.Fatalf("unknown host must not be redirected: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}
