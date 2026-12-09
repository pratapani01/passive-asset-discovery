package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func serve(t *testing.T, addr, host string) *httptest.ResponseRecorder {
	t.Helper()
	h := protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }), addr)
	req := httptest.NewRequest("GET", "/assets.json", nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoopbackViewerRefusesForeignHost(t *testing.T) {
	for _, host := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080"} {
		if r := serve(t, "127.0.0.1:8080", host); r.Code != 200 {
			t.Errorf("%s: %d, want 200", host, r.Code)
		}
	}
	// A page on another site that resolves its own name to 127.0.0.1.
	for _, host := range []string{"evil.example:8080", "evil.example", "127.0.0.1:9999", ""} {
		if r := serve(t, "127.0.0.1:8080", host); r.Code != 403 {
			t.Errorf("%q: %d, want 403", host, r.Code)
		}
	}
}

func TestSharedViewerAcceptsAnyHost(t *testing.T) {
	// The user chose to share it (for example -addr :8080), so the machine
	// name or IP address is a normal Host value.
	if r := serve(t, ":8080", "my-laptop:8080"); r.Code != 200 {
		t.Errorf("got %d", r.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	r := serve(t, "127.0.0.1:8080", "127.0.0.1:8080")
	for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if r.Header().Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
}
