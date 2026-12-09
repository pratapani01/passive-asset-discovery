package main

import (
	"net"
	"net/http"
)

// loopbackHosts are the Host header values a browser sends when the viewer is
// opened on this computer.
func loopbackHosts(port string) map[string]bool {
	m := map[string]bool{}
	for _, h := range []string{"localhost", "127.0.0.1", "[::1]"} {
		m[h+":"+port] = true
		if port == "80" {
			m[h] = true
		}
	}
	return m
}

// isLoopbackAddr reports whether the viewer listens only on this computer.
func isLoopbackAddr(addr string) (port string, ok bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false
	}
	if host == "localhost" {
		return port, true
	}
	ip := net.ParseIP(host)
	return port, ip != nil && ip.IsLoopback()
}

// protect adds two defences to the viewer.
//
// Security headers: the page may only load its own content, so nothing from
// another site can run in it or be framed around it.
//
// Host check, only when the viewer listens on this computer alone: a web page
// on another site can point its own name at 127.0.0.1 ("DNS rebinding") and
// then read the device list from the visitor's browser. Such requests carry
// the other site's name in the Host header, so they are refused.
func protect(next http.Handler, addr string) http.Handler {
	var allowed map[string]bool
	if port, ok := isLoopbackAddr(addr); ok {
		allowed = loopbackHosts(port)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allowed != nil && !allowed[r.Host] {
			http.Error(w, "unexpected Host header", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
