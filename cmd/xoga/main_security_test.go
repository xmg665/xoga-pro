package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestIsLoopbackListenAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:6060":        true,
		"127.1.2.3:6060":        true,
		"[::1]:6060":            true,
		"localhost:6060":        true,
		"[::ffff:127.0.0.1]:1":  true,
		":6060":                 false,
		"0.0.0.0:6060":          false,
		"[::]:6060":             false,
		"192.168.1.10:6060":     false,
		"203.0.113.1:6060":      false,
		"example.com:6060":      false,
		"127.0.0.1":             false,
		"localhost.evil.com:80": false,
	}
	for addr, want := range cases {
		if got := isLoopbackListenAddr(addr); got != want {
			t.Errorf("isLoopbackListenAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestStartPprofServerRefusesNonLoopbackAndUsesDedicatedMux(t *testing.T) {
	if srv, err := startPprofServer("0.0.0.0:0", false); err == nil {
		_ = srv.Close()
		t.Fatal("non-loopback pprof_addr must be refused by default")
	}
	if srv, err := startPprofServer(":0", false); err == nil {
		_ = srv.Close()
		t.Fatal("wildcard pprof_addr must be refused by default")
	}

	// Registering on DefaultServeMux must not leak onto the pprof server.
	http.DefaultServeMux.HandleFunc("/xoga-test-default-mux", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "default-mux")
	})

	srv, err := startPprofServer("127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("loopback pprof server failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("pprof server must set timeouts: %+v", srv)
	}
	if srv.Handler == nil || srv.Handler == http.DefaultServeMux {
		t.Fatal("pprof server must use a dedicated mux")
	}
	// Exercise the dedicated handler directly.
	rec := newRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/debug/pprof/cmdline", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.code != http.StatusOK {
		t.Fatalf("/debug/pprof/cmdline status %d", rec.code)
	}
	rec = newRecorder()
	req, _ = http.NewRequest(http.MethodGet, "/xoga-test-default-mux", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.code != http.StatusNotFound || strings.Contains(rec.body.String(), "default-mux") {
		t.Fatalf("DefaultServeMux handler leaked onto pprof mux: %d %q", rec.code, rec.body.String())
	}
}

type recorder struct {
	h    http.Header
	code int
	body strings.Builder
}

func newRecorder() *recorder { return &recorder{h: http.Header{}, code: http.StatusOK} }

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) WriteHeader(code int)        { r.code = code }
