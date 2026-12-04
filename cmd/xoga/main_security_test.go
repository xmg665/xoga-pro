package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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

func openTestCharDevice(t *testing.T) *os.File {
	t.Helper()
	for _, candidate := range []string{"/dev/ptmx", "/dev/tty", "/dev/zero"} {
		f, err := os.Open(candidate)
		if err != nil {
			continue
		}
		if isInteractiveCharDevice(f) {
			t.Cleanup(func() { _ = f.Close() })
			return f
		}
		_ = f.Close()
	}
	t.Skip("no interactive character device available in test environment")
	return nil
}

func TestR3ShouldOpenDockerExecMenuAndDefaultRuleSeeding(t *testing.T) {
	t.Run("ShouldOpenDockerExecMenu", func(t *testing.T) {
		ttyFile := openTestCharDevice(t)

		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer devNull.Close()

		pipeR, pipeW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pipeR.Close()
		defer pipeW.Close()

		regFile, err := os.CreateTemp(t.TempDir(), "xoga-stdio-*")
		if err != nil {
			t.Fatal(err)
		}
		defer regFile.Close()

		// Interactive `docker exec -it xoga-node xoga` (IS_DOCKER=true, PID != 1, both stdin & stdout char devices) -> true
		if !shouldOpenDockerExecMenu(true, 42, ttyFile, ttyFile) {
			t.Fatal("expected interactive TTY docker exec (PID != 1) to open menu")
		}

		// PID 1 container entrypoint (`docker run -it`) -> false (must start daemon!)
		if shouldOpenDockerExecMenu(true, 1, ttyFile, ttyFile) {
			t.Fatal("PID 1 in Docker must never open interactive exec menu")
		}

		// Non-Docker process -> false
		if shouldOpenDockerExecMenu(false, 42, ttyFile, ttyFile) {
			t.Fatal("non-Docker mode must not trigger Docker exec menu")
		}

		// `docker run --init` / Compose `init: true` / K8s `shareProcessNamespace: true`:
		// PID > 1 with /dev/null stdin + pipe stdout (or /dev/null stdout, or tty:true without stdin_open) -> false!
		if shouldOpenDockerExecMenu(true, 7, devNull, pipeW) {
			t.Fatal("docker --init (/dev/null stdin + pipe stdout) must NOT open interactive menu")
		}
		if shouldOpenDockerExecMenu(true, 7, devNull, devNull) {
			t.Fatal("/dev/null stdin + /dev/null stdout must NOT open interactive menu")
		}
		if shouldOpenDockerExecMenu(true, 7, devNull, ttyFile) {
			t.Fatal("docker --init with tty:true (/dev/null stdin + tty stdout) must NOT open interactive menu")
		}
		if shouldOpenDockerExecMenu(true, 7, pipeR, ttyFile) {
			t.Fatal("piped stdin must NOT open interactive menu")
		}
		if shouldOpenDockerExecMenu(true, 7, ttyFile, pipeW) {
			t.Fatal("piped stdout must NOT open interactive menu")
		}
		if shouldOpenDockerExecMenu(true, 7, regFile, regFile) {
			t.Fatal("regular file stdio must NOT open interactive menu")
		}
		if shouldOpenDockerExecMenu(true, 7, nil, ttyFile) || shouldOpenDockerExecMenu(true, 7, ttyFile, nil) {
			t.Fatal("nil file handle must NOT open interactive menu")
		}
	})

	t.Run("DockerNonPID1HeadlessSubprocessRunsDaemonInsteadOfMenuLoop", func(t *testing.T) {
		tmp := t.TempDir()
		binPath := filepath.Join(tmp, "xoga")
		buildCmd := exec.Command("go", "build", "-o", binPath, ".")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build failed: %v\n%s", err, out)
		}

		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer devNull.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Zero args + IS_DOCKER=true + PID > 1 + /dev/null stdin + pipe stdout, with invalid node_id=0 so
		// runDaemon fails config validation (exit 1) instead of blocking, whereas RunInteractiveMenu would exit 0!
		cmd := exec.CommandContext(ctx, binPath)
		cmd.Stdin = devNull
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + tmp,
			"IS_DOCKER=true",
			"node_id=0",
		}
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-PID-1 IS_DOCKER=true with /dev/null stdin to enter runDaemon (and fail invalid config), but exited 0 (menu loop!): %s", out)
		}
		if strings.Contains(string(out), "Management Script") {
			t.Fatalf("non-PID-1 IS_DOCKER=true unexpectedly entered interactive menu: %s", out)
		}
	})

	t.Run("SeedDockerDefaultRulesIdempotentRegardlessOfPID", func(t *testing.T) {
		if os.Getpid() == 1 {
			t.Skip("unexpectedly running as PID 1")
		}
		base := t.TempDir()
		defaultsDir := filepath.Join(base, "defaults")
		targetDir := filepath.Join(base, "etc-xoga")
		sogaDir := filepath.Join(base, "etc-soga")
		if err := os.MkdirAll(defaultsDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(targetDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(sogaDir, 0755); err != nil {
			t.Fatal(err)
		}

		for _, name := range []string{"routes.toml", "dns.yml", "blockList", "whiteList"} {
			if err := os.WriteFile(filepath.Join(defaultsDir, name), []byte("default-"+name), 0644); err != nil {
				t.Fatal(err)
			}
		}
		// Existing custom file in targetDir and legacy file in sogaDir must NOT be overwritten.
		if err := os.WriteFile(filepath.Join(targetDir, "routes.toml"), []byte("custom-routes"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sogaDir, "dns.yml"), []byte("legacy-soga-dns"), 0644); err != nil {
			t.Fatal(err)
		}

		seedDockerDefaultRules(targetDir, sogaDir, defaultsDir)
		seedDockerDefaultRules(targetDir, sogaDir, defaultsDir) // idempotent repeat

		gotRoutes, err := os.ReadFile(filepath.Join(targetDir, "routes.toml"))
		if err != nil || string(gotRoutes) != "custom-routes" {
			t.Fatalf("existing targetDir routes.toml clobbered: %q err=%v", gotRoutes, err)
		}
		if _, err := os.Stat(filepath.Join(targetDir, "dns.yml")); !os.IsNotExist(err) {
			t.Fatalf("expected existing sogaDir dns.yml to prevent seeding targetDir dns.yml, err=%v", err)
		}
		for _, seeded := range []string{"blockList", "whiteList"} {
			got, err := os.ReadFile(filepath.Join(targetDir, seeded))
			if err != nil || string(got) != "default-"+seeded {
				t.Fatalf("expected %s to be seeded from defaultsDir, got %q err=%v", seeded, got, err)
			}
		}
	})
}
