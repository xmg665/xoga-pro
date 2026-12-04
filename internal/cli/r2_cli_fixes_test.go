package cli

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cliTestEnv struct {
	confDir  string
	binDir   string
	unitDir  string
	usrBin   string
	localBin string
	logFile  string
}

func setupCLITestEnv(t *testing.T, mockScriptBody string) *cliTestEnv {
	t.Helper()
	base := t.TempDir()
	env := &cliTestEnv{
		confDir:  filepath.Join(base, "etc-xoga"),
		binDir:   filepath.Join(base, "usr-local-xoga"),
		unitDir:  filepath.Join(base, "systemd"),
		usrBin:   filepath.Join(base, "usr-bin", "xoga"),
		localBin: filepath.Join(base, "usr-local-bin", "xoga"),
		logFile:  filepath.Join(base, "systemctl.log"),
	}
	for _, d := range []string{env.confDir, env.binDir, env.unitDir, filepath.Dir(env.usrBin), filepath.Dir(env.localBin)} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	fakeBinDir := filepath.Join(base, "fakebin")
	if err := os.MkdirAll(fakeBinDir, 0755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(fakeBinDir, "systemctl")
	script := "#!/bin/sh\necho \"$@\" >> \"" + env.logFile + "\"\n" + mockScriptBody + "\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	origConfDir := defaultConfigDir
	origBinDir := defaultBinDir
	origUnitDir := systemdUnitDir
	origSymlinks := binSymlinks

	defaultConfigDir = env.confDir
	defaultBinDir = env.binDir
	systemdUnitDir = env.unitDir
	binSymlinks = []string{env.usrBin, env.localBin}

	t.Cleanup(func() {
		defaultConfigDir = origConfDir
		defaultBinDir = origBinDir
		systemdUnitDir = origUnitDir
		binSymlinks = origSymlinks
	})
	return env
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return out
}

func readSystemctlCalls(t *testing.T, logFile string) []string {
	t.Helper()
	data, err := os.ReadFile(logFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

func TestMenuUninstallCancelStaysInMenuAndOptions10And11SurfaceErrors(t *testing.T) {
	env := setupCLITestEnv(t, `
if [ "$1" = "disable" ]; then
  echo "simulated disable failure" >&2
  exit 1
fi
exit 0
`)
	defaultConf := filepath.Join(env.confDir, "xoga.conf")
	if err := os.WriteFile(defaultConf, []byte("node_id=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	targetBin := filepath.Join(env.binDir, "xoga")
	if err := os.WriteFile(targetBin, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetBin, env.usrBin); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetBin, env.localBin); err != nil {
		t.Fatal(err)
	}

	// Single buffered stream:
	// "2\n" -> uninstall
	// "n\n" -> cancel uninstall
	// "\n"  -> press enter to return to menu
	// "10\nmissing_inst\n\n" -> enable missing_inst (must surface missing .conf error)
	// "11\nxoga\n\n" -> disable xoga (must surface systemctl error)
	// "12\n\n" -> print version summary (proves menu stayed alive!)
	// "0\n" -> exit menu cleanly
	input := "2\nn\n\n10\nmissing_inst\n\n11\nxoga\n\n12\n\n0\n"
	out := captureStdout(t, func() {
		runInteractiveMenu(bufio.NewReader(strings.NewReader(input)))
	})

	if !strings.Contains(out, "已取消卸载") {
		t.Fatalf("expected cancel message in output: %q", out)
	}
	if !strings.Contains(out, "missing_inst.conf 不存在") {
		t.Fatalf("expected option 10 to surface missing .conf error: %q", out)
	}
	if !strings.Contains(out, "exit status 1") {
		t.Fatalf("expected option 11 to surface disable error: %q", out)
	}
	if _, err := os.Stat(defaultConf); err != nil {
		t.Fatalf("cancelled uninstall must not delete %s: %v", defaultConf, err)
	}

	// Confirming uninstall removes configs, binaries, systemd units, and both symlinks.
	_ = os.WriteFile(filepath.Join(env.unitDir, "xoga.service"), []byte("[Unit]\n"), 0644)
	_ = os.WriteFile(filepath.Join(env.unitDir, "xoga@.service"), []byte("[Unit]\n"), 0644)
	uninstalled, code := RunUninstallWithReader(bufio.NewReader(strings.NewReader("y\n")))
	if !uninstalled || code != 0 {
		t.Fatalf("expected confirmed uninstall=(true, 0), got (%v, %d)", uninstalled, code)
	}
	for _, p := range []string{env.confDir, env.binDir, env.usrBin, env.localBin} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed on uninstall, err=%v", p, err)
		}
	}
}

func TestTrimmedDefaultGuardsAndMalformedConfigRejection(t *testing.T) {
	env := setupCLITestEnv(t, "exit 0")

	defaultConf := filepath.Join(env.confDir, "xoga.conf")
	if err := os.WriteFile(defaultConf, []byte("node_id=1\nwebapi_key=TOP_SECRET_DEFAULT\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hk2Conf := filepath.Join(env.confDir, "hk2.conf")
	if err := os.WriteFile(hk2Conf, []byte("node_id=2\nwebapi_key=TOP_SECRET_HK2\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. CreateInstance must reject "default", " default ", "xoga", " xoga "
	for _, badName := range []string{"default", " default ", "xoga", " xoga "} {
		if err := CreateInstance([]string{badName}); err == nil {
			t.Fatalf("CreateInstance(%q) must be rejected", badName)
		}
	}

	// 2. RemoveInstances must trim before checking "xoga" / "default"
	for _, badRm := range [][]string{{"xoga"}, {" xoga "}, {"default"}, {" default "}, {"   "}, {"hk2", " xoga "}} {
		if err := RemoveInstances(badRm); err == nil {
			t.Fatalf("RemoveInstances(%q) must be rejected", badRm)
		}
	}
	if _, err := os.Stat(defaultConf); err != nil {
		t.Fatalf("default xoga.conf must remain intact: %v", err)
	}
	if _, err := os.Stat(hk2Conf); err != nil {
		t.Fatalf("hk2.conf must remain intact when batch remove contains invalid entry: %v", err)
	}

	// 3. HandleConfigCmd must reject typo / empty-key args and NEVER leak secrets
	out := captureStdout(t, func() {
		for _, badArgs := range [][]string{
			{"hk2", "typo"},
			{"hk2", "=val"},
			{"hk2", "   =val"},
			{"=val"},
			{"node_id=2", "typo"},
		} {
			if err := HandleConfigCmd(badArgs); err == nil {
				t.Errorf("HandleConfigCmd(%q) must return error", badArgs)
			}
		}
	})
	if strings.Contains(out, "TOP_SECRET") {
		t.Fatalf("HandleConfigCmd leaked config secrets on malformed input: %q", out)
	}

	// 4. CreateInstance rejects malformed kv pairs without creating file or restarting
	for _, badNew := range [][]string{
		{"hk3", "typo"},
		{"hk3", "=123"},
		{"hk3", "  =123"},
	} {
		if err := CreateInstance(badNew); err == nil {
			t.Fatalf("CreateInstance(%q) must return error", badNew)
		}
	}
	if _, err := os.Stat(filepath.Join(env.confDir, "hk3.conf")); !os.IsNotExist(err) {
		t.Fatalf("failed CreateInstance must not create hk3.conf")
	}

	// CreateInstance with no kv pairs enables unit but does NOT restart
	_ = os.Remove(env.logFile)
	if err := CreateInstance([]string{"hk3"}); err != nil {
		t.Fatalf("CreateInstance(hk3) failed: %v", err)
	}
	for _, call := range readSystemctlCalls(t, env.logFile) {
		if strings.HasPrefix(call, "restart ") {
			t.Fatalf("CreateInstance with empty pairs must not restart unit, got calls: %v", call)
		}
	}

	// 5. LifecycleAction("enable", "nonexistent") must fail when .conf does not exist
	if err := LifecycleAction("enable", "nonexistent"); err == nil {
		t.Fatal("LifecycleAction(enable, nonexistent) must fail when .conf is missing")
	}
}

func TestRenameInstancePreservesIsEnabledAndChecksSystemctlErrors(t *testing.T) {
	// Case 1: Disabled and inactive instance must NOT be force-enabled on rename
	env1 := setupCLITestEnv(t, `
case "$1" in
  is-enabled) exit 1 ;;
  is-active) echo "inactive"; exit 3 ;;
  *) exit 0 ;;
esac
`)
	oldConf := filepath.Join(env1.confDir, "disabled1.conf")
	if err := os.WriteFile(oldConf, []byte("node_id=10\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RenameInstance("disabled1", "disabled2"); err != nil {
		t.Fatalf("RenameInstance disabled failed: %v", err)
	}
	for _, call := range readSystemctlCalls(t, env1.logFile) {
		if strings.HasPrefix(call, "enable ") || strings.HasPrefix(call, "start ") {
			t.Fatalf("disabled/inactive rename must not enable or start new unit, saw: %q", call)
		}
	}

	// Case 2: Enabled and active instance preserves both enabled and active states
	env2 := setupCLITestEnv(t, `
case "$1" in
  is-enabled) exit 0 ;;
  is-active) echo "active"; exit 0 ;;
  *) exit 0 ;;
esac
`)
	if err := os.WriteFile(filepath.Join(env2.confDir, "act1.conf"), []byte("node_id=20\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RenameInstance("act1", "act2"); err != nil {
		t.Fatalf("RenameInstance active+enabled failed: %v", err)
	}
	calls2 := strings.Join(readSystemctlCalls(t, env2.logFile), "\n")
	if !strings.Contains(calls2, "enable xoga@act2.service") || !strings.Contains(calls2, "start xoga@act2.service") {
		t.Fatalf("expected enable and start on new unit, got:\n%s", calls2)
	}

	// Case 3: systemctl failure on enable/stop is surfaced as error
	env3 := setupCLITestEnv(t, `
case "$1" in
  is-enabled) exit 0 ;;
  is-active) echo "active"; exit 0 ;;
  stop) echo "stop denied" >&2; exit 1 ;;
  *) exit 0 ;;
esac
`)
	stopConf := filepath.Join(env3.confDir, "fail1.conf")
	if err := os.WriteFile(stopConf, []byte("node_id=30\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RenameInstance("fail1", "fail2"); err == nil {
		t.Fatal("expected RenameInstance to surface systemctl stop failure")
	}
	if _, err := os.Stat(stopConf); err != nil {
		t.Fatalf("failed stop must leave original config in place: %v", err)
	}
}
