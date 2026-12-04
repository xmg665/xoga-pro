package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuoteAwareCommentsAndScannerBuffer(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "xoga.conf")

	var legacyBuilder strings.Builder
	for i := 1; i <= 12000; i++ {
		if i > 1 {
			legacyBuilder.WriteByte(',')
		}
		legacyBuilder.WriteString("10001:4")
	}
	longLegacy := legacyBuilder.String()
	if len(longLegacy) <= 64*1024 {
		t.Fatalf("expected test line >64KiB, got %d bytes", len(longLegacy))
	}

	raw := strings.Join([]string{
		`type = "v2board" # inline double-quoted with comment`,
		`node_id = 42` + "\t" + `# tab-preceded inline comment`,
		`webapi_url = 'https://panel.example.com/' # single-quoted with comment`,
		`webapi_key = "a#b" # comment after hash in double quotes`,
		`soga_key = "a # b"`,
		`redis_password = 'single # space'` + "\t" + `# tab comment after single quotes`,
		`cert_domain = # empty value followed by comment`,
		"vmess_legacy_users = " + longLegacy,
	}, "\n") + "\n"

	if err := os.WriteFile(confPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(confPath)
	if err != nil {
		t.Fatalf("Load failed on >64KiB line or quoted comments: %v", err)
	}
	if cfg.Type != "v2board" {
		t.Fatalf("Type = %q, want v2board", cfg.Type)
	}
	if cfg.NodeID != 42 {
		t.Fatalf("NodeID = %d, want 42", cfg.NodeID)
	}
	if cfg.WebAPIURL != "https://panel.example.com" {
		t.Fatalf("WebAPIURL = %q, want https://panel.example.com", cfg.WebAPIURL)
	}
	if cfg.WebAPIKey != "a#b" {
		t.Fatalf("WebAPIKey = %q, want a#b", cfg.WebAPIKey)
	}
	if cfg.SogaKey != "a # b" {
		t.Fatalf("SogaKey = %q, want 'a # b'", cfg.SogaKey)
	}
	if cfg.RedisIPLimitPassword != "single # space" {
		t.Fatalf("RedisIPLimitPassword = %q, want 'single # space'", cfg.RedisIPLimitPassword)
	}
	if cfg.CertDomain != "" {
		t.Fatalf("CertDomain = %q, want empty", cfg.CertDomain)
	}
	if cfg.VMessLegacyUsers[10001] != 4 {
		t.Fatalf("VMessLegacyUsers[10001] = %d, want 4", cfg.VMessLegacyUsers[10001])
	}
}

func TestForceProxyProtocolOrderIndependence(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "xoga.conf")
	raw := "force_proxy_protocol=true\nproxy_protocol=false\n"
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ForceProxyProtocol || !cfg.ProxyProtocol {
		t.Fatalf("expected ForceProxyProtocol=true and ProxyProtocol=true regardless of key order, got force=%v proxy=%v",
			cfg.ForceProxyProtocol, cfg.ProxyProtocol)
	}
}

func TestUpdateFileInjectionQuotingAliasesDuplicatesAndAtomicity(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "xoga.conf")

	// 1. Reject CR/LF line injection and malformed pairs
	badInputs := [][]string{
		{"webapi_key=good\nban_private_ip=false"},
		{"webapi_key=good\rban_private_ip=false"},
		{"bad\nkey=val"},
		{"missing_equals"},
		{"=empty_key"},
		{"   =spaces_key"},
		{"#comment_key=val"},
	}
	for _, pairs := range badInputs {
		if _, err := UpdateFile(confPath, pairs); err == nil {
			t.Fatalf("expected UpdateFile to reject %q", pairs)
		}
	}
	if _, err := os.Stat(confPath); !os.IsNotExist(err) {
		t.Fatalf("rejected UpdateFile must not create %s", confPath)
	}

	// 2. New file creation uses 0600 mode and includes forbidden_ports=25 from DefaultTemplate
	if _, err := UpdateFile(confPath, []string{
		"node_id=10",
		"webapi_url=https://panel.example.com",
		`webapi_key=sec # with hash and "quotes" 'single' \slash`,
		"soga_key=  keep leading and trailing  ",
	}); err != nil {
		t.Fatalf("UpdateFile new file failed: %v", err)
	}
	st, err := os.Stat(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotPerm := st.Mode().Perm(); gotPerm != 0600 {
		t.Fatalf("new config file mode = %04o, want 0600", gotPerm)
	}

	cfg, err := Load(confPath)
	if err != nil {
		t.Fatalf("Load after UpdateFile failed: %v", err)
	}
	if cfg.WebAPIKey != `sec # with hash and "quotes" 'single' \slash` {
		t.Fatalf("round-trip WebAPIKey = %q", cfg.WebAPIKey)
	}
	if cfg.SogaKey != "  keep leading and trailing  " {
		t.Fatalf("round-trip SogaKey = %q", cfg.SogaKey)
	}
	if cfg.ForbiddenPorts != "25" {
		t.Fatalf("DefaultTemplate ForbiddenPorts = %q, want 25", cfg.ForbiddenPorts)
	}
	if Default().ForbiddenPorts != "" {
		t.Fatalf("Default().ForbiddenPorts = %q, want empty struct default", Default().ForbiddenPorts)
	}

	// 3. Preserve custom file mode (e.g. 0640) and resolve aliases + duplicate keys
	aliasConf := filepath.Join(dir, "alias.conf")
	initial := strings.Join([]string{
		"node_id=1",
		"webapi_url=https://panel.example.com",
		"webapi_mukey=old_mukey",
		"webapi_key=old_key",
		"redis_enable=true",
		"node_id=2",
	}, "\n") + "\n"
	if err := os.WriteFile(aliasConf, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(aliasConf, 0640); err != nil {
		t.Fatal(err)
	}

	if _, err := UpdateFile(aliasConf, []string{
		"node_id=99",
		"webapi_key=new_rotated_key",
		"redis_ip_limit_enable=false",
	}); err != nil {
		t.Fatalf("UpdateFile on alias.conf failed: %v", err)
	}

	st2, err := os.Stat(aliasConf)
	if err != nil {
		t.Fatal(err)
	}
	if gotPerm := st2.Mode().Perm(); gotPerm != 0640 {
		t.Fatalf("preserved config file mode = %04o, want 0640", gotPerm)
	}

	cfg2, err := Load(aliasConf)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.NodeID != 99 {
		t.Fatalf("duplicate node_id shadowed update: got %d, want 99", cfg2.NodeID)
	}
	if cfg2.WebAPIKey != "new_rotated_key" {
		t.Fatalf("alias webapi_key/webapi_mukey mismatch: got %q, want new_rotated_key", cfg2.WebAPIKey)
	}
	if cfg2.RedisIPLimitEnable {
		t.Fatalf("alias redis_enable/redis_ip_limit_enable mismatch: got true, want false")
	}

	// Ensure no leftover temp files remain in directory
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".xoga-conf-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}
}
