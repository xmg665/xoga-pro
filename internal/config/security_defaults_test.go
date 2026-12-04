package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBanPrivateIPDefaultsTrueAndExplicitFalseWorks(t *testing.T) {
	if !Default().BanPrivateIP {
		t.Fatal("ban_private_ip must default to true")
	}
	dir := t.TempDir()
	write := func(name, body string) *Config {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if cfg := write("a.conf", "node_id=1\n"); !cfg.BanPrivateIP {
		t.Fatal("ban_private_ip must default to true when unset")
	}
	if cfg := write("b.conf", "ban_private_ip=false\n"); cfg.BanPrivateIP {
		t.Fatal("explicit ban_private_ip=false must be honored")
	}
	if cfg := write("c.conf", "ban_private_ip=\n"); !cfg.BanPrivateIP {
		t.Fatal("empty ban_private_ip must keep the safe default")
	}
}

func TestProxyProtocolTrustedCIDRsAndPprofKeys(t *testing.T) {
	cfg := Default()
	if len(cfg.ProxyProtocolTrustedCIDRs) != 0 || cfg.PprofAllowNonLoopback {
		t.Fatal("new security keys must default to empty/false")
	}
	cfg.ApplyKV("proxy_protocol_trusted_cidrs", " 203.0.113.10/32, ,10.0.0.0/8 ")
	if len(cfg.ProxyProtocolTrustedCIDRs) != 2 || cfg.ProxyProtocolTrustedCIDRs[0] != "203.0.113.10/32" || cfg.ProxyProtocolTrustedCIDRs[1] != "10.0.0.0/8" {
		t.Fatalf("unexpected proxy_protocol_trusted_cidrs: %v", cfg.ProxyProtocolTrustedCIDRs)
	}
	cfg.ApplyKV("pprof_allow_non_loopback", "true")
	if !cfg.PprofAllowNonLoopback {
		t.Fatal("pprof_allow_non_loopback not applied")
	}

	t.Setenv("XOGA_PROXY_PROTOCOL_TRUSTED_CIDRS", "192.0.2.1")
	t.Setenv("BAN_PRIVATE_IP", "false")
	env := Default()
	env.ApplyEnv()
	if len(env.ProxyProtocolTrustedCIDRs) != 1 || env.ProxyProtocolTrustedCIDRs[0] != "192.0.2.1" {
		t.Fatalf("env proxy_protocol_trusted_cidrs not applied: %v", env.ProxyProtocolTrustedCIDRs)
	}
	if env.BanPrivateIP {
		t.Fatal("env BAN_PRIVATE_IP=false not applied")
	}
}
