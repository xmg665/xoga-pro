package acl

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsReservedOrPrivateIPEmbeddedIPv4(t *testing.T) {
	blocked := []string{
		"::ffff:127.0.0.1",       // IPv4-mapped loopback
		"::ffff:169.254.169.254", // IPv4-mapped metadata
		"::127.0.0.1",            // IPv4-compatible loopback
		"::10.0.0.1",             // IPv4-compatible private
		"64:ff9b::7f00:1",        // NAT64 WKP -> 127.0.0.1
		"64:ff9b::a9fe:a9fe",     // NAT64 WKP -> 169.254.169.254
		"64:ff9b::c0a8:101",      // NAT64 WKP -> 192.168.1.1
		"64:ff9b:1::1",           // local-use NAT64 (always private)
		"64:ff9b:1:ffff::808:808",
		"2002:7f00:1::1",    // 6to4 -> 127.0.0.1
		"2002:a9fe:a9fe::",  // 6to4 -> 169.254.169.254
		"2002:0a00:0001::5", // 6to4 -> 10.0.0.1
		"2002:6440:0001::1", // 6to4 -> 100.64.0.1 (CGNAT)
		"::", "::1", "fc00::1", "fe80::1",
	}
	for _, s := range blocked {
		if !IsReservedOrPrivateIP(netip.MustParseAddr(s)) {
			t.Errorf("expected IsReservedOrPrivateIP(%s) == true", s)
		}
	}
	allowed := []string{
		"64:ff9b::808:808", // NAT64 -> 8.8.8.8
		"2002:808:808::1",  // 6to4 -> 8.8.8.8
		"::ffff:1.1.1.1",   // mapped public
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		if IsReservedOrPrivateIP(netip.MustParseAddr(s)) {
			t.Errorf("expected IsReservedOrPrivateIP(%s) == false", s)
		}
	}
}

func TestBanPrivateIPBlocksNAT64And6to4Literals(t *testing.T) {
	eng := NewEngine(false, "", "", "", nil)
	eng.SetPortAndPrivatePolicy("", true)
	for _, host := range []string{"64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "::ffff:127.0.0.1"} {
		if r := eng.DecideWithPort(host, 80, "", ""); r.Action != ActionBlock || r.RuleName != "ban-private-ip" {
			t.Fatalf("%s: expected ban-private-ip block, got %+v", host, r)
		}
	}
}

func TestRedactOutboundRef(t *testing.T) {
	cases := map[string]string{
		"socks5://user:secret@127.0.0.1:1080":       "socks5://REDACTED@127.0.0.1:1080",
		"ss://aes-128-gcm:secret@example.com:8388":  "ss://REDACTED@example.com:8388",
		"vless://uuid-secret@example.com:443?sni=x": "vless://REDACTED@example.com:443?REDACTED",
		"trojan://example.com:443?password=secret":  "trojan://example.com:443?REDACTED",
		"ss://YWVzLTEyOC1nY206c2VjcmV0":             "ss://REDACTED",
		"user:secret@host:1":                        "REDACTED@host:1",
		"warp-tag":                                  "warp-tag",
		"http://u:p@[2001:db8::1]:8080/path#frag":   "http://REDACTED@[2001:db8::1]:8080/path?REDACTED",
	}
	for in, want := range cases {
		got := redactOutboundRef(in)
		if got != want {
			t.Errorf("redactOutboundRef(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, "secret") {
			t.Errorf("redactOutboundRef(%q) leaked secret: %q", in, got)
		}
	}
}

func TestRoutesTOMLStableZeroRoutesClearsRules(t *testing.T) {
	validTOML := `
[[routes]]
name = "ai-warp"
rules = ["domain:chatgpt.com"]
[[routes.outs]]
type = "socks5"
server = "127.0.0.1"
port = 40000
`
	cases := map[string]string{
		"CommentsOnly":     "# all routes removed\n# [[routes]]\n",
		"EmptyFile":        "",
		"NoMatchingRoutes": "[[routes]]\nname = \"placeholder\"\nrules = []\n",
	}
	i := 0
	for name, cleared := range cases {
		i++
		t.Run(name, func(t *testing.T) {
			rtPath := filepath.Join(t.TempDir(), "routes.toml")
			if err := os.WriteFile(rtPath, []byte(validTOML), 0644); err != nil {
				t.Fatal(err)
			}
			eng := NewEngine(false, "", "", rtPath, nil)
			if r := eng.DecideWithPort("chatgpt.com", 443, "", "tls"); r.Action != ActionProxy {
				t.Fatalf("initial load failed: %+v", r)
			}
			if err := os.WriteFile(rtPath, []byte(cleared), 0644); err != nil {
				t.Fatal(err)
			}
			future := time.Now().Add(time.Duration(10+i) * time.Second)
			_ = os.Chtimes(rtPath, future, future)

			// First observation: may be a partial write, so routes are retained.
			eng.reloadNow(false)
			if r := eng.DecideWithPort("chatgpt.com", 443, "", "tls"); r.Action != ActionProxy {
				t.Fatalf("zero-route file cleared routes on first observation: %+v", r)
			}
			// Second observation with an unchanged file: an intentional clear.
			eng.reloadNow(false)
			if r := eng.DecideWithPort("chatgpt.com", 443, "", "tls"); r.Action != ActionDirect {
				t.Fatalf("stable zero-route routes.toml did not clear routes: %+v", r)
			}
		})
	}
}

func TestRoutesTOMLTruncationThenRecoveryDoesNotClear(t *testing.T) {
	rtPath := filepath.Join(t.TempDir(), "routes.toml")
	validTOML := "[[routes]]\nname = \"ai-warp\"\nrules = [\"domain:chatgpt.com\"]\n[[routes.outs]]\ntype = \"socks5\"\nserver = \"127.0.0.1\"\nport = 40000\n"
	if err := os.WriteFile(rtPath, []byte(validTOML), 0644); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(false, "", "", rtPath, nil)

	// Truncated (0 bytes) observed once...
	_ = os.WriteFile(rtPath, nil, 0644)
	f1 := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(rtPath, f1, f1)
	eng.reloadNow(false)
	// ...then the writer finishes a new valid file before the next check.
	valid2 := strings.Replace(validTOML, "40000", "40001", 1)
	_ = os.WriteFile(rtPath, []byte(valid2), 0644)
	f2 := time.Now().Add(6 * time.Second)
	_ = os.Chtimes(rtPath, f2, f2)
	eng.reloadNow(false)
	r := eng.DecideWithPort("chatgpt.com", 443, "", "tls")
	if r.Action != ActionProxy || r.Outbounds[0].Port != 40001 {
		t.Fatalf("expected updated routes after transient truncation, got %+v", r)
	}

	// A second, different zero-route write must restart the stability window.
	_ = os.WriteFile(rtPath, nil, 0644)
	f3 := time.Now().Add(7 * time.Second)
	_ = os.Chtimes(rtPath, f3, f3)
	eng.reloadNow(false)
	_ = os.WriteFile(rtPath, []byte("# x\n"), 0644)
	f4 := time.Now().Add(8 * time.Second)
	_ = os.Chtimes(rtPath, f4, f4)
	eng.reloadNow(false)
	if r := eng.DecideWithPort("chatgpt.com", 443, "", "tls"); r.Action != ActionProxy {
		t.Fatalf("changing zero-route file must not clear before it is stable: %+v", r)
	}
}
