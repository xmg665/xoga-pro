package acl

import (
	"strings"
	"testing"
)

func TestR2RedactOutboundRefBase64ShareLinksWithFragmentQueryAndPath(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		secret string
	}{
		{
			in:     "ss://YWVzLTI1Ni1nY206c3VwZXItc2VjcmV0LXBhc3M=#HK-Node",
			want:   "ss://REDACTED?REDACTED",
			secret: "YWVzLTI1Ni1nY206",
		},
		{
			in:     "ss://YWVzLTI1Ni1nY206c3VwZXItc2VjcmV0LXBhc3M=?plugin=obfs-local#HK-Node",
			want:   "ss://REDACTED?REDACTED",
			secret: "YWVzLTI1Ni1nY206",
		},
		{
			in:     "ss://YWVzLTI1Ni1nY206c3VwZXItc2VjcmV0LXBhc3M=/?plugin=v2ray-plugin",
			want:   "ss://REDACTED?REDACTED",
			secret: "YWVzLTI1Ni1nY206",
		},
		{
			in:     "vmess://eyJ2IjoiMiIsImlkIjoic2VjcmV0LXV1aWQifQ==?remarks=hk",
			want:   "vmess://REDACTED?REDACTED",
			secret: "eyJ2IjoiMiIsImlk",
		},
		{
			in:     "vmess://eyJ2IjoiMiIsImlkIjoic2VjcmV0LXV1aWQifQ==#hk-vmess",
			want:   "vmess://REDACTED?REDACTED",
			secret: "eyJ2IjoiMiIsImlk",
		},
		{
			in:     "ssr://MTI3LjAuMC4xOjgzODg6b3JpZ2luOmFlcy0yNTYtY2ZiOnBsYWluOnBhc3M/?obfsparam=xxx#tag",
			want:   "ssr://REDACTED?REDACTED",
			secret: "MTI3LjAuMC4xOjgzODg",
		},
		{
			in:     "direct://?strategy=ipv6_only&v6=2001:db8::1",
			want:   "direct://?REDACTED",
			secret: "2001:db8::1",
		},
	}

	for _, tc := range cases {
		got := redactOutboundRef(tc.in)
		if got != tc.want {
			t.Fatalf("redactOutboundRef(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, tc.secret) {
			t.Fatalf("redactOutboundRef(%q) leaked %q: %q", tc.in, tc.secret, got)
		}
	}
}

func TestR3RedactOutboundRefStandardBase64SlashNoLeak(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		secrets []string
	}{
		{
			in:      "vmess://eyJ2IjoiMiIsImlkIjoic2VjcmV0L3V1aWQ9PSJ9",
			want:    "vmess://REDACTED",
			secrets: []string{"eyJ2", "V1aWQ9PSJ9", "/V1aWQ"},
		},
		{
			in:      "vmess://eyJ2IjoiMiIsImlkIjoic2VjcmV0L3V1aWQ9PSJ9#HK-Node",
			want:    "vmess://REDACTED?REDACTED",
			secrets: []string{"eyJ2", "V1aWQ9PSJ9", "HK-Node"},
		},
		{
			in:      "vmess://eyJ2IjoiMiIsImlkIjoic2VjcmV0L3BhcnQxL3BhcnQyIn0=?remarks=hk",
			want:    "vmess://REDACTED?REDACTED",
			secrets: []string{"eyJ2", "cGFydDE", "cGFydDI", "remarks"},
		},
		{
			in:      "ss://YWVzLTI1Ni1nY206c3VwZXIvc2VjcmV0L3Bhc3M=",
			want:    "ss://REDACTED",
			secrets: []string{"YWVz", "c2VjcmV0", "cGFzcz0="},
		},
		{
			in:      "ss://YWVzLTI1Ni1nY206c3VwZXIvc2VjcmV0L3Bhc3M=/?plugin=v2ray-plugin#HK",
			want:    "ss://REDACTED?REDACTED",
			secrets: []string{"YWVz", "c2VjcmV0", "L3Bhc3M", "v2ray-plugin", "HK"},
		},
		{
			in:      "ssr://MTI3LjAuMC4xOjgzODg6b3JpZ2luOmFlcy0yNTYtY2ZiOnBsYWluOnBhL3Nz/?obfsparam=xxx#tag",
			want:    "ssr://REDACTED?REDACTED",
			secrets: []string{"MTI3", "M3Nz", "obfsparam", "tag"},
		},
		{
			in:      "ss:///+8xLeadingSlashSecretPayload==",
			want:    "ss://REDACTED",
			secrets: []string{"+8xLeading", "SecretPayload"},
		},
	}

	for _, tc := range cases {
		got := redactOutboundRef(tc.in)
		if got != tc.want {
			t.Fatalf("redactOutboundRef(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, sec := range tc.secrets {
			if strings.Contains(got, sec) {
				t.Fatalf("redactOutboundRef(%q) leaked %q in %q", tc.in, sec, got)
			}
		}
	}
}
