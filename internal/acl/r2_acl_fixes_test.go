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
			want:   "ss://REDACTED/?REDACTED",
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
			want:   "ssr://REDACTED/?REDACTED",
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
