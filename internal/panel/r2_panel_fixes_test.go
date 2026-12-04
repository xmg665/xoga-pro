package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/stats"
)

func TestR2SSPanelPushTrafficCoalescesDuplicateUserID(t *testing.T) {
	type gotRow struct {
		UserID int   `json:"user_id"`
		U      int64 `json:"u"`
		D      int64 `json:"d"`
	}
	var received []gotRow

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Data []gotRow `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		received = payload.Data
		_, _ = w.Write([]byte(`{"ret":1,"data":"ok"}`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Type = "sspanel"
	cfg.NodeID = 10
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "mukey"

	cli := NewSSPanelClient(cfg, srv.Client())
	err := cli.PushTraffic(context.Background(), []stats.TrafficDelta{
		{UserID: 88, Upload: 500_000, Download: 1_000_000},
		{UserID: 42, Upload: 1000, Download: 2000},
		{UserID: 88, Upload: 15, Download: 25}, // tiny post-kick tail must NOT overwrite 500k/1M!
	})
	if err != nil {
		t.Fatalf("PushTraffic failed: %v", err)
	}
	want := []gotRow{
		{UserID: 88, U: 500_015, D: 1_000_025},
		{UserID: 42, U: 1000, D: 2000},
	}
	if len(received) != len(want) {
		t.Fatalf("expected %d deduplicated rows, got %d: %+v", len(want), len(received), received)
	}
	for i := range want {
		if received[i] != want[i] {
			t.Fatalf("row %d: got %+v, want %+v", i, received[i], want[i])
		}
	}
}

func TestR2RedirectPolicyPortSchemeDowngradeHopsAndReferer(t *testing.T) {
	mustReq := func(method, rawURL string) *http.Request {
		r, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", rawURL, err)
		}
		r.Header.Set("Referer", rawURL)
		return r
	}

	cases := []struct {
		name  string
		via   []string
		next  string
		allow bool
	}{
		{
			name:  "same-https-explicit-port",
			via:   []string{"https://panel.example:8443/a?token=sec"},
			next:  "https://panel.example:8443/b?token=sec",
			allow: true,
		},
		{
			name:  "cross-port-https-blocked",
			via:   []string{"https://panel.example:8443/a?token=sec"},
			next:  "https://panel.example:9000/b?token=sec",
			allow: false,
		},
		{
			name:  "explicit-port-to-default-https-blocked",
			via:   []string{"https://panel.example:8443/a?token=sec"},
			next:  "https://panel.example/b?token=sec",
			allow: false,
		},
		{
			name:  "default-https-to-explicit-443-allowed",
			via:   []string{"https://panel.example/a?token=sec"},
			next:  "https://panel.example:443/b?token=sec",
			allow: true,
		},
		{
			name:  "default-http-to-default-https-upgrade-allowed",
			via:   []string{"http://panel.example/a?token=sec"},
			next:  "https://panel.example/b?token=sec",
			allow: true,
		},
		{
			name:  "explicit-http-80-to-https-443-upgrade-allowed",
			via:   []string{"http://panel.example:80/a?token=sec"},
			next:  "https://panel.example:443/b?token=sec",
			allow: true,
		},
		{
			name:  "explicit-http-8080-to-default-https-blocked",
			via:   []string{"http://panel.example:8080/a?token=sec"},
			next:  "https://panel.example/b?token=sec",
			allow: false,
		},
		{
			name:  "default-http-to-custom-https-8443-blocked",
			via:   []string{"http://panel.example/a?token=sec"},
			next:  "https://panel.example:8443/b?token=sec",
			allow: false,
		},
		{
			name:  "https-to-http-downgrade-blocked",
			via:   []string{"https://panel.example/a?token=sec"},
			next:  "http://panel.example/b?token=sec",
			allow: false,
		},
		{
			name:  "multihop-http-https-http-downgrade-blocked",
			via:   []string{"http://panel.example/a", "https://panel.example/b"},
			next:  "http://panel.example/c",
			allow: false,
		},
		{
			name:  "non-http-scheme-ftp-blocked",
			via:   []string{"https://panel.example/a"},
			next:  "ftp://panel.example/b",
			allow: false,
		},
		{
			name:  "five-hops-allowed",
			via:   []string{"https://panel.example/0", "https://panel.example/1", "https://panel.example/2", "https://panel.example/3", "https://panel.example/4"},
			next:  "https://panel.example/5",
			allow: true,
		},
		{
			name:  "sixth-hop-blocked",
			via:   []string{"https://panel.example/0", "https://panel.example/1", "https://panel.example/2", "https://panel.example/3", "https://panel.example/4", "https://panel.example/5"},
			next:  "https://panel.example/6",
			allow: false,
		},
	}

	// Test both panelCheckRedirect directly and postRedirectSafeClient(&http.Client{}) (custom nil CheckRedirect!)
	postCli := postRedirectSafeClient(&http.Client{})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viaReqs := make([]*http.Request, len(tc.via))
			for i, u := range tc.via {
				viaReqs[i] = mustReq(http.MethodPost, u)
			}
			req1 := mustReq(http.MethodPost, tc.next)
			err1 := panelCheckRedirect(req1, viaReqs)
			if tc.allow && err1 != nil {
				t.Fatalf("panelCheckRedirect rejected allowed redirect: %v", err1)
			}
			if !tc.allow && !errors.Is(err1, http.ErrUseLastResponse) {
				t.Fatalf("panelCheckRedirect expected ErrUseLastResponse, got %v", err1)
			}
			if tc.allow && req1.Header.Get("Referer") != "" {
				t.Fatal("Referer header was not stripped")
			}

			req2 := mustReq(http.MethodPost, tc.next)
			err2 := postCli.CheckRedirect(req2, viaReqs)
			if tc.allow && err2 != nil {
				t.Fatalf("postRedirectSafeClient rejected allowed redirect: %v", err2)
			}
			if !tc.allow && !errors.Is(err2, http.ErrUseLastResponse) {
				t.Fatalf("postRedirectSafeClient expected ErrUseLastResponse, got %v", err2)
			}
		})
	}
}

func TestR2DoTrackedPostResetsWroteOn307Redirect(t *testing.T) {
	// Hop 1 reads the full POST body (so WroteRequest fires with info.Err == nil), sets Connection: close,
	// and responds 307 Temporary Redirect to /hop2 on the same host:port.
	// On the 2nd dial (hop 2), our custom DialContext fails before connecting!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Connection", "close")
		http.Redirect(w, r, "/hop2?"+r.URL.RawQuery, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	var dials atomic.Int32
	makeClient := func() *http.Client {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) >= 2 {
					return nil, errors.New("simulated dial failure on redirect hop 2")
				}
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
			},
		}
		return &http.Client{Transport: tr, Timeout: 2 * time.Second}
	}

	batch := []stats.TrafficDelta{{UserID: 1, Upload: 1024, Download: 2048}}

	// 1. UniProxyClient with custom http.Client (CheckRedirect == nil)
	dials.Store(0)
	uCfg := config.Default()
	uCfg.Type = "v2board"
	uCfg.ServerType = "vless"
	uCfg.NodeID = 1
	uCfg.WebAPIURL = srv.URL
	uCfg.WebAPIKey = "SECRET_UNI_TOK"
	uCli := NewUniProxyClient(uCfg, makeClient())
	uErr := uCli.PushTraffic(context.Background(), batch)
	if !errors.Is(uErr, ErrNotDelivered) || errors.Is(uErr, ErrDeliveryUnknown) {
		t.Fatalf("UniProxy hop-2 dial failure after 307 must be ErrNotDelivered (safe to roll back), got: %v", uErr)
	}
	if strings.Contains(uErr.Error(), "SECRET_UNI_TOK") {
		t.Fatalf("error leaked token: %v", uErr)
	}

	// 2. SSPanelClient with custom http.Client (CheckRedirect == nil)
	dials.Store(0)
	sCfg := config.Default()
	sCfg.Type = "sspanel"
	sCfg.NodeID = 1
	sCfg.WebAPIURL = srv.URL
	sCfg.WebAPIKey = "SECRET_SS_KEY"
	sCli := NewSSPanelClient(sCfg, makeClient())
	sErr := sCli.PushTraffic(context.Background(), batch)
	if !errors.Is(sErr, ErrNotDelivered) || errors.Is(sErr, ErrDeliveryUnknown) {
		t.Fatalf("SSPanel hop-2 dial failure after 307 must be ErrNotDelivered (safe to roll back), got: %v", sErr)
	}
	if strings.Contains(sErr.Error(), "SECRET_SS_KEY") {
		t.Fatalf("error leaked key: %v", sErr)
	}

	// 3. Converse: Hop 1 returns 307, Hop 2 DOES receive the full POST body and then stalls past deadline -> ErrDeliveryUnknown!
	stallDone := make(chan struct{})
	srvStall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if !strings.HasPrefix(r.URL.Path, "/hop2") {
			http.Redirect(w, r, "/hop2?"+r.URL.RawQuery, http.StatusPermanentRedirect)
			return
		}
		<-stallDone
	}))
	defer func() {
		close(stallDone)
		srvStall.Close()
	}()

	uCfg2 := *uCfg
	uCfg2.WebAPIURL = srvStall.URL
	uCli2 := NewUniProxyClient(&uCfg2, &http.Client{})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err2 := uCli2.PushTraffic(ctx, batch)
	if !errors.Is(err2, ErrDeliveryUnknown) || errors.Is(err2, ErrNotDelivered) {
		t.Fatalf("expected ErrDeliveryUnknown when hop 2 received POST body then timed out, got: %v", err2)
	}
}

func TestR2RedactSecretsUnicodeHTMLURLSemicolonAndNestedError(t *testing.T) {
	// 1. Invalid UTF-8 bytes + Turkish İ / Kelvin K + HTML &amp; entities in redactQuerySecrets
	rawBody := "\xff\xfe\xfd İİİKKK <a href=\"https://panel.test/api?Token=SEC_TOK1&amp;KEY=SEC_KEY2&amp;access_token=SEC_ACC3;MuKey=SEC_MU4&amp;node_id=9\">err</a>"
	redacted := redactQuerySecrets(rawBody)
	for _, secret := range []string{"SEC_TOK1", "SEC_KEY2", "SEC_ACC3", "SEC_MU4"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redactQuerySecrets leaked %s in %q", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "&amp;node_id=9") {
		t.Fatalf("redactQuerySecrets corrupted non-secret HTML param: %q", redacted)
	}

	// 2. redactURL: userinfo password, case-insensitive params, `;` separator (Go 1.17+ ParseQuery error), bad `%` escape
	urlCases := []struct {
		raw     string
		secrets []string
		keep    string
	}{
		{
			raw:     "https://admin:USER_PW_123@panel.test:8443/api?Token=TOK_1&KEY=KEY_2&MuKey=MU_3&access_token=ACC_4&node_id=7",
			secrets: []string{"USER_PW_123", "TOK_1", "KEY_2", "MU_3", "ACC_4"},
			keep:    "node_id=7",
		},
		{
			raw:     "https://panel.test/api?node_id=7;token=SEMI_TOK_1;KEY=SEMI_KEY_2",
			secrets: []string{"SEMI_TOK_1", "SEMI_KEY_2"},
			keep:    "node_id=7",
		},
		{
			raw:     "https://panel.test/api?bad=%ZZ&Token=BADPCT_TOK_1&node_id=7",
			secrets: []string{"BADPCT_TOK_1"},
			keep:    "node_id=7",
		},
	}
	for _, tc := range urlCases {
		got := redactURL(tc.raw)
		for _, s := range tc.secrets {
			if strings.Contains(got, s) {
				t.Fatalf("redactURL(%q) leaked %q -> %q", tc.raw, s, got)
			}
		}
		if !strings.Contains(got, tc.keep) {
			t.Fatalf("redactURL(%q) lost %q -> %q", tc.raw, tc.keep, got)
		}
	}

	// 3. RedactError recursive *url.Error redaction + preserving sentinel errors
	innerUE := &url.Error{
		Op:  "parse",
		URL: "https://user:INNER_PW@panel.test/hop2?KEY=INNER_KEY;token=INNER_SEMI",
		Err: fmt.Errorf("bad location https://panel.test/hop3?access_token=LEAF_TOK: %w", context.DeadlineExceeded),
	}
	outerUE := &url.Error{
		Op:  "Post",
		URL: "https://panel.test/hop1?Token=OUTER_TOK",
		Err: innerUE,
	}
	joined := fmt.Errorf("%w: %w", ErrNotDelivered, outerUE)
	gotErr := RedactError(RedactError(errors.Join(joined, errors.New("tail ?key=JOIN_SECRET"))))
	errStr := gotErr.Error()
	for _, s := range []string{"INNER_PW", "INNER_KEY", "INNER_SEMI", "LEAF_TOK", "OUTER_TOK", "JOIN_SECRET"} {
		if strings.Contains(errStr, s) {
			t.Fatalf("RedactError leaked %q in %q", s, errStr)
		}
	}
	if !errors.Is(gotErr, ErrNotDelivered) || !errors.Is(gotErr, context.DeadlineExceeded) {
		t.Fatalf("RedactError broke errors.Is chain: %v", gotErr)
	}
	var extracted *url.Error
	if !errors.As(gotErr, &extracted) || strings.Contains(extracted.URL, "OUTER_TOK") {
		t.Fatalf("nested *url.Error still held unredacted URL: %+v", extracted)
	}
}

func TestR2TruncateMsgBoundsLargeInputAndUTF8RuneBoundary(t *testing.T) {
	// Test every prefix length around 200 and 1024 with 3-byte ('中') and 4-byte ('🚀') UTF-8 runes!
	for pad := 0; pad < 8; pad++ {
		var buf bytes.Buffer
		buf.WriteString(strings.Repeat("a", pad))
		buf.WriteString("?token=SUPER_SECRET_VALUE ")
		for buf.Len() < 1200 {
			buf.WriteString("中文🚀")
		}
		// Pad up to 1 MiB to ensure bounded input slicing before string/Fields conversion.
		buf.Write(bytes.Repeat([]byte("x "), 512*1024))

		got := truncateMsg(buf.Bytes())
		if !utf8.ValidString(got) {
			t.Fatalf("pad=%d: truncateMsg produced invalid UTF-8: %q", pad, got)
		}
		if strings.Contains(got, "SUPER_SECRET_VALUE") {
			t.Fatalf("pad=%d: truncateMsg leaked secret: %q", pad, got)
		}
		if !strings.HasSuffix(got, "...") {
			t.Fatalf("pad=%d: expected ellipsis suffix, got %q", pad, got)
		}
		if len(got) > 203 {
			t.Fatalf("pad=%d: output exceeded 200+3 bytes: len=%d", pad, len(got))
		}
	}
}

func TestR2LinuxProcStatCPUNoGuestDoubleCountFirstSampleAndRegression(t *testing.T) {
	// 1. First sample since process start (prevTotal == 0): must record baseline (excluding fields[9..10]) and return 0!
	// fields: user=50000 nice=1000 sys=10000 idle=400000 iowait=5000 irq=500 softirq=500 steal=1000 | guest=20000 guest_nice=500
	// sum(fields[1..8]) = 50000+1000+10000+400000+5000+500+500+1000 = 468000; idle+iowait = 405000
	pct, tot1, idle1, ok := parseProcStatCPU("cpu  50000 1000 10000 400000 5000 500 500 1000 20000 500", 0, 0, 0)
	if !ok || pct != 0 || tot1 != 468000 || idle1 != 405000 {
		t.Fatalf("first sample unexpected: pct=%v tot=%d idle=%d ok=%v", pct, tot1, idle1, ok)
	}

	// 2. Second sample: 200 user jiffies (100 of which were guest) + 800 idle jiffies = 1000 total jiffies => exact 20.0% CPU!
	// (Old code double-counted guest +100 => 300/1100 = 27.27%!)
	pct2, tot2, idle2, ok := parseProcStatCPU("cpu  50200 1000 10000 400800 5000 500 500 1000 20100 500", tot1, idle1, pct)
	if !ok || math.Abs(pct2-20.0) > 1e-9 || tot2 != 469000 || idle2 != 405800 {
		t.Fatalf("second sample unexpected (guest double-counted?): pct=%v (want 20.0) tot=%d idle=%d", pct2, tot2, idle2)
	}

	// 3. NO_HZ tickless idle counter regression (`idle < prevIdle` while `total > prevTotal`): must NOT wrap uint64!
	pct3, tot3, idle3, ok := parseProcStatCPU("cpu  50210 1000 10000 400798 5000 500 500 1000 20100 500", tot2, idle2, pct2)
	if !ok || math.Abs(pct3-20.0) > 1e-9 || tot3 != 469008 || idle3 != 405798 {
		t.Fatalf("NO_HZ idle regression failed: pct=%v tot=%d idle=%d", pct3, tot3, idle3)
	}

	// 4. CPU hotplug offline (`total <= prevTotal`): must NOT wrap uint64, updates baseline cleanly!
	pct4, tot4, idle4, ok := parseProcStatCPU("cpu  30000 500 5000 200000 2000 200 200 100 10000 100", tot3, idle3, pct3)
	if !ok || math.Abs(pct4-20.0) > 1e-9 || tot4 != 238000 || idle4 != 202000 {
		t.Fatalf("CPU hotplug total regression failed: pct=%v tot=%d idle=%d", pct4, tot4, idle4)
	}

	// 5. Next normal sample after hotplug resumes accurate delta calculation (50 busy + 50 idle = 50%!).
	pct5, _, _, ok := parseProcStatCPU("cpu  30050 500 5000 200050 2000 200 200 100 10050 100", tot4, idle4, pct4)
	if !ok || math.Abs(pct5-50.0) > 1e-9 {
		t.Fatalf("post-hotplug delta failed: pct=%v (want 50.0)", pct5)
	}
}
