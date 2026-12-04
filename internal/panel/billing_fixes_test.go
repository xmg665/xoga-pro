package panel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/stats"
)

// #21: legacy PHP SSPanel builds emit numeric fields as JSON strings.
func TestSSPanelAcceptsStringTypedNumbers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/info"):
			_, _ = w.Write([]byte(`{"ret":"1","data":{"node_speedlimit":"10","node_connector":"3","traffic_rate":"2","server":"1.2.3.4;8443;0;tcp","method":"aes-128-gcm","sort":"14","custom_config":[]}}`))
		case strings.HasSuffix(r.URL.Path, "/mod_mu/users"):
			_, _ = w.Write([]byte(`{"ret":"1","data":[
				{"id":"12","uuid":"u-12","passwd":"p12","enable":"1","u":"100","d":"200","transfer_enable":"10000","node_speedlimit":"5","node_connector":"2"},
				{"id":"13","uuid":"u-13","enable":"0","u":0,"d":0,"transfer_enable":0},
				{"id":14,"uuid":"u-14","enable":false},
				{"id":"15","uuid":"u-15","enable":true,"u":"9000","d":"1000","transfer_enable":"10000"}
			]}`))
		case strings.HasSuffix(r.URL.Path, "/users/traffic"):
			_, _ = w.Write([]byte(`{"ret":"1","data":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Type = "sspanel"
	cfg.NodeID = 77
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "k"
	cli := NewSSPanelClient(cfg, srv.Client())

	spec, err := cli.FetchNodeConfig(context.Background())
	if err != nil {
		t.Fatalf("string-typed node info rejected: %v", err)
	}
	if spec.Protocol != "trojan" || spec.ServerPort != 8443 {
		t.Fatalf("unexpected spec: proto=%s port=%d", spec.Protocol, spec.ServerPort)
	}
	users, err := cli.FetchUsers(context.Background())
	if err != nil {
		t.Fatalf("string-typed users rejected: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected only user 12 (13/14 disabled, 15 exhausted), got %+v", users)
	}
	u := users[0]
	if u.ID != 12 || u.SpeedLimit != 5*125000 || u.DeviceLimit != 2 {
		t.Fatalf("unexpected user: %+v", u)
	}
	// remaining = (10000-300)/rate(2)
	if u.RemainBytes != 4850 {
		t.Fatalf("expected remain 4850 with traffic_rate \"2\", got %d", u.RemainBytes)
	}
	// String "ret":"1" acks must count as success (otherwise rollback => double billing).
	if err := cli.PushTraffic(context.Background(), []stats.TrafficDelta{{UserID: 12, Upload: 1}}); err != nil {
		t.Fatalf("string ret ack treated as failure: %v", err)
	}
}

// #22: server_type=auto must reject a node_id that exists under several protocols.
func TestUniProxyAutoRejectsAmbiguousAndBacksOff(t *testing.T) {
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nt := r.URL.Query().Get("node_type")
		if nt == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		probes.Add(1)
		switch nt {
		case "vless":
			_, _ = w.Write([]byte(`{"protocol":"vless","server_port":443}`))
		case "trojan":
			_, _ = w.Write([]byte(`{"protocol":"trojan","server_port":8443}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Type = "v2board"
	cfg.ServerType = "auto"
	cfg.NodeID = 5
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "k"
	cli := NewUniProxyClient(cfg, srv.Client())

	_, err := cli.FetchNodeConfig(context.Background())
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error, got %v", err)
	}
	first := probes.Load()
	if first != int32(len(autoUniProxyProbeTypes)) {
		t.Fatalf("expected one full probe round, got %d probes", first)
	}
	// Subsequent polls while backing off must not spray probes again.
	for i := 0; i < 3; i++ {
		if _, err := cli.FetchNodeConfig(context.Background()); err == nil {
			t.Fatal("expected error during backoff")
		}
	}
	if got := probes.Load(); got != first {
		t.Fatalf("probes sprayed during backoff: %d -> %d", first, got)
	}
}

func TestUniProxyAutoAcceptsAliasMatches(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("node_type") {
		case "vmess", "v2ray":
			_, _ = w.Write([]byte(`{"protocol":"vmess","server_port":10086}`))
		case "":
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Type = "v2board"
	cfg.ServerType = "auto"
	cfg.NodeID = 6
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "k"
	cli := NewUniProxyClient(cfg, srv.Client())
	spec, err := cli.FetchNodeConfig(context.Background())
	if err != nil || spec.Protocol != "vmess" || spec.ServerPort != 10086 {
		t.Fatalf("vmess/v2ray aliases must not be ambiguous: spec=%+v err=%v", spec, err)
	}
}

// #24: local reality=true must only affect VLESS nodes.
func TestRealityOverrideOnlyAppliesToVLESS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/config"):
			if r.URL.Query().Get("node_type") == "trojan" {
				_, _ = w.Write([]byte(`{"protocol":"trojan","server_port":443,"server_name":"t.example.com"}`))
			} else {
				_, _ = w.Write([]byte(`{"protocol":"vless","server_port":443}`))
			}
		case strings.Contains(r.URL.Path, "/info"):
			_, _ = w.Write([]byte(`{"ret":1,"data":{"server":"t.example.com;443;0;tcp","sort":14}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Type = "v2board"
	cfg.ServerType = "trojan"
	cfg.Reality = true
	cfg.RealityDest = "www.apple.com:443"
	cfg.RealityPrivateKey = "priv"
	cfg.NodeID = 1
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "k"

	spec, err := NewUniProxyClient(cfg, srv.Client()).FetchNodeConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if spec.Protocol != "trojan" || spec.TLSMode == 2 || spec.RealityPrivateKey != "" || spec.RealityDest != "" {
		t.Fatalf("reality leaked onto trojan node: %+v", spec)
	}

	cfg.Type = "sspanel"
	ssSpec, err := NewSSPanelClient(cfg, srv.Client()).FetchNodeConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ssSpec.Protocol != "trojan" || ssSpec.TLSMode == 2 || ssSpec.RealityPrivateKey != "" {
		t.Fatalf("reality leaked onto SSPanel trojan node: %+v", ssSpec)
	}

	cfg.Type = "v2board"
	cfg.ServerType = "vless"
	vSpec, err := NewUniProxyClient(cfg, srv.Client()).FetchNodeConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if vSpec.Protocol != "vless" || vSpec.TLSMode != 2 || vSpec.RealityPrivateKey != "priv" || vSpec.RealityDest != "www.apple.com:443" {
		t.Fatalf("reality not applied to vless node: %+v", vSpec)
	}
}

// Low: POST must not be silently converted into a GET by 301/302 redirects.
func TestPushDoesNotFollowMethodChangingRedirect(t *testing.T) {
	var gets, posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/moved") {
			if r.Method == http.MethodGet {
				gets.Add(1)
			} else {
				posts.Add(1)
			}
			_, _ = w.Write([]byte(`{"data":true}`))
			return
		}
		code := http.StatusMovedPermanently
		if strings.Contains(r.URL.RawQuery, "node_type=trojan") {
			code = http.StatusTemporaryRedirect
		}
		http.Redirect(w, r, "/moved"+r.URL.Path+"?"+r.URL.RawQuery, code)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Type = "v2board"
	cfg.ServerType = "vless"
	cfg.NodeID = 1
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "k"
	cli := NewUniProxyClient(cfg, NewKeepAliveHTTPClient(2))
	if err := cli.PushTraffic(context.Background(), []stats.TrafficDelta{{UserID: 1, Upload: 1}}); err == nil {
		t.Fatal("301 on POST must surface as an error, not a silent GET")
	}
	if gets.Load() != 0 {
		t.Fatal("POST was downgraded to GET via redirect")
	}

	// 307 preserves method & body and may still be followed.
	cfg.ServerType = "trojan"
	cli = NewUniProxyClient(cfg, NewKeepAliveHTTPClient(2))
	if err := cli.PushTraffic(context.Background(), []stats.TrafficDelta{{UserID: 1, Upload: 1}}); err != nil {
		t.Fatalf("307 POST redirect failed: %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("expected POST to reach redirect target, got %d", posts.Load())
	}
}

// #23: push errors are classified so the agent knows whether a rollback is safe.
func TestPushErrorDeliveryClassification(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-release // panel received the report but never answers in time
	}))
	defer srv.Close()
	defer close(release)

	cfg := config.Default()
	cfg.Type = "v2board"
	cfg.ServerType = "vless"
	cfg.NodeID = 1
	cfg.WebAPIURL = srv.URL
	cfg.WebAPIKey = "k"
	cli := NewUniProxyClient(cfg, srv.Client())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := cli.PushTraffic(ctx, []stats.TrafficDelta{{UserID: 1, Upload: 1}})
	if !errors.Is(err, ErrDeliveryUnknown) || errors.Is(err, ErrNotDelivered) {
		t.Fatalf("expected ErrDeliveryUnknown for sent-but-unanswered push, got %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected wrapped deadline error, got %v", err)
	}

	ss := NewSSPanelClient(cfg, srv.Client())
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	if err := ss.PushTraffic(ctx2, []stats.TrafficDelta{{UserID: 1, Upload: 1}}); !errors.Is(err, ErrDeliveryUnknown) {
		t.Fatalf("SSPanel: expected ErrDeliveryUnknown, got %v", err)
	}

	// Unreachable panel: provably not delivered.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	cfg2 := *cfg
	cfg2.WebAPIURL = "http://" + addr
	dead := NewUniProxyClient(&cfg2, &http.Client{Timeout: time.Second})
	if err := dead.PushTraffic(context.Background(), []stats.TrafficDelta{{UserID: 1, Upload: 1}}); !errors.Is(err, ErrNotDelivered) {
		t.Fatalf("expected ErrNotDelivered for refused connection, got %v", err)
	}
}
