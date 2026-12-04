package panel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/stats"
)

// ErrNotModified indicates the panel returned HTTP 304 Not Modified via ETag short-circuiting.
var ErrNotModified = errors.New("panel resource not modified (304)")

// NodeSpec represents normalized inbound server parameters pulled from the panel.
type NodeSpec struct {
	Protocol       string // vless, vmess, trojan, shadowsocks, hysteria2, anytls
	ListenIP       string
	ServerPort     int
	Network        string // tcp, ws, quic
	WSPath         string
	WSHost         string
	Cipher         string // aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm
	ServerKey      string // Shadowsocks-2022 base64 PSK
	TLSMode        int    // 0: none, 1: tls, 2: reality
	ServerName     string
	Flow           string // e.g. xtls-rprx-vision
	PullInterval   int
	PushInterval   int
	Routes         []acl.DynamicRoute
	ConfigChecksum string

	// REALITY parameters (`tls == 2` or `security=reality`)
	RealityDest        string
	RealityPrivateKey  string
	RealityShortIDs    []string
	RealityServerNames []string

	// Hysteria 2 parameters (`hysteria` / `hysteria2` / `hy2`)
	Hy2UpMbps         int
	Hy2DownMbps       int
	Hy2Obfs           string
	Hy2ObfsPassword   string
	Hy2IgnoreClientBW bool

	// AnyTLS parameters (`anytls`)
	AnyTLSPaddingScheme string
}

// SystemStatus holds lightweight host resource metrics reported to the panel.
type SystemStatus struct {
	CPU       float64
	MemTotal  uint64
	MemUsed   uint64
	SwapTotal uint64
	SwapUsed  uint64
	DiskTotal uint64
	DiskUsed  uint64
	LoadAvg   string
	UptimeSec uint64
}

// parseProcStatCPU computes CPU usage percentage from a Linux `/proc/stat` aggregate `cpu` line.
// Only fields[1..min(len-1, 8)] (`user..steal`) are summed because Linux already accounts `guest`
// (fields[9]) inside `user` and `guest_nice` (fields[10]) inside `nice`.
func parseProcStatCPU(line string, prevTotal, prevIdle uint64, fallbackCPU float64) (cpuPct float64, nextTotal, nextIdle uint64, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return fallbackCPU, prevTotal, prevIdle, false
	}
	lastIdx := min(len(fields)-1, 8)
	var total, idle uint64
	for i := 1; i <= lastIdx; i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return fallbackCPU, prevTotal, prevIdle, false
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	// First sample since process start (prevTotal == 0) or NO_HZ / CPU hotplug counter regression:
	// record the new baseline without reporting boot-lifetime averages or uint64 wraparound spikes.
	if prevTotal == 0 || total <= prevTotal || idle < prevIdle {
		return fallbackCPU, total, idle, true
	}
	dTotal := total - prevTotal
	dIdle := idle - prevIdle
	if dIdle > dTotal {
		return fallbackCPU, total, idle, true
	}
	pct := float64(dTotal-dIdle) * 100.0 / float64(dTotal)
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	return pct, total, idle, true
}

// AliveList captures cluster-wide active device state returned by `/alivelist`
// (either IP slices from V2Board or integer device counts from Xboard / NewV2Board).
type AliveList struct {
	IPs    map[int][]string
	Counts map[int]int
}

// Client abstracts communication with V2Board/Xboard (UniProxy) and SSPanel (mod_mu).
type Client interface {
	Name() string
	FetchNodeConfig(ctx context.Context) (*NodeSpec, error)
	FetchUsers(ctx context.Context) ([]stats.SyncUserSpec, error)
	FetchAliveList(ctx context.Context) (*AliveList, error)
	PushTraffic(ctx context.Context, batch []stats.TrafficDelta) error
	PushAlive(ctx context.Context, alive map[int][]string) error
	PushStatus(ctx context.Context, st SystemStatus) error
	ClearNodeConfigETag()
}

func NewClient(cfg *config.Config) (Client, error) {
	return NewClientWithHTTP(cfg, NewKeepAliveHTTPClient(4))
}

func NewClientWithHTTP(cfg *config.Config, httpCli *http.Client) (Client, error) {
	if httpCli == nil {
		httpCli = NewKeepAliveHTTPClient(4)
	}
	switch cfg.NormalizedPanelType() {
	case "uniproxy":
		return NewUniProxyClient(cfg, httpCli), nil
	case "sspanel":
		return NewSSPanelClient(cfg, httpCli), nil
	default:
		return nil, fmt.Errorf("unsupported panel type: %s", cfg.Type)
	}
}

const maxPanelRedirectHops = 5

func effectiveURLPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func panelCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) > maxPanelRedirectHops {
		return http.ErrUseLastResponse
	}
	if req == nil || req.URL == nil || via[0] == nil || via[0].URL == nil {
		return http.ErrUseLastResponse
	}
	orig := via[0].URL
	target := req.URL
	origScheme := strings.ToLower(orig.Scheme)
	targetScheme := strings.ToLower(target.Scheme)
	if (origScheme != "http" && origScheme != "https") || (targetScheme != "http" && targetScheme != "https") {
		return http.ErrUseLastResponse
	}
	prevURL := via[len(via)-1].URL
	if (origScheme == "https" || (prevURL != nil && strings.EqualFold(prevURL.Scheme, "https"))) && targetScheme != "https" {
		return http.ErrUseLastResponse
	}
	origHost := orig.Hostname()
	if origHost == "" || !strings.EqualFold(target.Hostname(), origHost) {
		return http.ErrUseLastResponse
	}
	origPort := effectiveURLPort(orig)
	targetPort := effectiveURLPort(target)
	if origPort == "" || targetPort == "" {
		return http.ErrUseLastResponse
	}
	samePort := origPort == targetPort
	defaultHTTPSUpgrade := origScheme == "http" && targetScheme == "https" && origPort == "80" && targetPort == "443"
	if !samePort && !defaultHTTPSUpgrade {
		return http.ErrUseLastResponse
	}
	req.Header.Del("Referer")
	return nil
}

func getRedirectSafeClient(base *http.Client) *http.Client {
	if base == nil {
		return NewKeepAliveHTTPClient(2)
	}
	if base.CheckRedirect != nil {
		return base
	}
	cp := *base
	cp.CheckRedirect = panelCheckRedirect
	return &cp
}

// NewKeepAliveHTTPClient constructs a low-memory HTTP/1.1 & HTTP/2 client reusing persistent
// TCP/TLS connections across polling ticks so multi-node instances avoid repeated TLS handshakes.
func NewKeepAliveHTTPClient(maxPerHost int) *http.Client {
	if maxPerHost < 2 {
		maxPerHost = 2
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 60 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxPerHost * 2,
		MaxIdleConnsPerHost:   maxPerHost,
		IdleConnTimeout:       120 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ReadBufferSize:        8 * 1024,
		WriteBufferSize:       8 * 1024,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       45 * time.Second,
		CheckRedirect: panelCheckRedirect,
	}
}
