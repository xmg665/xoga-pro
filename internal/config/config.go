package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultConfigDir  = "/etc/xoga"
	DefaultConfigPath = "/etc/xoga/xoga.conf"
	DefaultBinDir     = "/usr/local/xoga"
)

// Config represents the complete node configuration, 100% compatible with soga.conf keys
// plus CPU & memory runtime optimization parameters.
type Config struct {
	// Base panel settings
	Type       string // v2board, xboard, newv2board, sspanel
	ServerType string // v2ray, vmess, vless, trojan, ss, shadowsocks
	NodeID     int    // primary node_id (first entry of NodeIDs)
	NodeIDs    []int  // multi-node list (e.g. `node_id=781,782,783` in soga.conf)
	SogaKey    string // kept for compatibility with soga.conf scripts (unused/free)
	API        string // webapi

	// VMess legacy MD5 authentication, scoped to explicitly configured user IDs.
	VMessLegacyUsers          map[int]int // user ID to maximum legacy AlterID
	VMessAuthMode             string      // "auto" (default: AEAD + legacy MD5 for all users, like Soga) or "aead" (AEAD only)
	ForwardExtraPortRequested bool        // legacy Soga setting surfaced at startup

	// WebAPI connection
	WebAPIURL string
	WebAPIKey string // supports both webapi_key and webapi_mukey

	// Manual TLS certificates
	CertFile string
	KeyFile  string

	// Automatic ACME certificates
	CertMode      string // http, tls, self, none
	CertDomain    string
	CertKeyLength string
	DNSProvider   string
	ForceCloseSSL bool

	// Transit / Relay
	ProxyProtocol      bool
	ForceProxyProtocol bool
	UDPProxyProtocol   bool
	TrustForwardedIP   bool     // explicitly trust HTTP forwarded client-IP headers from any peer
	TrustedProxyCIDRs  []string // specific public relay/CDN IPs, CIDRs, or "cloudflare" whose forwarded HTTP headers are trusted
	ForwardedIPHeader  string   // header selection mode: "auto" (default), "x-forwarded-for", "x-real-ip", or "cf-connecting-ip"
	ListenIP           string
	ListenPort         int // optional local port override (0 = follow panel server_port)

	// ProxyProtocolTrustedCIDRs restricts which immediate TCP peers may send PROXY protocol
	// headers (IPs/CIDRs, comma separated). Empty keeps the legacy accept-from-anyone behavior.
	ProxyProtocolTrustedCIDRs []string

	// Redis global IP limit (RESP wire protocol, zero heavy SDK)
	RedisIPLimitEnable   bool
	RedisIPLimitAddr     string
	RedisIPLimitPassword string
	RedisIPLimitDB       int
	RedisIPLimitTLS      bool
	RedisIPLimitExpiry   int

	// Dynamic speed limiter (soga dy_limit_* compatible)
	DyLimitEnable       bool
	DyLimitDuration     int
	DyLimitTriggerTime  int     // seconds sustaining trigger speed
	DyLimitTriggerSpeed float64 // Mbps threshold
	DyLimitSpeed        float64 // Mbps throttled speed
	DyLimitTime         int     // seconds to throttle
	DyLimitWhiteUserIDs map[int]struct{}

	// Static limits & intervals
	DeviceLimitEnable      bool    // enforce per-user online IP/device limit (default false)
	UserConnLimit          int     // max concurrent IP/devices per user when DeviceLimitEnable=true (0 = follow panel device_limit)
	UserSpeedLimit         float64 // Mbps static per-user cap (0 = follow panel speed_limit)
	UserTCPLimit           int     // max concurrent TCP streams per user (0 = unlimited)
	NodeSpeedLimit         float64 // Mbps total node cap (0 = unlimited)
	CheckInterval          int     // seconds between panel config/user pulls
	SubmitInterval         int     // seconds between traffic/alive pushes
	CheckIntervalExplicit  bool    // true when check_interval was explicitly configured
	SubmitIntervalExplicit bool    // true when submit_interval was explicitly configured
	ForbiddenBitTorrent    bool
	ForbiddenPorts         string // e.g. "25,26,6881-6999" (soga forbidden_ports)
	BanPrivateIP           bool   // block RFC1918/loopback/link-local/reserved targets (default true; set ban_private_ip=false to allow)
	VLESS                  bool   // soga `vless=true` when `server_type=v2ray`
	VLESSFlow              string // soga `vless_flow=` (e.g. `xtls-rprx-vision`)
	V2rayReduceMemory      bool   // soga `v2ray_reduce_memory=true`

	// REALITY / Hysteria2 / AnyTLS local overrides (optional when pulled from panel)
	Reality            bool
	RealityDest        string
	RealityPrivateKey  string
	RealityShortIDs    []string
	RealityServerNames []string
	Hy2Obfs            string
	Hy2ObfsPassword    string
	Hy2UpMbps          int
	Hy2DownMbps        int
	Hy2IgnoreClientBW  bool
	AnyTLSPadding      string
	DefaultDNS         []string
	DNSStrategy        string // ipv4_first, ipv6_first, ipv4_only, ipv6_only
	DNSCacheTime       int    // minutes (soga `dns_cache_time=10`)
	DNSConfigURL       string // optional remote URL to fetch dns.yml
	DomainSniff        bool   // rewrite target IP with sniffed SNI/Host (Soga/Xray destOverride: ["http","tls"], routeOnly=false)
	ForceDomainSniff   bool   // always rewrite target IP with sniffed SNI/Host
	LogLevel           string

	// Rule file paths
	BlockListPath string
	WhiteListPath string
	RoutesPath    string
	DNSConfigPath string

	// CPU & Memory optimization settings (xoga enhancements)
	EnableZeroCopy bool   // Linux splice(2) kernel zero-copy when unthrottled
	MemLimitMB     int    // Soft GOMEMLIMIT in MiB (0 = disabled / Go default)
	GCPercent      int    // Go GOGC target percentage
	GCPercentSet   bool   // true when gc_percent was explicitly set via config or env
	ConnIdleSec    int    // Idle TCP stream timeout in seconds (default 300)
	UDPIdleSec     int    // Idle UDP session timeout in seconds (default 60)
	PprofAddr      string // Optional localhost pprof address (e.g. 127.0.0.1:16060)
	// PprofAllowNonLoopback permits binding pprof_addr to a non-loopback address. pprof exposes
	// heap dumps (secrets, user UUIDs) and CPU profiling, so it is refused by default.
	PprofAllowNonLoopback bool

	// Raw key-value preservation for `xoga config` editing
	RawPath string
}

func Default() *Config {
	return &Config{
		Type:                "v2board",
		ServerType:          "auto",
		API:                 "webapi",
		CertKeyLength:       "ec-256",
		ForwardedIPHeader:   "auto",
		RedisIPLimitExpiry:  60,
		DyLimitTriggerTime:  60,
		DyLimitTriggerSpeed: 100,
		DyLimitSpeed:        30,
		DyLimitTime:         600,
		DyLimitWhiteUserIDs: make(map[int]struct{}),
		CheckInterval:       60,
		SubmitInterval:      60,
		ForbiddenBitTorrent: true,
		BanPrivateIP:        true,
		DNSStrategy:         "ipv4_first",
		DomainSniff:         true,
		LogLevel:            "info",
		EnableZeroCopy:      true,
		MemLimitMB:          0,
		GCPercent:           100,
		ConnIdleSec:         120,
		UDPIdleSec:          60,
	}
}

// Load parses a soga.conf / xoga.conf INI-style key=value file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	cfg := Default()
	cfg.RawPath = path
	baseDir := filepath.Dir(path)
	cfg.BlockListPath = filepath.Join(baseDir, "blockList")
	cfg.WhiteListPath = filepath.Join(baseDir, "whiteList")
	cfg.RoutesPath = filepath.Join(baseDir, "routes.toml")
	cfg.DNSConfigPath = filepath.Join(baseDir, "dns.yml")

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := parseConfigValue(line[eq+1:])
		cfg.ApplyKV(key, val)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) ApplyKV(key, val string) {
	switch strings.ToLower(key) {
	case "type":
		c.Type = strings.ToLower(val)
	case "server_type":
		if strings.TrimSpace(val) == "" {
			c.ServerType = "auto"
		} else {
			c.ServerType = strings.ToLower(strings.TrimSpace(val))
		}
	case "node_id":
		c.NodeIDs = parseNodeIDList(val)
		if len(c.NodeIDs) > 0 {
			c.NodeID = c.NodeIDs[0]
		} else {
			c.NodeID = 0
		}
	case "soga_key":
		c.SogaKey = val
	case "api":
		if val != "" {
			c.API = strings.ToLower(val)
		}
	case "webapi_url":
		c.WebAPIURL = strings.TrimRight(val, "/")
	case "webapi_key", "webapi_mukey":
		if val != "" {
			c.WebAPIKey = val
		}
	case "cert_file":
		c.CertFile = val
	case "key_file":
		c.KeyFile = val
	case "cert_mode":
		c.CertMode = strings.ToLower(val)
	case "cert_domain":
		c.CertDomain = val
	case "cert_key_length":
		c.CertKeyLength = val
	case "dns_provider":
		c.DNSProvider = val
	case "force_close_ssl":
		c.ForceCloseSSL = parseBool(val, false)
	case "proxy_protocol":
		c.ProxyProtocol = parseBool(val, false) || c.ForceProxyProtocol
	case "udp_proxy_protocol":
		c.UDPProxyProtocol = parseBool(val, false)
	case "trust_forwarded_ip":
		c.TrustForwardedIP = parseBool(val, false)
	case "trusted_proxy_cidrs":
		c.TrustedProxyCIDRs = nil
		for _, part := range strings.Split(val, ",") {
			if p := strings.TrimSpace(part); p != "" {
				c.TrustedProxyCIDRs = append(c.TrustedProxyCIDRs, p)
			}
		}
	case "forwarded_ip_header", "trusted_proxy_header":
		if strings.TrimSpace(val) == "" {
			c.ForwardedIPHeader = "auto"
		} else {
			c.ForwardedIPHeader = strings.ToLower(strings.TrimSpace(val))
		}
	case "listen_ip":
		c.ListenIP = val
	case "listen_port":
		c.ListenPort, _ = strconv.Atoi(val)
	case "redis_ip_limit_enable", "redis_enable":
		c.RedisIPLimitEnable = parseBool(val, false)
	case "redis_ip_limit_addr", "redis_addr":
		c.RedisIPLimitAddr = val
	case "redis_ip_limit_password", "redis_password":
		c.RedisIPLimitPassword = val
	case "redis_ip_limit_db", "redis_db":
		c.RedisIPLimitDB, _ = strconv.Atoi(val)
	case "redis_ip_limit_tls", "redis_tls":
		c.RedisIPLimitTLS = parseBool(val, false)
	case "redis_ip_limit_expiry", "conn_limit_expiry":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.RedisIPLimitExpiry = n
		}
	case "dy_limit_enable":
		c.DyLimitEnable = parseBool(val, false)
	case "dy_limit_duration":
		c.DyLimitDuration, _ = strconv.Atoi(val)
	case "dy_limit_trigger_time":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.DyLimitTriggerTime = n
		}
	case "dy_limit_trigger_speed":
		if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
			c.DyLimitTriggerSpeed = f
		}
	case "dy_limit_speed":
		if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
			c.DyLimitSpeed = f
		}
	case "dy_limit_time":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.DyLimitTime = n
		}
	case "dy_limit_white_user_id":
		c.DyLimitWhiteUserIDs = make(map[int]struct{})
		for _, part := range strings.Split(val, ",") {
			if id, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && id > 0 {
				c.DyLimitWhiteUserIDs[id] = struct{}{}
			}
		}
	case "vmess_auth_mode":
		if strings.EqualFold(strings.TrimSpace(val), "aead") {
			c.VMessAuthMode = "aead"
		} else {
			c.VMessAuthMode = "auto"
		}
	case "vmess_legacy_users":
		c.VMessLegacyUsers = make(map[int]int)
		for _, entry := range strings.Split(val, ",") {
			user, count, _ := strings.Cut(strings.TrimSpace(entry), ":")
			id, idErr := strconv.Atoi(strings.TrimSpace(user))
			alterID, aidErr := strconv.Atoi(strings.TrimSpace(count))
			if idErr == nil && aidErr == nil && id > 0 && alterID >= 0 && alterID <= 64 {
				c.VMessLegacyUsers[id] = alterID
			}
		}
	case "device_limit_enable", "conn_limit_enable", "ip_limit_enable":
		c.DeviceLimitEnable = parseBool(val, false)
	case "user_conn_limit":
		c.UserConnLimit, _ = strconv.Atoi(val)
	case "user_speed_limit":
		c.UserSpeedLimit, _ = strconv.ParseFloat(val, 64)
	case "user_tcp_limit":
		c.UserTCPLimit, _ = strconv.Atoi(val)
	case "node_speed_limit":
		c.NodeSpeedLimit, _ = strconv.ParseFloat(val, 64)
	case "check_interval":
		if n, err := strconv.Atoi(val); err == nil && n >= 5 {
			c.CheckInterval = n
			c.CheckIntervalExplicit = true
		}
	case "submit_interval":
		if n, err := strconv.Atoi(val); err == nil && n >= 5 {
			c.SubmitInterval = n
			c.SubmitIntervalExplicit = true
		}
	case "forbidden_bit_torrent":
		c.ForbiddenBitTorrent = parseBool(val, true)
	case "forbidden_ports":
		c.ForbiddenPorts = strings.TrimSpace(val)
	case "ban_private_ip":
		c.BanPrivateIP = parseBool(val, true)
	case "vless":
		c.VLESS = parseBool(val, false)
	case "vless_flow":
		c.VLESSFlow = strings.TrimSpace(val)
	case "reality", "enable_reality":
		c.Reality = parseBool(val, false)
	case "reality_dest", "dest":
		c.RealityDest = strings.TrimSpace(val)
	case "reality_private_key", "private_key":
		c.RealityPrivateKey = strings.TrimSpace(val)
	case "reality_short_ids", "reality_short_id", "short_id", "short_ids":
		c.RealityShortIDs = nil
		if strings.TrimSpace(val) != "" {
			for _, p := range strings.Split(val, ",") {
				c.RealityShortIDs = append(c.RealityShortIDs, strings.TrimSpace(p))
			}
		}
	case "reality_server_names", "server_names":
		c.RealityServerNames = nil
		for _, p := range strings.Split(val, ",") {
			if s := strings.TrimSpace(p); s != "" {
				c.RealityServerNames = append(c.RealityServerNames, s)
			}
		}
	case "hy2_obfs", "obfs":
		c.Hy2Obfs = strings.ToLower(strings.TrimSpace(val))
	case "hy2_obfs_password", "obfs_password":
		c.Hy2ObfsPassword = strings.TrimSpace(val)
	case "hy2_up_mbps", "up_mbps":
		c.Hy2UpMbps, _ = strconv.Atoi(strings.TrimSpace(val))
	case "hy2_down_mbps", "down_mbps":
		c.Hy2DownMbps, _ = strconv.Atoi(strings.TrimSpace(val))
	case "hy2_ignore_client_bandwidth", "ignore_client_bandwidth":
		c.Hy2IgnoreClientBW = parseBool(val, false)
	case "anytls_padding_scheme", "padding_scheme":
		c.AnyTLSPadding = strings.ReplaceAll(val, `\n`, "\n")
	case "v2ray_reduce_memory":
		c.V2rayReduceMemory = parseBool(val, false)
	case "dns_cache_time":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.DNSCacheTime = n
		}
	case "default_dns":
		c.DefaultDNS = nil
		for _, d := range strings.Split(val, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				c.DefaultDNS = append(c.DefaultDNS, d)
			}
		}
	case "dns_strategy":
		if val != "" {
			c.DNSStrategy = strings.ToLower(val)
		}
	case "dns_config_url":
		c.DNSConfigURL = strings.TrimSpace(val)
	case "domain_sniff":
		c.DomainSniff = parseBool(val, true)
	case "force_domain_sniff":
		c.ForceDomainSniff = parseBool(val, false)
	case "dns_file", "dns_config_file":
		c.DNSConfigPath = val
	case "log_level":
		if val != "" {
			c.LogLevel = strings.ToLower(val)
		}
	case "block_list_file":
		c.BlockListPath = val
	case "white_list_file":
		c.WhiteListPath = val
	case "routes_file":
		c.RoutesPath = val
	case "enable_zero_copy":
		c.EnableZeroCopy = parseBool(val, true)
	case "mem_limit_mb":
		if n, err := strconv.Atoi(val); err == nil && n >= 0 {
			c.MemLimitMB = n
		}
	case "gc_percent":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.GCPercent = n
			c.GCPercentSet = true
		}
	case "conn_idle_sec":
		if n, err := strconv.Atoi(val); err == nil && n >= 15 {
			c.ConnIdleSec = n
		}
	case "udp_idle_sec":
		if n, err := strconv.Atoi(val); err == nil && n >= 10 {
			c.UDPIdleSec = n
		}
	case "pprof_addr":
		c.PprofAddr = strings.TrimSpace(val)
	case "pprof_allow_non_loopback":
		c.PprofAllowNonLoopback = parseBool(val, false)
	case "proxy_protocol_trusted_cidrs":
		c.ProxyProtocolTrustedCIDRs = nil
		for _, part := range strings.Split(val, ",") {
			if p := strings.TrimSpace(part); p != "" {
				c.ProxyProtocolTrustedCIDRs = append(c.ProxyProtocolTrustedCIDRs, p)
			}
		}
	case "force_proxy_protocol":
		c.ForceProxyProtocol = parseBool(val, false)
		if c.ForceProxyProtocol {
			c.ProxyProtocol = true
		}
	case "forward_extra_port_enable":
		c.ForwardExtraPortRequested = parseBool(val, false)
	case "dns_cache_enable", "tunnel_enable":
		// Accepted for 100% compatibility with soga.conf / Docker env vars
	}
}

// EffectiveNodeIDs returns the deduplicated list of node IDs configured via `node_id=`.
func (c *Config) EffectiveNodeIDs() []int {
	if len(c.NodeIDs) > 0 {
		return c.NodeIDs
	}
	if c.NodeID > 0 {
		return []int{c.NodeID}
	}
	return nil
}

// FormatNodeIDs returns a compact human-readable summary of configured node IDs.
func (c *Config) FormatNodeIDs() string {
	ids := c.EffectiveNodeIDs()
	if len(ids) == 0 {
		return "0"
	}
	if len(ids) <= 3 {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.Itoa(id)
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprintf("%d,%d,%d(+%d)", ids[0], ids[1], ids[2], len(ids)-3)
}

// CloneForNode returns a shallow copy of Config scoped to a single NodeID, sharing immutable maps/slices.
func (c *Config) CloneForNode(nodeID int) *Config {
	cp := *c
	cp.NodeID = nodeID
	cp.NodeIDs = []int{nodeID}
	return &cp
}

// LoadWithEnv loads `path` (falling back to `/etc/soga/soga.conf` or env-only bootstrap in Docker mode),
// overlays environment variables, and falls back to `/etc/soga/{routes.toml,dns.yml,blockList,whiteList}`
// in Docker mode when `/etc/xoga/` rule files are absent.
func LoadWithEnv(path string) (*Config, error) {
	isDocker := parseBool(os.Getenv("IS_DOCKER"), false)
	cfg, err := Load(path)
	if err != nil && isDocker && errors.Is(err, os.ErrNotExist) && path == DefaultConfigPath {
		if _, serr := os.Stat("/etc/soga/soga.conf"); serr == nil {
			cfg, err = Load("/etc/soga/soga.conf")
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && (os.Getenv("node_id") != "" || os.Getenv("NODE_ID") != "" || os.Getenv("XOGA_NODE_ID") != "" || isDocker) {
			cfg = Default()
			cfg.NodeID = 0
			baseDir := DefaultConfigDir
			if path != "" {
				baseDir = filepath.Dir(path)
			}
			cfg.BlockListPath = filepath.Join(baseDir, "blockList")
			cfg.WhiteListPath = filepath.Join(baseDir, "whiteList")
			cfg.RoutesPath = filepath.Join(baseDir, "routes.toml")
			cfg.DNSConfigPath = filepath.Join(baseDir, "dns.yml")
		} else {
			return nil, err
		}
	}
	cfg.ApplyEnv()

	// Seamless vaxilu/soga Docker bind-mount compatibility (`/etc/soga/routes.toml`, etc.)
	if isDocker {
		cfg.RoutesPath = fallbackSogaRulePath(cfg.RoutesPath, "/etc/soga/routes.toml")
		cfg.DNSConfigPath = fallbackSogaRulePath(cfg.DNSConfigPath, "/etc/soga/dns.yml")
		cfg.BlockListPath = fallbackSogaRulePath(cfg.BlockListPath, "/etc/soga/blockList")
		cfg.WhiteListPath = fallbackSogaRulePath(cfg.WhiteListPath, "/etc/soga/whiteList")
	}
	return cfg, nil
}

func fallbackSogaRulePath(primary, fallback string) string {
	if _, err := os.Stat(primary); err == nil {
		return primary
	}
	if _, err := os.Stat(fallback); err == nil {
		return fallback
	}
	return primary
}

var knownEnvKeys = []string{
	"type", "server_type", "node_id", "soga_key", "api",
	"webapi_url", "webapi_key", "webapi_mukey",
	"cert_file", "key_file", "cert_mode", "cert_domain", "cert_key_length", "dns_provider", "force_close_ssl",
	"proxy_protocol", "force_proxy_protocol", "udp_proxy_protocol", "proxy_protocol_trusted_cidrs", "trust_forwarded_ip", "trusted_proxy_cidrs", "forwarded_ip_header", "trusted_proxy_header", "listen_ip", "listen_port",
	"redis_ip_limit_enable", "redis_enable", "redis_ip_limit_addr", "redis_addr",
	"redis_ip_limit_password", "redis_password", "redis_ip_limit_db", "redis_db",
	"redis_ip_limit_tls", "redis_tls", "redis_ip_limit_expiry", "conn_limit_expiry",
	"dy_limit_enable", "dy_limit_duration", "dy_limit_trigger_time", "dy_limit_trigger_speed",
	"dy_limit_speed", "dy_limit_time", "dy_limit_white_user_id",
	"device_limit_enable", "conn_limit_enable", "ip_limit_enable",
	"user_conn_limit", "user_speed_limit", "user_tcp_limit", "node_speed_limit",
	"check_interval", "submit_interval", "forbidden_bit_torrent", "forbidden_ports", "ban_private_ip",
	"vless", "vless_flow", "v2ray_reduce_memory", "vmess_legacy_users", "vmess_auth_mode", "forward_extra_port_enable",
	"reality", "enable_reality", "reality_dest", "dest", "reality_private_key", "private_key",
	"reality_short_ids", "reality_short_id", "short_id", "short_ids", "reality_server_names", "server_names",
	"hy2_obfs", "obfs", "hy2_obfs_password", "obfs_password", "hy2_up_mbps", "up_mbps", "hy2_down_mbps", "down_mbps",
	"hy2_ignore_client_bandwidth", "ignore_client_bandwidth",
	"anytls_padding_scheme", "padding_scheme",
	"dns_cache_time", "default_dns", "dns_strategy", "dns_config_url",
	"domain_sniff", "force_domain_sniff", "dns_file", "dns_config_file",
	"log_level", "block_list_file", "white_list_file", "routes_file",
	"enable_zero_copy", "mem_limit_mb", "gc_percent", "conn_idle_sec", "udp_idle_sec", "pprof_addr", "pprof_allow_non_loopback",
}

// ApplyEnv overlays soga-compatible environment variables (lowercase `node_id`, uppercase `NODE_ID`, and `XOGA_NODE_ID`).
func (c *Config) ApplyEnv() {
	for _, k := range knownEnvKeys {
		upper := strings.ToUpper(k)
		if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
			c.ApplyKV(k, strings.TrimSpace(v))
		} else if v, ok := os.LookupEnv(upper); ok && strings.TrimSpace(v) != "" {
			c.ApplyKV(k, strings.TrimSpace(v))
		}
		if v, ok := os.LookupEnv("XOGA_" + upper); ok && strings.TrimSpace(v) != "" {
			c.ApplyKV(k, strings.TrimSpace(v))
		}
	}
}

func parseNodeIDList(raw string) []int {
	var out []int
	seen := make(map[int]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && lo > 0 && hi >= lo && hi-lo <= 500 {
				for id := lo; id <= hi; id++ {
					if _, dup := seen[id]; !dup {
						seen[id] = struct{}{}
						out = append(out, id)
					}
				}
			}
			continue
		}
		if id, err := strconv.Atoi(part); err == nil && id > 0 {
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

func (c *Config) Validate() error {
	if len(c.EffectiveNodeIDs()) == 0 {
		return errors.New("node_id must be greater than 0")
	}
	if c.WebAPIURL == "" {
		return errors.New("webapi_url is required")
	}
	if c.WebAPIKey == "" {
		return errors.New("webapi_key is required")
	}
	switch c.NormalizedPanelType() {
	case "uniproxy", "sspanel":
	default:
		return fmt.Errorf("unsupported panel type %q (supported: v2board, newv2board, xboard, sspanel)", c.Type)
	}
	switch c.NormalizedServerType() {
	case "auto", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "anytls":
	default:
		return fmt.Errorf("unsupported server_type %q (supported: v2ray, vmess, vless, reality, trojan, ss, shadowsocks, hy2, hysteria2, anytls)", c.ServerType)
	}
	return nil
}

func (c *Config) NormalizedPanelType() string {
	switch strings.ToLower(c.Type) {
	case "v2board", "newv2board", "xboard", "v2board-new", "uniproxy":
		return "uniproxy"
	case "sspanel", "sspanel-uim", "sspanel_uim", "metron":
		return "sspanel"
	default:
		return ""
	}
}

func (c *Config) NormalizedServerType() string {
	switch strings.ToLower(strings.TrimSpace(c.ServerType)) {
	case "", "auto":
		if c.VLESS || c.Reality {
			return "vless"
		}
		return "auto"
	case "v2ray", "vmess":
		if c.VLESS || c.Reality {
			return "vless"
		}
		return "vmess"
	case "vless":
		return "vless"
	case "reality", "vless-reality":
		return "vless"
	case "trojan":
		return "trojan"
	case "ss", "shadowsocks":
		return "shadowsocks"
	case "hy2", "hysteria2", "hysteria":
		return "hysteria2"
	case "anytls":
		return "anytls"
	default:
		return ""
	}
}

func (c *Config) IsRealityConfigured() bool {
	st := strings.ToLower(c.ServerType)
	return c.Reality || st == "reality" || st == "vless-reality"
}

// parseConfigValue parses an INI value, supporting matching "..." or '...' quotes
// before stripping trailing inline # comments (including " #" and "\t#").
func parseConfigValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if trimmed[0] == '"' {
		var b strings.Builder
		for i := 1; i < len(trimmed); i++ {
			ch := trimmed[i]
			if ch == '\\' && i+1 < len(trimmed) {
				next := trimmed[i+1]
				if next == '"' || next == '\\' {
					b.WriteByte(next)
				} else {
					b.WriteByte('\\')
					b.WriteByte(next)
				}
				i++
				continue
			}
			if ch == '"' {
				tail := strings.TrimSpace(trimmed[i+1:])
				if tail == "" || strings.HasPrefix(tail, "#") || strings.HasPrefix(tail, ";") {
					return b.String()
				}
				break
			}
			b.WriteByte(ch)
		}
	} else if trimmed[0] == '\'' {
		for i := 1; i < len(trimmed); i++ {
			if trimmed[i] == '\'' {
				tail := strings.TrimSpace(trimmed[i+1:])
				if tail == "" || strings.HasPrefix(tail, "#") || strings.HasPrefix(tail, ";") {
					return trimmed[1:i]
				}
				break
			}
		}
	}
	if strings.HasPrefix(trimmed, "#") {
		return ""
	}
	for i := 1; i < len(trimmed); i++ {
		if trimmed[i] == '#' && (trimmed[i-1] == ' ' || trimmed[i-1] == '\t') {
			return strings.TrimSpace(trimmed[:i])
		}
	}
	return trimmed
}

func formatConfigValue(val string) string {
	if val == "" {
		return ""
	}
	needsQuote := strings.ContainsRune(val, '#') ||
		strings.TrimSpace(val) != val ||
		strings.ContainsAny(val, "\"'")
	if !needsQuote {
		return val
	}
	var b strings.Builder
	b.Grow(len(val) + 4)
	b.WriteByte('"')
	for i := 0; i < len(val); i++ {
		ch := val[i]
		if ch == '\\' || ch == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	b.WriteByte('"')
	return b.String()
}

func canonicalConfigKey(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "webapi_key", "webapi_mukey":
		return "webapi_key"
	case "forwarded_ip_header", "trusted_proxy_header":
		return "forwarded_ip_header"
	case "redis_ip_limit_enable", "redis_enable":
		return "redis_ip_limit_enable"
	case "redis_ip_limit_addr", "redis_addr":
		return "redis_ip_limit_addr"
	case "redis_ip_limit_password", "redis_password":
		return "redis_ip_limit_password"
	case "redis_ip_limit_db", "redis_db":
		return "redis_ip_limit_db"
	case "redis_ip_limit_tls", "redis_tls":
		return "redis_ip_limit_tls"
	case "redis_ip_limit_expiry", "conn_limit_expiry":
		return "redis_ip_limit_expiry"
	case "device_limit_enable", "conn_limit_enable", "ip_limit_enable":
		return "device_limit_enable"
	case "reality", "enable_reality":
		return "reality"
	case "reality_dest", "dest":
		return "reality_dest"
	case "reality_private_key", "private_key":
		return "reality_private_key"
	case "reality_short_ids", "reality_short_id", "short_id", "short_ids":
		return "reality_short_ids"
	case "reality_server_names", "server_names":
		return "reality_server_names"
	case "hy2_obfs", "obfs":
		return "hy2_obfs"
	case "hy2_obfs_password", "obfs_password":
		return "hy2_obfs_password"
	case "hy2_up_mbps", "up_mbps":
		return "hy2_up_mbps"
	case "hy2_down_mbps", "down_mbps":
		return "hy2_down_mbps"
	case "hy2_ignore_client_bandwidth", "ignore_client_bandwidth":
		return "hy2_ignore_client_bandwidth"
	case "anytls_padding_scheme", "padding_scheme":
		return "anytls_padding_scheme"
	case "dns_file", "dns_config_file":
		return "dns_file"
	default:
		return k
	}
}

// UpdateFile updates or appends k=v pairs in-place while preserving comments and layout,
// matching `soga config k1=v1 k2=v2` behavior.
func UpdateFile(path string, pairs []string) ([]string, error) {
	type parsedPair struct {
		key       string
		canonKey  string
		formatted string
	}
	parsed := make([]parsedPair, 0, len(pairs))
	for _, kv := range pairs {
		if strings.ContainsAny(kv, "\r\n") {
			return nil, errors.New("invalid config entry: newline characters are not allowed")
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid config entry %q: expected key=value", kv)
		}
		key := strings.TrimSpace(kv[:eq])
		if key == "" || strings.HasPrefix(key, "#") || strings.HasPrefix(key, ";") || strings.ContainsAny(key, " \t") {
			return nil, fmt.Errorf("invalid config key %q", key)
		}
		val := kv[eq+1:]
		parsed = append(parsed, parsedPair{
			key:       key,
			canonKey:  canonicalConfigKey(key),
			formatted: formatConfigValue(val),
		})
	}

	targetPath := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		targetPath = resolved
	}

	var existingLines []string
	if data, err := os.ReadFile(targetPath); err == nil {
		raw := strings.ReplaceAll(string(data), "\r\n", "\n")
		existingLines = strings.Split(raw, "\n")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		existingLines = strings.Split(DefaultTemplate(), "\n")
	}

	var applied []string
	for _, p := range parsed {
		var matches []int
		for i, line := range existingLines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			leq := strings.IndexByte(trimmed, '=')
			if leq <= 0 {
				continue
			}
			lkey := strings.TrimSpace(trimmed[:leq])
			if canonicalConfigKey(lkey) == p.canonKey {
				matches = append(matches, i)
			}
		}
		newLine := p.key + "=" + p.formatted
		if len(matches) == 0 {
			if len(existingLines) > 0 && existingLines[len(existingLines)-1] == "" {
				existingLines[len(existingLines)-1] = newLine
				existingLines = append(existingLines, "")
			} else {
				existingLines = append(existingLines, newLine)
			}
		} else {
			activeIdx := matches[len(matches)-1]
			existingLines[activeIdx] = newLine
			for j := len(matches) - 2; j >= 0; j-- {
				dupIdx := matches[j]
				existingLines = append(existingLines[:dupIdx], existingLines[dupIdx+1:]...)
			}
		}
		applied = append(applied, newLine)
	}

	perm := os.FileMode(0600)
	if st, err := os.Stat(targetPath); err == nil {
		perm = st.Mode().Perm()
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	out := strings.Join(existingLines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}

	tmpFile, err := os.CreateTemp(dir, ".xoga-conf-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if _, err := tmpFile.Write([]byte(out)); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return nil, err
	}
	cleanup = false
	return applied, nil
}

func DefaultTemplate() string {
	return `# ==================== 基础对接配置 (兼容 soga.conf) ====================
type=v2board
# server_type 默认为 auto，自动从面板获取节点协议
server_type=auto
node_id=1
api=webapi

# webapi 对接信息
webapi_url=
webapi_key=

# 手动证书配置
cert_file=
key_file=

# 自动证书配置 (http / self / 空)
cert_mode=
cert_domain=
cert_key_length=ec-256
force_close_ssl=false

# proxy protocol 与 L7 中转/CDN 透传真实 IP 配置
proxy_protocol=false
udp_proxy_protocol=false
# 仅接受来自这些中转 IP/CIDR 的 PROXY protocol 头（逗号分隔）；留空=接受任何来源（不安全，启动时告警）
proxy_protocol_trusted_cidrs=
trust_forwarded_ip=false
# 指定信任的公网 L7 中转/CDN IP 或 CIDR（逗号分隔，支持 cloudflare / private 简写）
# 默认仅信任 127.0.0.1/::1 本机反代；Docker 网桥/内网反代需显式填写网段或 private
trusted_proxy_cidrs=
# 转发 IP 头选择策略: auto(默认: CF边缘优先CF-Connecting-IP，其他L7中转优先X-Forwarded-For防伪造) / x-forwarded-for / x-real-ip / cf-connecting-ip
forwarded_ip_header=auto

# 全局限制用户 IP 数配置 (原生轻量 RESP 协议，无需重量级 SDK)
redis_ip_limit_enable=false
redis_ip_limit_addr=
redis_ip_limit_password=
redis_ip_limit_db=0
redis_ip_limit_tls=false
redis_ip_limit_expiry=60

# 动态限速配置
dy_limit_enable=false
dy_limit_trigger_time=60
dy_limit_trigger_speed=100
dy_limit_speed=30
dy_limit_time=600
dy_limit_white_user_id=

# 流控与设备限制开关 (device_limit_enable 默认关闭)
device_limit_enable=false
user_conn_limit=0
user_speed_limit=0
user_tcp_limit=0
node_speed_limit=0

check_interval=60
submit_interval=60
forbidden_bit_torrent=true
# 封禁高危出站端口 (默认封禁 SMTP 25 防垃圾邮件投诉)
forbidden_ports=25
# 禁止用户访问内网/本机/云元数据等保留地址 (默认 true；确需访问内网时设为 false 或使用 whiteList)
ban_private_ip=true
default_dns=
dns_strategy=ipv4_first
dns_config_url=
domain_sniff=true
log_level=info

# ==================== CPU & 内存深度优化配置 ====================
enable_zero_copy=true
mem_limit_mb=0
gc_percent=100
conn_idle_sec=120
udp_idle_sec=60
`
}

func parseBool(s string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
