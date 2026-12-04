package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xmg665/xoga/internal/cli"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/daemon"
	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/relay"
)

func main() {
	args := os.Args[1:]

	// Daemon mode is triggered by:
	// 1. `xoga run [-c /etc/xoga/xoga.conf]`
	// 2. `xoga -c /etc/xoga/xoga.conf` (soga@.service flag compatibility)
	// 3. Zero-arg container startup when `IS_DOCKER=true` or `XOGA_DAEMON=true` (vaxilu/soga Docker compatibility)
	if len(args) > 0 && (args[0] == "run" || args[0] == "-c" || strings.HasPrefix(args[0], "-c=")) {
		runArgs := args
		if args[0] == "run" {
			runArgs = args[1:]
		}
		os.Exit(runDaemon(runArgs))
	}
	if len(args) == 0 && isEnvDaemonMode() {
		if !isTruthyEnv("XOGA_DAEMON") && shouldOpenDockerExecMenu(isTruthyEnv("IS_DOCKER"), os.Getpid(), os.Stdin, os.Stdout) {
			cli.RunInteractiveMenu()
			os.Exit(0)
		}
		os.Exit(runDaemon(nil))
	}

	// Management CLI / Interactive TUI mode (compatible with soga & soga-cmd)
	os.Exit(cli.RunCommand(args))
}

func isTruthyEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isEnvDaemonMode() bool {
	return isTruthyEnv("IS_DOCKER") || isTruthyEnv("XOGA_DAEMON")
}

func isInteractiveCharDevice(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if nullFi, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, nullFi) {
		return false
	}
	return true
}

func shouldOpenDockerExecMenu(isDocker bool, pid int, stdin, stdout *os.File) bool {
	return isDocker && pid != 1 && isInteractiveCharDevice(stdin) && isInteractiveCharDevice(stdout)
}

func seedDockerDefaultRules(targetDir, sogaDir, defaultsDir string) {
	if st, err := os.Stat(defaultsDir); err != nil || !st.IsDir() {
		return
	}
	_ = os.MkdirAll(targetDir, 0755)
	for _, name := range []string{"routes.toml", "dns.yml", "blockList", "whiteList"} {
		dst := filepath.Join(targetDir, name)
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		if sogaDir != "" {
			if _, err := os.Stat(filepath.Join(sogaDir, name)); err == nil {
				continue
			}
		}
		src := filepath.Join(defaultsDir, name)
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		_ = os.WriteFile(dst, data, 0644)
	}
}

func runDaemon(args []string) int {
	fs := flag.NewFlagSet("xoga run", flag.ContinueOnError)
	confPath := fs.String("c", config.DefaultConfigPath, "Path to configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if isTruthyEnv("IS_DOCKER") && *confPath == config.DefaultConfigPath {
		seedDockerDefaultRules(config.DefaultConfigDir, "/etc/soga", "/usr/local/xoga/defaults")
	}

	cfg, err := config.LoadWithEnv(*confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load config %s: %v\n", *confPath, err)
		return 1
	}
	logger.SetLevel(logger.ParseLevel(cfg.LogLevel))
	if cfg.ForwardExtraPortRequested {
		logger.Warnf("forward_extra_port_enable is unsupported by xoga. Extra ports require an external forwarder.")
	}
	configureProxyProtocolTrust(cfg)
	if !cfg.BanPrivateIP {
		logger.Warnf("ban_private_ip=false: users may reach loopback, private networks and cloud metadata (169.254.169.254) through this node")
	}

	agent, err := daemon.NewAgent(cfg)
	if err != nil {
		logger.Errorf("Configuration invalid: %v", err)
		return 1
	}

	if cfg.PprofAddr != "" {
		srv, perr := startPprofServer(cfg.PprofAddr, cfg.PprofAllowNonLoopback)
		if perr != nil {
			logger.Errorf("pprof diagnostic server disabled: %v", perr)
		} else {
			defer func() {
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdownCtx)
			}()
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := agent.Run(ctx); err != nil {
		logger.Errorf("Agent exited with error: %v", err)
		return 1
	}
	return 0
}

// configureProxyProtocolTrust installs the `proxy_protocol_trusted_cidrs` allowlist for every
// PROXY protocol listener and warns when PROXY headers would be accepted from any peer.
func configureProxyProtocolTrust(cfg *config.Config) {
	prefixes, invalid := relay.ParseProxyProtocolTrustedCIDRs(cfg.ProxyProtocolTrustedCIDRs)
	if len(invalid) > 0 {
		logger.Warnf("Ignoring invalid proxy_protocol_trusted_cidrs entries: %v", invalid)
	}
	if len(cfg.ProxyProtocolTrustedCIDRs) > 0 && len(prefixes) == 0 {
		// Never silently fall back to trusting everyone when the operator asked for an allowlist.
		logger.Errorf("proxy_protocol_trusted_cidrs contains no valid entries; PROXY protocol headers will be ignored from all peers")
		prefixes = []netip.Prefix{netip.MustParsePrefix("::/128")} // matches no real peer
	}
	relay.SetDefaultProxyProtocolTrustedCIDRs(prefixes)
	if cfg.ProxyProtocol && len(prefixes) == 0 {
		logger.Warnf("proxy_protocol is enabled without proxy_protocol_trusted_cidrs: PROXY headers are accepted from ANY peer, so clients connecting directly can spoof their IP (bypassing device limits and IP bans). Set proxy_protocol_trusted_cidrs to your relay IPs.")
	}
}

// isLoopbackListenAddr reports whether a host:port listen address binds only to loopback.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// startPprofServer serves net/http/pprof on a dedicated mux (never http.DefaultServeMux) with
// bounded timeouts. Non-loopback addresses are refused unless allowNonLoopback is set, because
// pprof exposes heap contents (keys, user UUIDs) and allows expensive CPU profiling.
func startPprofServer(addr string, allowNonLoopback bool) (*http.Server, error) {
	if !isLoopbackListenAddr(addr) {
		if !allowNonLoopback {
			return nil, fmt.Errorf("refusing non-loopback pprof_addr %q (use 127.0.0.1:<port>, or set pprof_allow_non_loopback=true)", addr)
		}
		logger.Warnf("pprof diagnostic server is bound to non-loopback address %s; anyone who can reach it can read process memory profiles", addr)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      2 * time.Minute, // must exceed ?seconds= of CPU profile / trace requests
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	logger.Infof("Starting pprof diagnostic server on %s", ln.Addr())
	go func() {
		if serr := srv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			logger.Errorf("pprof diagnostic server stopped: %v", serr)
		}
	}()
	return srv, nil
}
