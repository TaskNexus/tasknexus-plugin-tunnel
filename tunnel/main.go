package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: tasknexus-tunnel <server|agent> [flags]")
		os.Exit(1)
	}

	runContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "server":
		if err := runServer(runContext); err != nil {
			fmt.Fprintf(os.Stderr, "公网隧道服务端退出异常: %v\n", err)
			os.Exit(1)
		}
	case "agent":
		if err := runAgent(runContext, os.Args[2:]); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "公网隧道代理退出异常: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s，请使用 server 或 agent\n", os.Args[1])
		os.Exit(1)
	}
}

func runServer(runContext context.Context) error {
	sharedToken := mustEnv("TUNNEL_SHARED_TOKEN")
	listenAddress := getEnv("LISTEN_ADDR", ":8090")
	allowedChannels, err := ParseChannelList(os.Getenv("ALLOWED_CHANNELS"))
	if err != nil {
		return err
	}
	allowedCIDRs, err := parseCIDRList(os.Getenv("ALLOWED_SOURCE_CIDRS"))
	if err != nil {
		return err
	}

	tunnelServer := NewTunnelServer(ServerConfig{
		ListenAddress:      listenAddress,
		SharedToken:        sharedToken,
		AllowedChannels:    allowedChannels,
		AllowedSourceCIDRs: allowedCIDRs,
		MaxBodyBytes:       getEnvInt64("MAX_BODY_BYTES", DefaultMaxBody),
		AgentWaitTimeout:   time.Duration(getEnvInt("AGENT_WAIT_TIMEOUT_SECONDS", 2)) * time.Second,
		RequestTimeout:     time.Duration(getEnvInt("REQUEST_TIMEOUT_SECONDS", 15)) * time.Second,
	})

	httpServer := &http.Server{
		Addr:              listenAddress,
		Handler:           tunnelServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-runContext.Done()
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownContext)
	}()

	log.Printf("[tasknexus-tunnel-server] listening on %s channels=%v", listenAddress, allowedChannels)
	err = httpServer.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func runAgent(runContext context.Context, arguments []string) error {
	flagSet := flag.NewFlagSet("agent", flag.ExitOnError)
	managed := flagSet.Bool("managed", false, "以 TaskNexus 插件托管控制面模式运行")
	_ = flagSet.Parse(arguments)

	controlBindAddress := strings.TrimSpace(os.Getenv("CONTROL_BIND_ADDR"))
	isManaged := *managed || controlBindAddress != ""

	if isManaged {
		if controlBindAddress == "" {
			controlBindAddress = "0.0.0.0:8791"
		}
		controlToken := mustEnv("TUNNEL_CONTROL_TOKEN")
		backendURL := mustEnv("TASKNEXUS_BACKEND_URL")
		websocketURL := strings.TrimSpace(os.Getenv("TASKNEXUS_WEBSOCKET_URL"))

		agent, err := NewTunnelAgent(runContext, AgentStaticConfig{
			InstanceID:   strings.TrimSpace(os.Getenv("TUNNEL_INSTANCE_ID")),
			BackendURL:   backendURL,
			WebsocketURL: websocketURL,
			ControlToken: controlToken,
		})
		if err != nil {
			return err
		}
		defer agent.Stop()

		upstreamClient := NewUpstreamControlClient(backendURL, controlToken)
		go StartControlSyncLoop(runContext, upstreamClient, agent)

		controlServer := &http.Server{
			Addr:              controlBindAddress,
			Handler:           NewControlHandler(controlToken, agent),
			ReadHeaderTimeout: 10 * time.Second,
		}

		go func() {
			<-runContext.Done()
			shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = controlServer.Shutdown(shutdownContext)
		}()

		log.Printf("[tasknexus-tunnel-agent] managed control listening on %s backend=%s", controlBindAddress, backendURL)
		err = controlServer.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}

	serverURL := mustEnv("TUNNEL_SERVER_URL")
	sharedToken := mustEnv("TUNNEL_SHARED_TOKEN")
	backendURL := getEnv("BACKEND_URL", "http://backend:8000")
	websocketURL := strings.TrimSpace(os.Getenv("WEBSOCKET_URL"))
	internalToken := strings.TrimSpace(os.Getenv("TUNNEL_CONTROL_TOKEN"))
	channels, err := ParseChannelList(os.Getenv("ENABLED_CHANNELS"))
	if err != nil {
		return err
	}

	agent, err := NewTunnelAgent(runContext, AgentStaticConfig{
		InstanceID:   strings.TrimSpace(os.Getenv("TUNNEL_INSTANCE_ID")),
		BackendURL:   backendURL,
		WebsocketURL: websocketURL,
		ControlToken: internalToken,
	})
	if err != nil {
		return err
	}
	defer agent.Stop()

	if _, err := agent.ApplyConfig(AgentRuntimeConfig{
		ConfigVersion:     "cli",
		Enabled:           true,
		TunnelServerURL:   serverURL,
		SharedToken:       sharedToken,
		EnabledChannels:   channels,
		RequestTimeoutSec: getEnvInt("REQUEST_TIMEOUT_SECONDS", 15),
		TunnelConnections: getEnvInt("TUNNEL_CONNECTIONS", 1),
	}); err != nil {
		return err
	}

	<-runContext.Done()
	return nil
}

func parseCIDRList(raw string) ([]*net.IPNet, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	networks := make([]*net.IPNet, 0, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if strings.Contains(entry, ":") {
				entry += "/128"
			} else {
				entry += "/32"
			}
		}
		_, network, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("无效的来源 IP 白名单配置 %q: %w", entry, err)
		}
		networks = append(networks, network)
	}
	return networks, nil
}

func mustEnv(key string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		fmt.Fprintf(os.Stderr, "缺少必填环境变量: %s\n", key)
		os.Exit(1)
	}
	return value
}

func getEnv(key string, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return parsed
}

func getEnvInt64(key string, fallback int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}
