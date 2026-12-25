package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

type AgentStaticConfig struct {
	InstanceID     string
	BackendURL     string
	WebsocketURL   string
	ControlToken   string
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

type AgentRuntimeConfig struct {
	ConfigVersion     string   `json:"config_version"`
	Enabled           bool     `json:"enabled"`
	TunnelServerURL   string   `json:"tunnel_server_url"`
	SharedToken       string   `json:"tunnel_shared_token"`
	EnabledChannels   []string `json:"enabled_channels"`
	RequestTimeoutSec int      `json:"request_timeout_seconds"`
	TunnelConnections int      `json:"tunnel_connections"`
}

type AgentStatus struct {
	InstanceID        string   `json:"instance_id"`
	ConfigVersion     string   `json:"config_version"`
	Enabled           bool     `json:"enabled"`
	State             string   `json:"state"`
	Connected         bool     `json:"connected"`
	TunnelServerURL   string   `json:"tunnel_server_url"`
	EnabledChannels   []string `json:"enabled_channels"`
	DesiredTunnels    int      `json:"desired_tunnels"`
	ActiveTunnels     int      `json:"active_tunnels"`
	ConnectedAt       string   `json:"connected_at,omitempty"`
	LastHeartbeat     string   `json:"last_heartbeat"`
	RequestsForwarded int64    `json:"requests_forwarded"`
	LastError         string   `json:"last_error"`
}

type TunnelAgent struct {
	staticConfig      AgentStaticConfig
	backendProxy      *httputil.ReverseProxy
	websocketProxy    *httputil.ReverseProxy
	configLock        sync.RWMutex
	runtimeConfig     AgentRuntimeConfig
	workerLock        sync.Mutex
	parentContext     context.Context
	workerCancel      context.CancelFunc
	workerGroup       sync.WaitGroup
	connectionKey     string
	statusLock        sync.Mutex
	activeTunnels     int
	connectedAt       *time.Time
	lastError         string
	requestsForwarded atomic.Int64
}

func buildUpstreamProxy(rawTarget string) (*httputil.ReverseProxy, error) {
	parsed, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawTarget), "/"))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("无效的内网服务地址: %s", rawTarget)
	}
	transport := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			proxyRequest.SetURL(parsed)
			proxyRequest.Out.Host = parsed.Host
		},
		ErrorHandler: func(writer http.ResponseWriter, request *http.Request, proxyErr error) {
			if errors.Is(proxyErr, context.DeadlineExceeded) || errors.Is(request.Context().Err(), context.DeadlineExceeded) {
				WriteJSONError(writer, http.StatusGatewayTimeout, "调用内网服务超时")
				return
			}
			WriteJSONError(writer, http.StatusBadGateway, fmt.Sprintf("调用内网服务失败: %v", proxyErr))
		},
	}
	return proxy, nil
}

func NewTunnelAgent(parentContext context.Context, staticConfig AgentStaticConfig) (*TunnelAgent, error) {
	if staticConfig.InstanceID == "" {
		hostname, err := os.Hostname()
		if err != nil || strings.TrimSpace(hostname) == "" {
			staticConfig.InstanceID = "tunnel-agent"
		} else {
			staticConfig.InstanceID = hostname
		}
	}
	if staticConfig.InitialBackoff <= 0 {
		staticConfig.InitialBackoff = 2 * time.Second
	}
	if staticConfig.MaxBackoff <= 0 {
		staticConfig.MaxBackoff = 60 * time.Second
	}
	backendProxy, err := buildUpstreamProxy(staticConfig.BackendURL)
	if err != nil {
		return nil, err
	}
	websocketURL := strings.TrimSpace(staticConfig.WebsocketURL)
	if websocketURL == "" {
		websocketURL = staticConfig.BackendURL
	}
	websocketProxy, err := buildUpstreamProxy(websocketURL)
	if err != nil {
		return nil, err
	}
	return &TunnelAgent{
		staticConfig:   staticConfig,
		backendProxy:   backendProxy,
		websocketProxy: websocketProxy,
		parentContext:  parentContext,
	}, nil
}

func (agent *TunnelAgent) ApplyConfig(incoming AgentRuntimeConfig) (AgentStatus, error) {
	normalizedChannels, err := NormalizeChannelNames(incoming.EnabledChannels)
	if err != nil {
		return agent.Status(), err
	}
	normalized := AgentRuntimeConfig{
		ConfigVersion:     strings.TrimSpace(incoming.ConfigVersion),
		Enabled:           incoming.Enabled,
		TunnelServerURL:   strings.TrimSpace(incoming.TunnelServerURL),
		SharedToken:       strings.TrimSpace(incoming.SharedToken),
		EnabledChannels:   normalizedChannels,
		RequestTimeoutSec: incoming.RequestTimeoutSec,
		TunnelConnections: incoming.TunnelConnections,
	}
	if normalized.RequestTimeoutSec <= 0 {
		normalized.RequestTimeoutSec = 15
	}
	if normalized.TunnelConnections <= 0 {
		normalized.TunnelConnections = 1
	}
	if normalized.TunnelConnections > 4 {
		normalized.TunnelConnections = 4
	}

	shouldConnect := normalized.Enabled && normalized.TunnelServerURL != "" && normalized.SharedToken != ""
	nextKey := ""
	if shouldConnect {
		nextKey = fmt.Sprintf(
			"%s|%s|%d",
			normalized.TunnelServerURL,
			normalized.SharedToken,
			normalized.TunnelConnections,
		)
	}

	agent.configLock.Lock()
	agent.runtimeConfig = normalized
	agent.configLock.Unlock()

	agent.workerLock.Lock()
	defer agent.workerLock.Unlock()

	if nextKey == agent.connectionKey {
		return agent.Status(), nil
	}

	if agent.workerCancel != nil {
		agent.workerCancel()
		agent.workerGroup.Wait()
		agent.workerCancel = nil
	}

	agent.connectionKey = nextKey
	agent.statusLock.Lock()
	agent.activeTunnels = 0
	agent.connectedAt = nil
	if !shouldConnect {
		agent.lastError = ""
	}
	agent.statusLock.Unlock()

	if shouldConnect {
		workerContext, cancel := context.WithCancel(agent.parentContext)
		agent.workerCancel = cancel
		for index := 0; index < normalized.TunnelConnections; index++ {
			agent.workerGroup.Add(1)
			go func(slot int) {
				defer agent.workerGroup.Done()
				agent.runTunnelWorker(workerContext, slot, normalized.TunnelServerURL, normalized.SharedToken)
			}(index + 1)
		}
	}

	return agent.Status(), nil
}

func (agent *TunnelAgent) Stop() {
	agent.workerLock.Lock()
	defer agent.workerLock.Unlock()
	if agent.workerCancel != nil {
		agent.workerCancel()
		agent.workerGroup.Wait()
		agent.workerCancel = nil
	}
	agent.connectionKey = ""
}

func (agent *TunnelAgent) Status() AgentStatus {
	agent.configLock.RLock()
	currentConfig := agent.runtimeConfig
	agent.configLock.RUnlock()

	agent.statusLock.Lock()
	active := agent.activeTunnels
	connectedAt := agent.connectedAt
	lastError := agent.lastError
	agent.statusLock.Unlock()

	desired := 0
	if currentConfig.Enabled && currentConfig.TunnelServerURL != "" && currentConfig.SharedToken != "" {
		desired = currentConfig.TunnelConnections
	}

	state := "idle"
	if desired > 0 {
		if active > 0 {
			state = "connected"
		} else if lastError != "" {
			state = "error"
		} else {
			state = "connecting"
		}
	}

	connectedAtText := ""
	if connectedAt != nil {
		connectedAtText = connectedAt.UTC().Format(time.RFC3339)
	}

	channels := make([]string, len(currentConfig.EnabledChannels))
	copy(channels, currentConfig.EnabledChannels)

	return AgentStatus{
		InstanceID:        agent.staticConfig.InstanceID,
		ConfigVersion:     currentConfig.ConfigVersion,
		Enabled:           currentConfig.Enabled,
		State:             state,
		Connected:         active > 0,
		TunnelServerURL:   currentConfig.TunnelServerURL,
		EnabledChannels:   channels,
		DesiredTunnels:    desired,
		ActiveTunnels:     active,
		ConnectedAt:       connectedAtText,
		LastHeartbeat:     time.Now().UTC().Format(time.RFC3339),
		RequestsForwarded: agent.requestsForwarded.Load(),
		LastError:         lastError,
	}
}

func (agent *TunnelAgent) runTunnelWorker(
	workerContext context.Context,
	slot int,
	serverURL string,
	sharedToken string,
) {
	backoff := agent.staticConfig.InitialBackoff
	for {
		if workerContext.Err() != nil {
			return
		}
		connectedAt := time.Now()
		err := agent.connectAndServe(workerContext, slot, serverURL, sharedToken)
		if workerContext.Err() != nil {
			return
		}
		if time.Since(connectedAt) > 30*time.Second {
			backoff = agent.staticConfig.InitialBackoff
		}
		agent.setLastError(err.Error())
		log.Printf("[tasknexus-tunnel-agent] slot=%d disconnected: %v, retrying in %s", slot, err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-workerContext.Done():
			timer.Stop()
			return
		}

		backoff *= 2
		if backoff > agent.staticConfig.MaxBackoff {
			backoff = agent.staticConfig.MaxBackoff
		}
	}
}

func (agent *TunnelAgent) connectAndServe(
	workerContext context.Context,
	slot int,
	serverURL string,
	sharedToken string,
) error {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+sharedToken)

	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
	}
	connection, response, err := dialer.DialContext(workerContext, serverURL, headers)
	if err != nil {
		if response != nil {
			return fmt.Errorf("连接公网隧道服务端失败(HTTP %d): %w", response.StatusCode, err)
		}
		return fmt.Errorf("连接公网隧道服务端失败: %w", err)
	}

	yamuxConfig := yamux.DefaultConfig()
	yamuxConfig.EnableKeepAlive = true
	yamuxConfig.KeepAliveInterval = 30 * time.Second
	yamuxConfig.ConnectionWriteTimeout = 10 * time.Second
	yamuxConfig.LogOutput = io.Discard

	muxSession, err := yamux.Server(NewWebSocketNetConn(connection), yamuxConfig)
	if err != nil {
		_ = connection.Close()
		return fmt.Errorf("初始化多路复用隧道会话失败: %w", err)
	}
	defer muxSession.Close()

	agent.markConnected()
	defer agent.markDisconnected()
	log.Printf("[tasknexus-tunnel-agent] slot=%d connected to %s", slot, serverURL)

	httpServer := &http.Server{
		Handler:           agent.tunnelHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-workerContext.Done()
		_ = muxSession.Close()
	}()

	err = httpServer.Serve(muxSession)
	if err == nil || errors.Is(err, http.ErrServerClosed) || muxSession.IsClosed() {
		return errors.New("公网隧道连接已关闭")
	}
	return err
}

func (agent *TunnelAgent) markConnected() {
	agent.statusLock.Lock()
	agent.activeTunnels++
	if agent.connectedAt == nil {
		now := time.Now().UTC()
		agent.connectedAt = &now
	}
	agent.lastError = ""
	agent.statusLock.Unlock()
}

func (agent *TunnelAgent) markDisconnected() {
	agent.statusLock.Lock()
	if agent.activeTunnels > 0 {
		agent.activeTunnels--
	}
	if agent.activeTunnels == 0 {
		agent.connectedAt = nil
	}
	agent.statusLock.Unlock()
}

func (agent *TunnelAgent) setLastError(message string) {
	agent.statusLock.Lock()
	agent.lastError = message
	agent.statusLock.Unlock()
}

func (agent *TunnelAgent) tunnelHandler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		agent.configLock.RLock()
		currentConfig := agent.runtimeConfig
		agent.configLock.RUnlock()

		if !currentConfig.Enabled {
			WriteJSONError(writer, http.StatusServiceUnavailable, "公网隧道已停用")
			return
		}

		rule, pathMatched, methodAllowed := MatchChannel(
			currentConfig.EnabledChannels,
			request.Method,
			request.URL.Path,
		)
		if !pathMatched {
			WriteJSONError(writer, http.StatusNotFound, "接口不存在或对应隧道通道未开启")
			return
		}
		if !methodAllowed {
			WriteJSONError(writer, http.StatusMethodNotAllowed, "当前隧道通道不支持该请求方法")
			return
		}

		if rule.MaxBodyBytes > 0 {
			if request.ContentLength > rule.MaxBodyBytes {
				WriteJSONError(writer, http.StatusRequestEntityTooLarge, "请求体超过大小限制")
				return
			}
			request.Body = http.MaxBytesReader(writer, request.Body, rule.MaxBodyBytes)
		}

		StripReservedTunnelHeaders(request.Header)
		request.Header.Set(TunnelHeaderFlag, rule.Name)
		if agent.staticConfig.ControlToken != "" {
			request.Header.Set(TunnelHeaderToken, agent.staticConfig.ControlToken)
		}
		if rule.InjectRelayHeaders {
			request.Header.Set(RelayHeaderFlag, "1")
			if agent.staticConfig.ControlToken != "" {
				request.Header.Set(RelayHeaderToken, agent.staticConfig.ControlToken)
			}
		}

		proxiedRequest := request
		if currentConfig.RequestTimeoutSec > 0 {
			timeoutContext, cancel := context.WithTimeout(
				request.Context(),
				time.Duration(currentConfig.RequestTimeoutSec)*time.Second,
			)
			defer cancel()
			proxiedRequest = request.WithContext(timeoutContext)
		}

		agent.requestsForwarded.Add(1)
		if rule.Upstream == UpstreamWebsocket {
			agent.websocketProxy.ServeHTTP(writer, proxiedRequest)
			return
		}
		agent.backendProxy.ServeHTTP(writer, proxiedRequest)
	})
}
