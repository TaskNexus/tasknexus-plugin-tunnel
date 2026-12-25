package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

type ServerConfig struct {
	ListenAddress      string
	SharedToken        string
	AllowedChannels    []string
	AllowedSourceCIDRs []*net.IPNet
	MaxBodyBytes       int64
	AgentWaitTimeout   time.Duration
	RequestTimeout     time.Duration
}

type agentSession struct {
	id           string
	session      *yamux.Session
	reverseProxy *httputil.ReverseProxy
	closeOnce    sync.Once
}

func newAgentSession(id string, session *yamux.Session, responseHeaderTimeout time.Duration) *agentSession {
	transport := &http.Transport{
		DialContext: func(dialContext context.Context, _ string, _ string) (net.Conn, error) {
			return session.OpenStream()
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}

	upstreamTarget := &url.URL{
		Scheme: "http",
		Host:   "tunnel-agent",
	}

	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			proxyRequest.SetURL(upstreamTarget)
			proxyRequest.Out.Host = proxyRequest.In.Host
			proxyRequest.SetXForwarded()
			StripReservedTunnelHeaders(proxyRequest.Out.Header)
		},
		ErrorHandler: func(writer http.ResponseWriter, request *http.Request, proxyErr error) {
			var maxBytesError *http.MaxBytesError
			if errors.As(proxyErr, &maxBytesError) {
				WriteJSONError(writer, http.StatusRequestEntityTooLarge, "请求体超过大小限制")
				return
			}
			if errors.Is(proxyErr, context.DeadlineExceeded) || errors.Is(request.Context().Err(), context.DeadlineExceeded) {
				WriteJSONError(writer, http.StatusGatewayTimeout, "内网服务响应超时")
				return
			}
			if errors.Is(request.Context().Err(), context.Canceled) {
				return
			}
			WriteJSONError(writer, http.StatusBadGateway, fmt.Sprintf("转发请求到内网代理失败: %v", proxyErr))
		},
	}

	return &agentSession{
		id:           id,
		session:      session,
		reverseProxy: proxy,
	}
}

func (session *agentSession) closeSession() {
	session.closeOnce.Do(func() {
		_ = session.session.Close()
	})
}

type TunnelServer struct {
	config        ServerConfig
	upgrader      websocket.Upgrader
	agentsLock    sync.Mutex
	agents        []*agentSession
	nextIndex     int
	agentReady    chan struct{}
	sessionSeq    atomic.Uint64
}

func NewTunnelServer(config ServerConfig) *TunnelServer {
	if len(config.AllowedChannels) == 0 {
		config.AllowedChannels = []string{ChannelWebhook}
	}
	if config.MaxBodyBytes <= 0 {
		config.MaxBodyBytes = DefaultMaxBody
	}
	if config.AgentWaitTimeout <= 0 {
		config.AgentWaitTimeout = 2 * time.Second
	}
	if config.RequestTimeout <= 0 {
		config.RequestTimeout = 15 * time.Second
	}
	return &TunnelServer{
		config: config,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(_ *http.Request) bool {
				return true
			},
		},
		agentReady: make(chan struct{}),
	}
}

func (server *TunnelServer) Handler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/healthz":
			server.handleHealth(writer, request)
		case "/tunnel/ws":
			server.handleTunnelWS(writer, request)
		default:
			server.handlePublicProxy(writer, request)
		}
	})
}

func (server *TunnelServer) handleHealth(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		WriteJSONError(writer, http.StatusMethodNotAllowed, "仅支持 GET 请求")
		return
	}
	WriteJSON(writer, http.StatusOK, map[string]any{
		"status":           "ok",
		"online_agents":    server.OnlineAgentCount(),
		"allowed_channels": server.config.AllowedChannels,
	})
}

func (server *TunnelServer) OnlineAgentCount() int {
	server.agentsLock.Lock()
	defer server.agentsLock.Unlock()
	return len(server.agents)
}

func (server *TunnelServer) addAgent(session *agentSession) {
	server.agentsLock.Lock()
	server.agents = append(server.agents, session)
	close(server.agentReady)
	server.agentReady = make(chan struct{})
	count := len(server.agents)
	server.agentsLock.Unlock()
	log.Printf("[tasknexus-tunnel-server] agent connected id=%s online=%d", session.id, count)
}

func (server *TunnelServer) removeAgent(session *agentSession) {
	server.agentsLock.Lock()
	for index, current := range server.agents {
		if current.id == session.id {
			server.agents = append(server.agents[:index], server.agents[index+1:]...)
			break
		}
	}
	count := len(server.agents)
	server.agentsLock.Unlock()
	session.closeSession()
	log.Printf("[tasknexus-tunnel-server] agent disconnected id=%s online=%d", session.id, count)
}

func (server *TunnelServer) pickAgent(requestContext context.Context) (*agentSession, error) {
	deadline := time.NewTimer(server.config.AgentWaitTimeout)
	defer deadline.Stop()

	for {
		server.agentsLock.Lock()
		for len(server.agents) > 0 {
			selected := server.agents[server.nextIndex%len(server.agents)]
			server.nextIndex++
			if !selected.session.IsClosed() {
				server.agentsLock.Unlock()
				return selected, nil
			}
			for index, current := range server.agents {
				if current.id == selected.id {
					server.agents = append(server.agents[:index], server.agents[index+1:]...)
					break
				}
			}
		}
		waitSignal := server.agentReady
		server.agentsLock.Unlock()

		select {
		case <-waitSignal:
		case <-deadline.C:
			return nil, errors.New("内网隧道代理离线，请稍后重试")
		case <-requestContext.Done():
			return nil, requestContext.Err()
		}
	}
}

func (server *TunnelServer) handleTunnelWS(writer http.ResponseWriter, request *http.Request) {
	if !IsBearerAuthorized(request, server.config.SharedToken) {
		WriteJSONError(writer, http.StatusUnauthorized, "隧道鉴权失败")
		return
	}

	connection, err := server.upgrader.Upgrade(writer, request, nil)
	if err != nil {
		log.Printf("[tasknexus-tunnel-server] websocket upgrade failed: %v", err)
		return
	}

	yamuxConfig := yamux.DefaultConfig()
	yamuxConfig.EnableKeepAlive = true
	yamuxConfig.KeepAliveInterval = 30 * time.Second
	yamuxConfig.ConnectionWriteTimeout = 10 * time.Second
	yamuxConfig.LogOutput = io.Discard

	muxSession, err := yamux.Client(NewWebSocketNetConn(connection), yamuxConfig)
	if err != nil {
		_ = connection.Close()
		log.Printf("[tasknexus-tunnel-server] yamux session init failed: %v", err)
		return
	}

	sessionID := fmt.Sprintf("agent-%d", server.sessionSeq.Add(1))
	wrapped := newAgentSession(sessionID, muxSession, server.config.RequestTimeout)
	server.addAgent(wrapped)
	defer server.removeAgent(wrapped)

	<-muxSession.CloseChan()
}

func (server *TunnelServer) isSourceAllowed(request *http.Request) bool {
	if len(server.config.AllowedSourceCIDRs) == 0 {
		return true
	}
	clientIP := extractClientIP(request)
	if clientIP == nil {
		return false
	}
	for _, network := range server.config.AllowedSourceCIDRs {
		if network.Contains(clientIP) {
			return true
		}
	}
	return false
}

func extractClientIP(request *http.Request) net.IP {
	forwarded := strings.TrimSpace(request.Header.Get("X-Forwarded-For"))
	if forwarded != "" {
		first := strings.TrimSpace(strings.Split(forwarded, ",")[0])
		if parsed := net.ParseIP(first); parsed != nil {
			return parsed
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(request.RemoteAddr))
	if err != nil {
		return net.ParseIP(strings.TrimSpace(request.RemoteAddr))
	}
	return net.ParseIP(host)
}

func (server *TunnelServer) handlePublicProxy(writer http.ResponseWriter, request *http.Request) {
	rule, pathMatched, methodAllowed := MatchChannel(server.config.AllowedChannels, request.Method, request.URL.Path)
	if !pathMatched {
		WriteJSONError(writer, http.StatusNotFound, "接口不存在")
		return
	}
	if !methodAllowed {
		WriteJSONError(writer, http.StatusMethodNotAllowed, "当前隧道通道不支持该请求方法")
		return
	}
	if !server.isSourceAllowed(request) {
		WriteJSONError(writer, http.StatusForbidden, "来源 IP 未授权")
		return
	}

	maxBytes := server.config.MaxBodyBytes
	if rule.MaxBodyBytes > 0 && (maxBytes <= 0 || rule.MaxBodyBytes < maxBytes) {
		maxBytes = rule.MaxBodyBytes
	}
	if maxBytes > 0 {
		if request.ContentLength > maxBytes {
			WriteJSONError(writer, http.StatusRequestEntityTooLarge, "请求体超过大小限制")
			return
		}
		request.Body = http.MaxBytesReader(writer, request.Body, maxBytes)
	}

	session, err := server.pickAgent(request.Context())
	if err != nil {
		WriteJSONError(writer, http.StatusServiceUnavailable, "内网隧道代理离线，请稍后重试")
		return
	}

	proxiedRequest := request
	if server.config.RequestTimeout > 0 {
		timeoutContext, cancel := context.WithTimeout(request.Context(), server.config.RequestTimeout)
		defer cancel()
		proxiedRequest = request.WithContext(timeoutContext)
	}

	session.reverseProxy.ServeHTTP(writer, proxiedRequest)
}
