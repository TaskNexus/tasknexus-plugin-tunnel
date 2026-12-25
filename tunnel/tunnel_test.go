package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func waitUntil(t *testing.T, timeout time.Duration, condition func() bool, description string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", description)
}

func TestEndToEndWebhookForwardAndHeaderInjection(t *testing.T) {
	var receivedRelayFlag string
	var receivedRelayToken string
	var receivedTunnelChannel string
	var receivedTunnelToken string
	var receivedSignature string
	var receivedBody string

	backendServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		receivedRelayFlag = request.Header.Get(RelayHeaderFlag)
		receivedRelayToken = request.Header.Get(RelayHeaderToken)
		receivedTunnelChannel = request.Header.Get(TunnelHeaderFlag)
		receivedTunnelToken = request.Header.Get(TunnelHeaderToken)
		receivedSignature = request.Header.Get("X-Webhook-Signature")
		rawBody, _ := io.ReadAll(request.Body)
		receivedBody = string(rawBody)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write([]byte(`{"status":"accepted","celery_task_id":"task-1"}`))
	}))
	defer backendServer.Close()

	tunnelServer := NewTunnelServer(ServerConfig{
		SharedToken:      "shared-secret-token",
		AllowedChannels:  []string{ChannelWebhook},
		MaxBodyBytes:     1024,
		AgentWaitTimeout: 2 * time.Second,
		RequestTimeout:   5 * time.Second,
	})
	publicHTTP := httptest.NewServer(tunnelServer.Handler())
	defer publicHTTP.Close()

	runContext, cancel := context.WithCancel(context.Background())
	defer cancel()

	agent, err := NewTunnelAgent(runContext, AgentStaticConfig{
		InstanceID:     "agent-pod-1",
		BackendURL:     backendServer.URL,
		ControlToken:   "managed-control-token",
		InitialBackoff: 50 * time.Millisecond,
		MaxBackoff:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("创建代理失败: %v", err)
	}
	defer agent.Stop()

	wsURL := "ws" + strings.TrimPrefix(publicHTTP.URL, "http") + "/tunnel/ws"
	_, err = agent.ApplyConfig(AgentRuntimeConfig{
		ConfigVersion:     "v1",
		Enabled:           true,
		TunnelServerURL:   wsURL,
		SharedToken:       "shared-secret-token",
		EnabledChannels:   []string{ChannelWebhook},
		RequestTimeoutSec: 5,
		TunnelConnections: 2,
	})
	if err != nil {
		t.Fatalf("应用配置失败: %v", err)
	}

	waitUntil(t, 3*time.Second, func() bool {
		return tunnelServer.OnlineAgentCount() == 2 && agent.Status().ActiveTunnels == 2
	}, "2 条代理隧道上线")

	webhookPath := "/api/tasks/webhook/abcdefghijklmnop1234/trigger/"
	request, err := http.NewRequest(
		http.MethodPost,
		publicHTTP.URL+webhookPath,
		bytes.NewBufferString(`{"event":"crash.alert"}`),
	)
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Webhook-Signature", "sha256=demo")
	request.Header.Set(RelayHeaderToken, "spoofed-token")
	request.Header.Set(TunnelHeaderToken, "spoofed-tunnel-token")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("调用公网入口失败: %v", err)
	}
	defer response.Body.Close()

	bodyBytes, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("期望状态码 202，实际 %d: %s", response.StatusCode, string(bodyBytes))
	}
	if receivedRelayFlag != "1" {
		t.Fatalf("期望 X-Webhook-Relay=1，实际 %q", receivedRelayFlag)
	}
	if receivedRelayToken != "managed-control-token" {
		t.Fatalf("期望注入托管令牌，实际 %q", receivedRelayToken)
	}
	if receivedTunnelChannel != ChannelWebhook || receivedTunnelToken != "managed-control-token" {
		t.Fatalf("期望注入通道头，实际 channel=%q token=%q", receivedTunnelChannel, receivedTunnelToken)
	}
	if receivedSignature != "sha256=demo" {
		t.Fatalf("期望透传签名头，实际 %q", receivedSignature)
	}
	if receivedBody != `{"event":"crash.alert"}` {
		t.Fatalf("请求体不一致: %q", receivedBody)
	}
	if agent.Status().RequestsForwarded != 1 {
		t.Fatalf("期望转发计数为 1，实际 %d", agent.Status().RequestsForwarded)
	}

	_, err = agent.ApplyConfig(AgentRuntimeConfig{
		ConfigVersion:     "v2",
		Enabled:           true,
		TunnelServerURL:   wsURL,
		SharedToken:       "shared-secret-token",
		EnabledChannels:   []string{},
		RequestTimeoutSec: 5,
		TunnelConnections: 2,
	})
	if err != nil {
		t.Fatalf("热更新关闭通道失败: %v", err)
	}

	blockedRequest, _ := http.NewRequest(
		http.MethodPost,
		publicHTTP.URL+webhookPath,
		bytes.NewBufferString(`{"event":"blocked"}`),
	)
	blockedResponse, err := http.DefaultClient.Do(blockedRequest)
	if err != nil {
		t.Fatalf("发送禁用通道测试请求失败: %v", err)
	}
	defer blockedResponse.Body.Close()
	if blockedResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("关闭 webhook 通道后期望 404，实际 %d", blockedResponse.StatusCode)
	}
}

func TestServerSecurityRestrictionsAndHealth(t *testing.T) {
	cidrs, err := parseCIDRList("10.0.0.0/8")
	if err != nil {
		t.Fatalf("解析 CIDR 失败: %v", err)
	}
	tunnelServer := NewTunnelServer(ServerConfig{
		SharedToken:        "secret",
		AllowedChannels:    []string{ChannelWebhook},
		AllowedSourceCIDRs: cidrs,
		MaxBodyBytes:       16,
		AgentWaitTimeout:   100 * time.Millisecond,
	})
	publicHTTP := httptest.NewServer(tunnelServer.Handler())
	defer publicHTTP.Close()

	healthResp, err := http.Get(publicHTTP.URL + "/healthz")
	if err != nil {
		t.Fatalf("健康检查失败: %v", err)
	}
	defer healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("健康检查期望 200，实际 %d", healthResp.StatusCode)
	}
	var healthBody map[string]any
	_ = json.NewDecoder(healthResp.Body).Decode(&healthBody)
	if healthBody["status"] != "ok" {
		t.Fatalf("健康检查响应异常: %+v", healthBody)
	}

	notFoundResp, _ := http.Post(publicHTTP.URL+"/api/projects/", "application/json", nil)
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("非白名单路径期望 404，实际 %d", notFoundResp.StatusCode)
	}
	_ = notFoundResp.Body.Close()

	webhookURL := publicHTTP.URL + "/api/tasks/webhook/abcdefghijklmnop1234/trigger/"
	methodResp, _ := http.Get(webhookURL)
	if methodResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET 请求期望 405，实际 %d", methodResp.StatusCode)
	}
	_ = methodResp.Body.Close()

	deniedCIDRResp, _ := http.Post(webhookURL, "application/json", strings.NewReader("{}"))
	if deniedCIDRResp.StatusCode != http.StatusForbidden {
		t.Fatalf("非白名单 IP 期望 403，实际 %d", deniedCIDRResp.StatusCode)
	}
	_ = deniedCIDRResp.Body.Close()

	oversizedReq, _ := http.NewRequest(http.MethodPost, webhookURL, strings.NewReader(`{"body":"exceeds-sixteen-bytes"}`))
	oversizedReq.Header.Set("X-Forwarded-For", "10.1.2.3")
	oversizedResp, _ := http.DefaultClient.Do(oversizedReq)
	if oversizedResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("超大请求体期望 413，实际 %d", oversizedResp.StatusCode)
	}
	_ = oversizedResp.Body.Close()

	unauthWSResp, _ := http.Get(publicHTTP.URL + "/tunnel/ws")
	if unauthWSResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未鉴权 WS 期望 401，实际 %d", unauthWSResp.StatusCode)
	}
	_ = unauthWSResp.Body.Close()
}

func TestControlPlaneAuthAndSyncLoop(t *testing.T) {
	var configFetches atomic.Int32
	var heartbeats atomic.Int32

	hostServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !IsBearerAuthorized(request, "control-secret") {
			WriteJSONError(writer, http.StatusUnauthorized, "未授权")
			return
		}
		switch request.URL.Path {
		case "/api/tunnel/internal/agent-config/":
			configFetches.Add(1)
			WriteJSON(writer, http.StatusOK, AgentRuntimeConfig{
				ConfigVersion:     "sync-1",
				Enabled:           false,
				EnabledChannels:   []string{ChannelWebhook},
				RequestTimeoutSec: 15,
				TunnelConnections: 1,
			})
		case "/api/tunnel/internal/heartbeat/":
			heartbeats.Add(1)
			WriteJSON(writer, http.StatusOK, map[string]bool{"ok": true})
		default:
			WriteJSONError(writer, http.StatusNotFound, "不存在")
		}
	}))
	defer hostServer.Close()

	runContext, cancel := context.WithCancel(context.Background())
	defer cancel()

	agent, err := NewTunnelAgent(runContext, AgentStaticConfig{
		InstanceID:   "sync-pod-1",
		BackendURL:   hostServer.URL,
		ControlToken: "control-secret",
	})
	if err != nil {
		t.Fatalf("初始化代理失败: %v", err)
	}
	defer agent.Stop()

	controlHTTP := httptest.NewServer(NewControlHandler("control-secret", agent))
	defer controlHTTP.Close()

	healthResp, err := http.Get(controlHTTP.URL + "/health")
	if err != nil || healthResp.StatusCode != http.StatusOK {
		t.Fatalf("控制面健康检查失败: err=%v", err)
	}
	_ = healthResp.Body.Close()

	unauthStatus, _ := http.Get(controlHTTP.URL + "/internal/status")
	if unauthStatus.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未鉴权状态接口期望 401，实际 %d", unauthStatus.StatusCode)
	}
	_ = unauthStatus.Body.Close()

	putReq, _ := http.NewRequest(
		http.MethodPut,
		controlHTTP.URL+"/internal/config",
		strings.NewReader(`{"config_version":"manual-1","enabled":false,"enabled_channels":["webhook"]}`),
	)
	putReq.Header.Set("Authorization", "Bearer control-secret")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("推送配置失败: err=%v status=%v", err, putResp)
	}
	_ = putResp.Body.Close()

	go StartControlSyncLoop(runContext, NewUpstreamControlClient(hostServer.URL, "control-secret"), agent)
	waitUntil(t, 3*time.Second, func() bool {
		return configFetches.Load() >= 1 && heartbeats.Load() >= 1 && agent.Status().ConfigVersion == "sync-1"
	}, "拉取配置与心跳上报完成")
}
