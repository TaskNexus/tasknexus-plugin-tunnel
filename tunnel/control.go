package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

func NewControlHandler(controlToken string, agent *TunnelAgent) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			WriteJSONError(writer, http.StatusMethodNotAllowed, "仅支持 GET 请求")
			return
		}
		WriteJSON(writer, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/internal/config", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPut {
			WriteJSONError(writer, http.StatusMethodNotAllowed, "仅支持 PUT 请求")
			return
		}
		if !IsBearerAuthorized(request, controlToken) {
			WriteJSONError(writer, http.StatusUnauthorized, "控制面鉴权令牌无效")
			return
		}
		body, err := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		if err != nil {
			WriteJSONError(writer, http.StatusBadRequest, "读取配置请求体失败")
			return
		}
		var incoming AgentRuntimeConfig
		if err := json.Unmarshal(body, &incoming); err != nil {
			WriteJSONError(writer, http.StatusBadRequest, "配置载荷不是合法 JSON 对象")
			return
		}
		status, err := agent.ApplyConfig(incoming)
		if err != nil {
			WriteJSONError(writer, http.StatusBadRequest, err.Error())
			return
		}
		WriteJSON(writer, http.StatusOK, status)
	})

	mux.HandleFunc("/internal/status", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			WriteJSONError(writer, http.StatusMethodNotAllowed, "仅支持 GET 请求")
			return
		}
		if !IsBearerAuthorized(request, controlToken) {
			WriteJSONError(writer, http.StatusUnauthorized, "控制面鉴权令牌无效")
			return
		}
		WriteJSON(writer, http.StatusOK, agent.Status())
	})

	return mux
}

type UpstreamControlClient struct {
	baseURL      string
	controlToken string
	httpClient   *http.Client
}

func NewUpstreamControlClient(baseURL string, controlToken string) *UpstreamControlClient {
	return &UpstreamControlClient{
		baseURL:      strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		controlToken: strings.TrimSpace(controlToken),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (client *UpstreamControlClient) FetchConfig(requestContext context.Context) (AgentRuntimeConfig, error) {
	request, err := http.NewRequestWithContext(
		requestContext,
		http.MethodGet,
		client.baseURL+"/api/tunnel/internal/agent-config/",
		nil,
	)
	if err != nil {
		return AgentRuntimeConfig{}, err
	}
	request.Header.Set("Authorization", "Bearer "+client.controlToken)
	request.Header.Set("Accept", "application/json")

	response, err := client.httpClient.Do(request)
	if err != nil {
		return AgentRuntimeConfig{}, err
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return AgentRuntimeConfig{}, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return AgentRuntimeConfig{}, fmt.Errorf("拉取隧道配置失败(HTTP %d): %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload AgentRuntimeConfig
	if err := json.Unmarshal(body, &payload); err != nil {
		return AgentRuntimeConfig{}, fmt.Errorf("解析隧道配置失败: %w", err)
	}
	return payload, nil
}

func (client *UpstreamControlClient) ReportHeartbeat(requestContext context.Context, status AgentStatus) error {
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(
		requestContext,
		http.MethodPost,
		client.baseURL+"/api/tunnel/internal/heartbeat/",
		bytes.NewReader(raw),
	)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+client.controlToken)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")

	response, err := client.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("上报心跳失败(HTTP %d)", response.StatusCode)
	}
	return nil
}

func StartControlSyncLoop(
	runContext context.Context,
	upstreamClient *UpstreamControlClient,
	agent *TunnelAgent,
) {
	syncedOnce := false
	for {
		syncContext, cancel := context.WithTimeout(runContext, 10*time.Second)
		incomingConfig, err := upstreamClient.FetchConfig(syncContext)
		if err != nil {
			log.Printf("[tasknexus-tunnel-agent] fetch config failed: %v", err)
		} else {
			if _, applyErr := agent.ApplyConfig(incomingConfig); applyErr != nil {
				log.Printf("[tasknexus-tunnel-agent] apply config failed: %v", applyErr)
			} else if !syncedOnce {
				log.Printf("[tasknexus-tunnel-agent] initial config synced version=%s", incomingConfig.ConfigVersion)
				syncedOnce = true
			}
		}

		if heartbeatErr := upstreamClient.ReportHeartbeat(syncContext, agent.Status()); heartbeatErr != nil {
			log.Printf("[tasknexus-tunnel-agent] report heartbeat failed: %v", heartbeatErr)
		}
		cancel()

		interval := 5 * time.Second
		if syncedOnce {
			interval = 10 * time.Second
		}
		select {
		case <-runContext.Done():
			return
		case <-time.After(interval):
		}
	}
}
