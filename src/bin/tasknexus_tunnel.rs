use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{any, get, put},
};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Parser, Subcommand};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tasknexus_plugin_tunnel::auth::verify_bearer_token_strict;
use tokio::sync::{Mutex, Notify, RwLock, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as ClientWsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue as ClientHeaderValue;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION as CLIENT_AUTHORIZATION;
use tracing::{info, warn};
use uuid::Uuid;

const CHANNEL_WEBHOOK: &str = "webhook";
const WEBHOOK_PATH_PATTERN: &str = r"^/api/tasks/webhook/[A-Za-z0-9_-]{16,64}/trigger/?$";
const RELAY_HEADER_FLAG: &str = "X-Webhook-Relay";
const RELAY_HEADER_TOKEN: &str = "X-Webhook-Relay-Token";
const TUNNEL_HEADER_FLAG: &str = "X-Tunnel-Channel";
const TUNNEL_HEADER_TOKEN: &str = "X-Tunnel-Token";
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

const RESERVED_TUNNEL_HEADERS: &[&str] = &[
    "x-webhook-relay",
    "x-webhook-relay-token",
    "x-tunnel-channel",
    "x-tunnel-token",
];

#[derive(Parser)]
#[command(name = "tasknexus-tunnel", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Server {
        #[arg(long, env = "LISTEN_ADDR", default_value = "0.0.0.0:8090")]
        listen_address: SocketAddr,
        #[arg(long, env = "TUNNEL_SHARED_TOKEN", default_value = "")]
        shared_token: String,
        #[arg(long, env = "ALLOWED_CHANNELS", default_value = "webhook")]
        allowed_channels: String,
        #[arg(long, env = "MAX_BODY_BYTES", default_value_t = DEFAULT_MAX_BODY_BYTES)]
        max_body_bytes: usize,
        #[arg(long, env = "AGENT_WAIT_TIMEOUT_SECONDS", default_value_t = 2)]
        agent_wait_timeout_seconds: u64,
        #[arg(long, env = "REQUEST_TIMEOUT_SECONDS", default_value_t = 15)]
        request_timeout_seconds: u64,
    },
    Agent {
        #[arg(long, default_value_t = false)]
        managed: bool,
        #[arg(long, env = "CONTROL_BIND_ADDR", default_value = "0.0.0.0:8791")]
        control_bind_address: SocketAddr,
        #[arg(long, env = "TUNNEL_CONTROL_TOKEN", default_value = "")]
        control_token: String,
        #[arg(
            long,
            env = "TASKNEXUS_BACKEND_URL",
            default_value = "http://127.0.0.1:8080"
        )]
        backend_url: String,
        #[arg(long, env = "TUNNEL_INSTANCE_ID", default_value = "")]
        instance_id: String,
        #[arg(long, env = "TUNNEL_SERVER_URL", default_value = "")]
        tunnel_server_url: String,
        #[arg(long, env = "TUNNEL_SHARED_TOKEN", default_value = "")]
        shared_token: String,
        #[arg(long, env = "ENABLED_CHANNELS", default_value = "webhook")]
        enabled_channels: String,
        #[arg(long, env = "REQUEST_TIMEOUT_SECONDS", default_value_t = 15)]
        request_timeout_seconds: u64,
        #[arg(long, env = "TUNNEL_CONNECTIONS", default_value_t = 1)]
        tunnel_connections: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TunnelFrame {
    frame_type: String,
    id: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    headers: HashMap<String, Vec<String>>,
    #[serde(default)]
    body: Vec<u8>,
    #[serde(default)]
    status: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentRuntimeConfig {
    #[serde(default)]
    config_version: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    tunnel_server_url: String,
    #[serde(default)]
    tunnel_shared_token: String,
    #[serde(default)]
    enabled_channels: Vec<String>,
    #[serde(default = "default_request_timeout_seconds")]
    request_timeout_seconds: u64,
    #[serde(default = "default_tunnel_connections")]
    tunnel_connections: usize,
}

impl Default for AgentRuntimeConfig {
    fn default() -> Self {
        Self {
            config_version: String::new(),
            enabled: false,
            tunnel_server_url: String::new(),
            tunnel_shared_token: String::new(),
            enabled_channels: vec![CHANNEL_WEBHOOK.to_string()],
            request_timeout_seconds: default_request_timeout_seconds(),
            tunnel_connections: default_tunnel_connections(),
        }
    }
}

fn default_request_timeout_seconds() -> u64 {
    15
}

fn default_tunnel_connections() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentStatus {
    instance_id: String,
    config_version: String,
    enabled: bool,
    state: String,
    connected: bool,
    tunnel_server_url: String,
    enabled_channels: Vec<String>,
    desired_tunnels: usize,
    active_tunnels: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    connected_at: Option<String>,
    last_heartbeat: String,
    requests_forwarded: u64,
    last_error: String,
}

fn normalize_channel_list(channels: &[String]) -> Result<Vec<String>, String> {
    let mut normalized = Vec::new();
    for raw in channels {
        let name = raw.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if name != CHANNEL_WEBHOOK {
            return Err(format!("不支持的隧道能力通道：{name}"));
        }
        if !normalized.contains(&name) {
            normalized.push(name);
        }
    }
    normalized.sort();
    Ok(normalized)
}

fn parse_channel_csv(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(vec![CHANNEL_WEBHOOK.to_string()]);
    }
    let parts: Vec<String> = trimmed.split(',').map(str::to_string).collect();
    normalize_channel_list(&parts)
}

fn is_hop_by_hop_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    HOP_BY_HOP_HEADERS.contains(&lower.as_str())
}

fn is_reserved_tunnel_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    RESERVED_TUNNEL_HEADERS.contains(&lower.as_str())
}

fn extract_forwardable_headers(headers: &HeaderMap, strip_reserved: bool) -> HashMap<String, Vec<String>> {
    let mut output: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in headers {
        let header_name = name.as_str();
        if is_hop_by_hop_header(header_name) {
            continue;
        }
        if strip_reserved && is_reserved_tunnel_header(header_name) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            output
                .entry(header_name.to_string())
                .or_default()
                .push(text.to_string());
        }
    }
    output
}

fn match_channel(
    allowed_channels: &[String],
    webhook_regex: &Regex,
    method: &str,
    path_without_query: &str,
) -> (bool, bool) {
    if !allowed_channels.iter().any(|channel| channel == CHANNEL_WEBHOOK) {
        return (false, false);
    }
    if !webhook_regex.is_match(path_without_query) {
        return (false, false);
    }
    (true, method.eq_ignore_ascii_case("POST"))
}

struct ServerState {
    shared_token: String,
    allowed_channels: Vec<String>,
    max_body_bytes: usize,
    agent_wait_timeout: Duration,
    request_timeout: Duration,
    agents: DashMap<String, mpsc::UnboundedSender<TunnelFrame>>,
    agent_keys: RwLock<Vec<String>>,
    next_agent_index: AtomicUsize,
    agent_ready: Notify,
    pending: DashMap<String, oneshot::Sender<TunnelFrame>>,
    webhook_regex: Regex,
}

impl ServerState {
    fn new(
        shared_token: String,
        allowed_channels: Vec<String>,
        max_body_bytes: usize,
        agent_wait_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, String> {
        let webhook_regex = Regex::new(WEBHOOK_PATH_PATTERN)
            .map_err(|error| format!("初始化 Webhook 路由匹配规则失败：{error}"))?;
        Ok(Self {
            shared_token: shared_token.trim().to_string(),
            allowed_channels,
            max_body_bytes,
            agent_wait_timeout,
            request_timeout,
            agents: DashMap::new(),
            agent_keys: RwLock::new(Vec::new()),
            next_agent_index: AtomicUsize::new(0),
            agent_ready: Notify::new(),
            pending: DashMap::new(),
            webhook_regex,
        })
    }

    async fn register_agent(&self, agent_key: String, sender: mpsc::UnboundedSender<TunnelFrame>) {
        self.agents.insert(agent_key.clone(), sender);
        let mut keys = self.agent_keys.write().await;
        keys.push(agent_key);
        drop(keys);
        self.agent_ready.notify_waiters();
    }

    async fn unregister_agent(&self, agent_key: &str) {
        self.agents.remove(agent_key);
        let mut keys = self.agent_keys.write().await;
        keys.retain(|existing| existing != agent_key);
    }

    async fn pick_agent_sender(&self) -> Option<mpsc::UnboundedSender<TunnelFrame>> {
        let deadline = Instant::now() + self.agent_wait_timeout;
        loop {
            let keys = self.agent_keys.read().await;
            if !keys.is_empty() {
                let start = self.next_agent_index.fetch_add(1, Ordering::Relaxed);
                for offset in 0..keys.len() {
                    let key = &keys[(start + offset) % keys.len()];
                    if let Some(entry) = self.agents.get(key) {
                        return Some(entry.value().clone());
                    }
                }
            }
            drop(keys);

            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline - now;
            if tokio::time::timeout(remaining, self.agent_ready.notified())
                .await
                .is_err()
            {
                return None;
            }
        }
    }
}

fn build_server_router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/healthz", get(server_healthz))
        .route("/tunnel/ws", get(accept_agent_websocket))
        .fallback(any(proxy_public_request))
        .with_state(state)
}

async fn server_healthz(State(state): State<Arc<ServerState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "online_agents": state.agents.len(),
        "allowed_channels": state.allowed_channels
    }))
}

async fn accept_agent_websocket(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    websocket: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if !verify_bearer_token_strict(&headers, &state.shared_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "隧道鉴权失败" })),
        )
            .into_response();
    }
    match websocket {
        Ok(upgrade) => upgrade.on_upgrade(move |socket: WebSocket| handle_agent_socket(socket, state)),
        Err(rejection) => rejection.into_response(),
    }
}

async fn handle_agent_socket(socket: WebSocket, state: Arc<ServerState>) {
    let agent_key = Uuid::now_v7().to_string();
    let (mut sink, mut stream) = socket.split();
    let (sender, mut receiver) = mpsc::unbounded_channel::<TunnelFrame>();
    state.register_agent(agent_key.clone(), sender).await;

    let writer = tokio::spawn(async move {
        while let Some(frame) = receiver.recv().await {
            if let Ok(text) = serde_json::to_string(&frame)
                && sink.send(Message::Text(text.into())).await.is_err()
            {
                break;
            }
        }
    });

    while let Some(Ok(message)) = stream.next().await {
        match message {
            Message::Text(text) => {
                if let Ok(frame) = serde_json::from_str::<TunnelFrame>(&text)
                    && frame.frame_type == "response"
                    && let Some((_, responder)) = state.pending.remove(&frame.id)
                {
                    let _ = responder.send(frame);
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    state.unregister_agent(&agent_key).await;
}

async fn proxy_public_request(
    State(state): State<Arc<ServerState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path_without_query = uri.path();
    let (path_matched, method_allowed) = match_channel(
        &state.allowed_channels,
        &state.webhook_regex,
        method.as_str(),
        path_without_query,
    );
    if !path_matched {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "路径不在允许通道白名单内" })),
        )
            .into_response();
    }
    if !method_allowed {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            Json(json!({ "error": "当前隧道通道不支持该请求方法" })),
        )
            .into_response();
    }
    if state.max_body_bytes > 0 && body.len() > state.max_body_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "请求体超过大小限制" })),
        )
            .into_response();
    }

    let Some(agent_sender) = state.pick_agent_sender().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "暂无在线隧道代理" })),
        )
            .into_response();
    };

    let request_id = Uuid::now_v7().to_string();
    let (response_sender, response_receiver) = oneshot::channel();
    state.pending.insert(request_id.clone(), response_sender);

    let full_path = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(path_without_query)
        .to_string();
    let forwarded_headers = extract_forwardable_headers(&headers, true);
    let frame = TunnelFrame {
        frame_type: "request".to_string(),
        id: request_id.clone(),
        method: method.as_str().to_string(),
        path: full_path,
        headers: forwarded_headers,
        body: body.to_vec(),
        status: 0,
    };

    if agent_sender.send(frame).is_err() {
        state.pending.remove(&request_id);
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "发送隧道请求失败" })),
        )
            .into_response();
    }

    match tokio::time::timeout(state.request_timeout, response_receiver).await {
        Ok(Ok(reply)) => {
            let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut response_headers = HeaderMap::new();
            for (header_name, values) in &reply.headers {
                if is_hop_by_hop_header(header_name) {
                    continue;
                }
                if let Ok(parsed_name) = HeaderName::from_bytes(header_name.as_bytes()) {
                    for value in values {
                        if let Ok(parsed_value) = HeaderValue::from_str(value) {
                            response_headers.append(parsed_name.clone(), parsed_value);
                        }
                    }
                }
            }
            (status, response_headers, reply.body).into_response()
        }
        _ => {
            state.pending.remove(&request_id);
            (
                StatusCode::GATEWAY_TIMEOUT,
                Json(json!({ "error": "隧道请求超时" })),
            )
                .into_response()
        }
    }
}

struct AgentLiveMetrics {
    active_tunnels: usize,
    connected_at: Option<DateTime<Utc>>,
    last_error: String,
}

struct WorkerGroup {
    connection_key: String,
    shutdown_sender: Option<watch::Sender<bool>>,
    handles: Vec<JoinHandle<()>>,
}

struct ManagedAgentState {
    instance_id: String,
    backend_url: String,
    control_token: String,
    initial_backoff: Duration,
    max_backoff: Duration,
    http_client: reqwest::Client,
    webhook_regex: Regex,
    runtime_config: RwLock<AgentRuntimeConfig>,
    workers: Mutex<WorkerGroup>,
    metrics: Mutex<AgentLiveMetrics>,
    requests_forwarded: AtomicU64,
}

impl ManagedAgentState {
    fn new(
        instance_id: String,
        backend_url: String,
        control_token: String,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Result<Self, String> {
        let resolved_instance_id = if instance_id.trim().is_empty() {
            std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "tunnel-agent".to_string())
        } else {
            instance_id.trim().to_string()
        };
        let webhook_regex = Regex::new(WEBHOOK_PATH_PATTERN)
            .map_err(|error| format!("初始化 Webhook 路由匹配规则失败：{error}"))?;
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("初始化代理 HTTP 客户端失败：{error}"))?;
        Ok(Self {
            instance_id: resolved_instance_id,
            backend_url: backend_url.trim().trim_end_matches('/').to_string(),
            control_token: control_token.trim().to_string(),
            initial_backoff,
            max_backoff,
            http_client,
            webhook_regex,
            runtime_config: RwLock::new(AgentRuntimeConfig::default()),
            workers: Mutex::new(WorkerGroup {
                connection_key: String::new(),
                shutdown_sender: None,
                handles: Vec::new(),
            }),
            metrics: Mutex::new(AgentLiveMetrics {
                active_tunnels: 0,
                connected_at: None,
                last_error: String::new(),
            }),
            requests_forwarded: AtomicU64::new(0),
        })
    }

    async fn apply_config(
        self: &Arc<Self>,
        incoming: AgentRuntimeConfig,
    ) -> Result<AgentStatus, String> {
        let normalized_channels = normalize_channel_list(&incoming.enabled_channels)?;
        let request_timeout_seconds = if incoming.request_timeout_seconds == 0 {
            15
        } else {
            incoming.request_timeout_seconds.clamp(1, 300)
        };
        let tunnel_connections = if incoming.tunnel_connections == 0 {
            1
        } else {
            incoming.tunnel_connections.clamp(1, 4)
        };
        let normalized = AgentRuntimeConfig {
            config_version: incoming.config_version.trim().to_string(),
            enabled: incoming.enabled,
            tunnel_server_url: incoming.tunnel_server_url.trim().to_string(),
            tunnel_shared_token: incoming.tunnel_shared_token.trim().to_string(),
            enabled_channels: normalized_channels,
            request_timeout_seconds,
            tunnel_connections,
        };

        let should_connect = normalized.enabled
            && !normalized.tunnel_server_url.is_empty()
            && !normalized.tunnel_shared_token.is_empty();
        let next_key = if should_connect {
            format!(
                "{}|{}|{}",
                normalized.tunnel_server_url,
                normalized.tunnel_shared_token,
                normalized.tunnel_connections
            )
        } else {
            String::new()
        };

        *self.runtime_config.write().await = normalized.clone();

        let mut group = self.workers.lock().await;
        if group.connection_key == next_key {
            drop(group);
            return Ok(self.status().await);
        }

        if let Some(shutdown_sender) = group.shutdown_sender.take() {
            let _ = shutdown_sender.send(true);
        }
        for handle in group.handles.drain(..) {
            handle.abort();
        }
        group.connection_key = next_key;

        {
            let mut metrics = self.metrics.lock().await;
            metrics.active_tunnels = 0;
            metrics.connected_at = None;
            if !should_connect {
                metrics.last_error.clear();
            }
        }

        if should_connect {
            let (shutdown_sender, shutdown_receiver) = watch::channel(false);
            group.shutdown_sender = Some(shutdown_sender);
            for slot in 1..=normalized.tunnel_connections {
                let agent = Arc::clone(self);
                let server_url = normalized.tunnel_server_url.clone();
                let shared_token = normalized.tunnel_shared_token.clone();
                let worker_shutdown = shutdown_receiver.clone();
                let handle = tokio::spawn(async move {
                    run_tunnel_worker(agent, slot, server_url, shared_token, worker_shutdown).await;
                });
                group.handles.push(handle);
            }
        }
        drop(group);

        Ok(self.status().await)
    }

    async fn stop(&self) {
        let mut group = self.workers.lock().await;
        if let Some(shutdown_sender) = group.shutdown_sender.take() {
            let _ = shutdown_sender.send(true);
        }
        for handle in group.handles.drain(..) {
            handle.abort();
        }
        group.connection_key.clear();
    }

    async fn mark_connected(&self) {
        let mut metrics = self.metrics.lock().await;
        metrics.active_tunnels += 1;
        if metrics.connected_at.is_none() {
            metrics.connected_at = Some(Utc::now());
        }
        metrics.last_error.clear();
    }

    async fn mark_disconnected(&self) {
        let mut metrics = self.metrics.lock().await;
        metrics.active_tunnels = metrics.active_tunnels.saturating_sub(1);
        if metrics.active_tunnels == 0 {
            metrics.connected_at = None;
        }
    }

    async fn set_last_error(&self, message: String) {
        let mut metrics = self.metrics.lock().await;
        metrics.last_error = message;
    }

    async fn status(&self) -> AgentStatus {
        let current_config = self.runtime_config.read().await.clone();
        let metrics = self.metrics.lock().await;
        let active_tunnels = metrics.active_tunnels;
        let connected_at = metrics
            .connected_at
            .map(|timestamp| timestamp.to_rfc3339_opts(SecondsFormat::Secs, true));
        let last_error = metrics.last_error.clone();
        drop(metrics);

        let desired_tunnels = if current_config.enabled
            && !current_config.tunnel_server_url.is_empty()
            && !current_config.tunnel_shared_token.is_empty()
        {
            current_config.tunnel_connections
        } else {
            0
        };

        let state = if desired_tunnels == 0 {
            "idle"
        } else if active_tunnels > 0 {
            "connected"
        } else if !last_error.is_empty() {
            "error"
        } else {
            "connecting"
        };

        AgentStatus {
            instance_id: self.instance_id.clone(),
            config_version: current_config.config_version,
            enabled: current_config.enabled,
            state: state.to_string(),
            connected: active_tunnels > 0,
            tunnel_server_url: current_config.tunnel_server_url,
            enabled_channels: current_config.enabled_channels,
            desired_tunnels,
            active_tunnels,
            connected_at,
            last_heartbeat: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            requests_forwarded: self.requests_forwarded.load(Ordering::Relaxed),
            last_error,
        }
    }
}

async fn run_tunnel_worker(
    agent: Arc<ManagedAgentState>,
    slot: usize,
    server_url: String,
    shared_token: String,
    mut shutdown_receiver: watch::Receiver<bool>,
) {
    let mut backoff = agent.initial_backoff;
    loop {
        if *shutdown_receiver.borrow() {
            return;
        }
        let connected_started = Instant::now();
        let result = connect_and_serve(
            Arc::clone(&agent),
            slot,
            &server_url,
            &shared_token,
            &mut shutdown_receiver,
        )
        .await;
        if *shutdown_receiver.borrow() {
            return;
        }
        if connected_started.elapsed() > Duration::from_secs(30) {
            backoff = agent.initial_backoff;
        }
        if let Err(error) = result {
            agent.set_last_error(error.clone()).await;
            warn!("[tasknexus-tunnel-agent] slot={slot} 隧道连接断开：{error}");
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown_receiver.changed() => {
                if *shutdown_receiver.borrow() {
                    return;
                }
            }
        }
        backoff = (backoff * 2).min(agent.max_backoff);
    }
}

async fn connect_and_serve(
    agent: Arc<ManagedAgentState>,
    slot: usize,
    server_url: &str,
    shared_token: &str,
    shutdown_receiver: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let mut request = server_url
        .into_client_request()
        .map_err(|error| format!("构造隧道 WebSocket 请求失败：{error}"))?;
    let authorization_value = ClientHeaderValue::from_str(&format!("Bearer {shared_token}"))
        .map_err(|error| format!("构造隧道鉴权请求头失败：{error}"))?;
    request
        .headers_mut()
        .insert(CLIENT_AUTHORIZATION, authorization_value);

    let (websocket_stream, _response) = connect_async(request)
        .await
        .map_err(|error| format!("连接公网隧道服务端失败：{error}"))?;

    agent.mark_connected().await;
    info!("[tasknexus-tunnel-agent] slot={slot} 已连接公网隧道服务端：{server_url}");

    let (mut sink, mut stream) = websocket_stream.split();
    let (outbound_sender, mut outbound_receiver) = mpsc::unbounded_channel::<ClientWsMessage>();

    let writer_handle = tokio::spawn(async move {
        while let Some(message) = outbound_receiver.recv().await {
            if sink.send(message).await.is_err() {
                break;
            }
        }
    });

    let disconnect_reason = loop {
        tokio::select! {
            _ = shutdown_receiver.changed() => {
                if *shutdown_receiver.borrow() {
                    break Ok(());
                }
            }
            next_item = stream.next() => {
                match next_item {
                    Some(Ok(ClientWsMessage::Text(text))) => {
                        if let Ok(frame) = serde_json::from_str::<TunnelFrame>(&text)
                            && frame.frame_type == "request"
                        {
                            let agent_clone = Arc::clone(&agent);
                            let sender_clone = outbound_sender.clone();
                            tokio::spawn(async move {
                                let reply = forward_request_to_backend(agent_clone, frame).await;
                                if let Ok(serialized) = serde_json::to_string(&reply) {
                                    let _ = sender_clone.send(ClientWsMessage::Text(serialized.into()));
                                }
                            });
                        }
                    }
                    Some(Ok(ClientWsMessage::Ping(payload))) => {
                        let _ = outbound_sender.send(ClientWsMessage::Pong(payload));
                    }
                    Some(Ok(ClientWsMessage::Close(_))) | None => {
                        break Err("公网隧道连接已关闭".to_string());
                    }
                    Some(Err(error)) => {
                        break Err(format!("隧道连接读取异常：{error}"));
                    }
                    _ => {}
                }
            }
        }
    };

    writer_handle.abort();
    agent.mark_disconnected().await;
    disconnect_reason
}

fn json_error_frame(request_id: String, status: StatusCode, message: &str) -> TunnelFrame {
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        vec!["application/json; charset=utf-8".to_string()],
    );
    let body = serde_json::to_vec(&json!({ "error": message })).unwrap_or_default();
    TunnelFrame {
        frame_type: "response".to_string(),
        id: request_id,
        method: String::new(),
        path: String::new(),
        headers,
        body,
        status: status.as_u16(),
    }
}

async fn forward_request_to_backend(
    agent: Arc<ManagedAgentState>,
    frame: TunnelFrame,
) -> TunnelFrame {
    let current_config = agent.runtime_config.read().await.clone();
    if !current_config.enabled {
        return json_error_frame(frame.id, StatusCode::SERVICE_UNAVAILABLE, "公网隧道已停用");
    }

    let path_without_query = frame.path.split('?').next().unwrap_or(&frame.path);
    let (path_matched, method_allowed) = match_channel(
        &current_config.enabled_channels,
        &agent.webhook_regex,
        &frame.method,
        path_without_query,
    );
    if !path_matched {
        return json_error_frame(
            frame.id,
            StatusCode::NOT_FOUND,
            "接口不存在或对应隧道通道未开启",
        );
    }
    if !method_allowed {
        return json_error_frame(
            frame.id,
            StatusCode::METHOD_NOT_ALLOWED,
            "当前隧道通道不支持该请求方法",
        );
    }

    let Ok(method) = reqwest::Method::from_bytes(frame.method.as_bytes()) else {
        return json_error_frame(frame.id, StatusCode::BAD_REQUEST, "请求方法非法");
    };

    let target_url = format!("{}{}", agent.backend_url, frame.path);
    let mut outbound = agent
        .http_client
        .request(method, &target_url)
        .timeout(Duration::from_secs(current_config.request_timeout_seconds));

    for (header_name, values) in &frame.headers {
        if is_hop_by_hop_header(header_name) || is_reserved_tunnel_header(header_name) {
            continue;
        }
        for value in values {
            outbound = outbound.header(header_name.as_str(), value.as_str());
        }
    }

    outbound = outbound
        .header(TUNNEL_HEADER_FLAG, CHANNEL_WEBHOOK)
        .header(RELAY_HEADER_FLAG, "1");
    if !agent.control_token.is_empty() {
        outbound = outbound
            .header(TUNNEL_HEADER_TOKEN, agent.control_token.as_str())
            .header(RELAY_HEADER_TOKEN, agent.control_token.as_str());
    }
    if !frame.body.is_empty() {
        outbound = outbound.body(frame.body);
    }

    agent.requests_forwarded.fetch_add(1, Ordering::Relaxed);

    match outbound.send().await {
        Ok(upstream) => {
            let status = upstream.status().as_u16();
            let mut response_headers: HashMap<String, Vec<String>> = HashMap::new();
            for (header_name, value) in upstream.headers() {
                let name = header_name.as_str();
                if is_hop_by_hop_header(name) {
                    continue;
                }
                if let Ok(text) = value.to_str() {
                    response_headers
                        .entry(name.to_string())
                        .or_default()
                        .push(text.to_string());
                }
            }
            let body = upstream.bytes().await.unwrap_or_default().to_vec();
            TunnelFrame {
                frame_type: "response".to_string(),
                id: frame.id,
                method: String::new(),
                path: String::new(),
                headers: response_headers,
                body,
                status,
            }
        }
        Err(error) => {
            if error.is_timeout() {
                json_error_frame(frame.id, StatusCode::GATEWAY_TIMEOUT, "调用内网服务超时")
            } else {
                json_error_frame(
                    frame.id,
                    StatusCode::BAD_GATEWAY,
                    &format!("调用内网服务失败：{error}"),
                )
            }
        }
    }
}

async fn sync_once_with_host(agent: &Arc<ManagedAgentState>) -> (bool, bool) {
    let config_url = format!("{}/api/tunnel/internal/agent-config/", agent.backend_url);
    let mut config_synced = false;
    if let Ok(response) = agent
        .http_client
        .get(&config_url)
        .header("Authorization", format!("Bearer {}", agent.control_token))
        .header("Accept", "application/json")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        && response.status().is_success()
        && let Ok(incoming_config) = response.json::<AgentRuntimeConfig>().await
        && agent.apply_config(incoming_config).await.is_ok()
    {
        config_synced = true;
    }

    let heartbeat_url = format!("{}/api/tunnel/internal/heartbeat/", agent.backend_url);
    let current_status = agent.status().await;
    let heartbeat_sent = match agent
        .http_client
        .post(&heartbeat_url)
        .header("Authorization", format!("Bearer {}", agent.control_token))
        .timeout(Duration::from_secs(10))
        .json(&current_status)
        .send()
        .await
    {
        Ok(response) => response.status().is_success(),
        Err(_) => false,
    };

    (config_synced, heartbeat_sent)
}

async fn run_control_sync_loop(agent: Arc<ManagedAgentState>) {
    let mut synced_once = false;
    loop {
        let (config_synced, _heartbeat_sent) = sync_once_with_host(&agent).await;
        if config_synced {
            synced_once = true;
        }
        let interval = if synced_once {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(5)
        };
        tokio::time::sleep(interval).await;
    }
}

fn build_agent_control_router(state: Arc<ManagedAgentState>) -> Router {
    Router::new()
        .route("/health", get(agent_health))
        .route("/internal/config", put(agent_put_config))
        .route("/internal/status", get(agent_get_status))
        .with_state(state)
}

async fn agent_health() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn agent_put_config(
    State(state): State<Arc<ManagedAgentState>>,
    headers: HeaderMap,
    Json(payload): Json<AgentRuntimeConfig>,
) -> Response {
    if !verify_bearer_token_strict(&headers, &state.control_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "控制面鉴权令牌无效" })),
        )
            .into_response();
    }
    match state.apply_config(payload).await {
        Ok(status) => Json(status).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": error })),
        )
            .into_response(),
    }
}

async fn agent_get_status(
    State(state): State<Arc<ManagedAgentState>>,
    headers: HeaderMap,
) -> Response {
    if !verify_bearer_token_strict(&headers, &state.control_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "控制面鉴权令牌无效" })),
        )
            .into_response();
    }
    Json(state.status().await).into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().init();
    let cli = Cli::parse();
    match cli.command {
        Commands::Server {
            listen_address,
            shared_token,
            allowed_channels,
            max_body_bytes,
            agent_wait_timeout_seconds,
            request_timeout_seconds,
        } => {
            if shared_token.trim().is_empty() {
                return Err("缺少必填配置 TUNNEL_SHARED_TOKEN。".into());
            }
            let channels = parse_channel_csv(&allowed_channels)?;
            let state = Arc::new(ServerState::new(
                shared_token,
                channels,
                max_body_bytes,
                Duration::from_secs(agent_wait_timeout_seconds.max(1)),
                Duration::from_secs(request_timeout_seconds.max(1)),
            )?);
            let router = build_server_router(state);
            let listener = tokio::net::TcpListener::bind(listen_address).await?;
            info!("TaskNexus 公网隧道服务端已启动：{listen_address}");
            axum::serve(listener, router).await?;
        }
        Commands::Agent {
            managed,
            control_bind_address,
            control_token,
            backend_url,
            instance_id,
            tunnel_server_url,
            shared_token,
            enabled_channels,
            request_timeout_seconds,
            tunnel_connections,
        } => {
            let is_managed = managed
                || std::env::var("CONTROL_BIND_ADDR")
                    .map(|value| !value.trim().is_empty())
                    .unwrap_or(false);
            let agent = Arc::new(ManagedAgentState::new(
                instance_id,
                backend_url,
                control_token.clone(),
                Duration::from_secs(2),
                Duration::from_secs(60),
            )?);
            if is_managed {
                if control_token.trim().is_empty() {
                    return Err("托管模式缺少必填配置 TUNNEL_CONTROL_TOKEN。".into());
                }
                let sync_agent = Arc::clone(&agent);
                tokio::spawn(async move {
                    run_control_sync_loop(sync_agent).await;
                });
                let router = build_agent_control_router(Arc::clone(&agent));
                let listener = tokio::net::TcpListener::bind(control_bind_address).await?;
                info!("TaskNexus 公网隧道内网代理已启动：{control_bind_address}");
                axum::serve(listener, router).await?;
                agent.stop().await;
            } else {
                if tunnel_server_url.trim().is_empty() || shared_token.trim().is_empty() {
                    return Err("独立模式缺少 TUNNEL_SERVER_URL 或 TUNNEL_SHARED_TOKEN。".into());
                }
                let channels = parse_channel_csv(&enabled_channels)?;
                agent
                    .apply_config(AgentRuntimeConfig {
                        config_version: "cli".to_string(),
                        enabled: true,
                        tunnel_server_url,
                        tunnel_shared_token: shared_token,
                        enabled_channels: channels,
                        request_timeout_seconds,
                        tunnel_connections,
                    })
                    .await?;
                tokio::signal::ctrl_c().await?;
                agent.stop().await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::post;
    use tower::ServiceExt;

    #[tokio::test]
    async fn server_and_agent_endpoints_fail_closed_without_valid_tokens() {
        let server_state = Arc::new(
            ServerState::new(
                String::new(),
                vec![CHANNEL_WEBHOOK.to_string()],
                DEFAULT_MAX_BODY_BYTES,
                Duration::from_millis(100),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let server_router = build_server_router(server_state);
        let ws_response = server_router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/tunnel/ws")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ws_response.status(), StatusCode::UNAUTHORIZED);

        let ws_with_bearer_on_empty_secret = server_router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/tunnel/ws")
                    .header("authorization", "Bearer any-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            ws_with_bearer_on_empty_secret.status(),
            StatusCode::UNAUTHORIZED
        );

        let agent = Arc::new(
            ManagedAgentState::new(
                "agent-test".to_string(),
                "http://127.0.0.1:1".to_string(),
                "control-secret".to_string(),
                Duration::from_millis(20),
                Duration::from_millis(100),
            )
            .unwrap(),
        );
        let control_router = build_agent_control_router(agent);

        let status_unauth = control_router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_unauth.status(), StatusCode::UNAUTHORIZED);

        let status_wrong_token = control_router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/status")
                    .header("authorization", "Bearer wrong-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_wrong_token.status(), StatusCode::UNAUTHORIZED);

        let config_unauth = control_router
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/internal/config")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"enabled":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(config_unauth.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn end_to_end_tunnel_forwarding_preserves_headers_query_and_injects_relay_tokens() {
        let captured = Arc::new(Mutex::new(Value::Null));
        let captured_clone = Arc::clone(&captured);

        let backend_router = Router::new().fallback(any(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let captured = Arc::clone(&captured_clone);
                async move {
                    *captured.lock().await = json!({
                        "method": method.as_str(),
                        "path_and_query": uri.path_and_query().map(|value| value.as_str()).unwrap_or(""),
                        "signature": headers.get("x-webhook-signature").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "custom": headers.get("x-custom-header").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "content_type": headers.get("content-type").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "relay_flag": headers.get("x-webhook-relay").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "relay_token": headers.get("x-webhook-relay-token").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "tunnel_channel": headers.get("x-tunnel-channel").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "tunnel_token": headers.get("x-tunnel-token").and_then(|value| value.to_str().ok()).unwrap_or(""),
                        "body": String::from_utf8_lossy(&body).to_string()
                    });
                    (
                        StatusCode::ACCEPTED,
                        [
                            ("content-type", "application/json"),
                            ("x-upstream-trace", "trace-9981"),
                        ],
                        r#"{"accepted":true}"#,
                    )
                }
            },
        ));
        let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_address = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(backend_listener, backend_router).await;
        });

        let server_state = Arc::new(
            ServerState::new(
                "shared-secret-token-123".to_string(),
                vec![CHANNEL_WEBHOOK.to_string()],
                1024,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let server_router = build_server_router(Arc::clone(&server_state));
        let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_address = server_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(server_listener, server_router).await;
        });

        let agent = Arc::new(
            ManagedAgentState::new(
                "agent-e2e-1".to_string(),
                format!("http://{backend_address}"),
                "trusted-control-token".to_string(),
                Duration::from_millis(20),
                Duration::from_millis(100),
            )
            .unwrap(),
        );
        agent
            .apply_config(AgentRuntimeConfig {
                config_version: "v1".to_string(),
                enabled: true,
                tunnel_server_url: format!("ws://{server_address}/tunnel/ws"),
                tunnel_shared_token: "shared-secret-token-123".to_string(),
                enabled_channels: vec![CHANNEL_WEBHOOK.to_string()],
                request_timeout_seconds: 5,
                tunnel_connections: 1,
            })
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if server_state.agents.len() == 1 && agent.status().await.connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(server_state.agents.len(), 1);
        assert!(agent.status().await.connected);

        let client = reqwest::Client::new();
        let webhook_url = format!(
            "http://{server_address}/api/tasks/webhook/abcdefghijklmnop1234/trigger/?env=prod&retry=1"
        );
        let response = client
            .post(&webhook_url)
            .header("Content-Type", "application/json")
            .header("X-Webhook-Signature", "sha256=abc123")
            .header("X-Custom-Header", "hello-tunnel")
            .header(RELAY_HEADER_TOKEN, "spoofed-relay-token")
            .header(TUNNEL_HEADER_TOKEN, "spoofed-tunnel-token")
            .body(r#"{"event":"build.completed"}"#)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
        assert_eq!(
            response
                .headers()
                .get("x-upstream-trace")
                .and_then(|value| value.to_str().ok()),
            Some("trace-9981")
        );
        let response_body = response.text().await.unwrap();
        assert_eq!(response_body, r#"{"accepted":true}"#);

        let observed = captured.lock().await.clone();
        assert_eq!(observed["method"], json!("POST"));
        assert_eq!(
            observed["path_and_query"],
            json!("/api/tasks/webhook/abcdefghijklmnop1234/trigger/?env=prod&retry=1")
        );
        assert_eq!(observed["signature"], json!("sha256=abc123"));
        assert_eq!(observed["custom"], json!("hello-tunnel"));
        assert_eq!(observed["content_type"], json!("application/json"));
        assert_eq!(observed["relay_flag"], json!("1"));
        assert_eq!(observed["relay_token"], json!("trusted-control-token"));
        assert_eq!(observed["tunnel_channel"], json!("webhook"));
        assert_eq!(observed["tunnel_token"], json!("trusted-control-token"));
        assert_eq!(observed["body"], json!(r#"{"event":"build.completed"}"#));
        assert_eq!(agent.status().await.requests_forwarded, 1);

        let oversized = client
            .post(&webhook_url)
            .body("x".repeat(2048))
            .send()
            .await
            .unwrap();
        assert_eq!(oversized.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

        agent
            .apply_config(AgentRuntimeConfig {
                config_version: "v2".to_string(),
                enabled: true,
                tunnel_server_url: format!("ws://{server_address}/tunnel/ws"),
                tunnel_shared_token: "shared-secret-token-123".to_string(),
                enabled_channels: vec![],
                request_timeout_seconds: 5,
                tunnel_connections: 1,
            })
            .await
            .unwrap();
        let blocked = client
            .post(&webhook_url)
            .body(r#"{"event":"blocked"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), reqwest::StatusCode::NOT_FOUND);

        agent.stop().await;
    }

    #[tokio::test]
    async fn control_sync_fetches_config_and_reports_heartbeat_to_host() {
        let heartbeat_received = Arc::new(Mutex::new(Value::Null));
        let heartbeat_clone = Arc::clone(&heartbeat_received);

        let host_router = Router::new()
            .route(
                "/api/tunnel/internal/agent-config/",
                get(|headers: HeaderMap| async move {
                    if !verify_bearer_token_strict(&headers, "host-control-secret") {
                        return (StatusCode::UNAUTHORIZED, Json(json!({ "detail": "未授权" })))
                            .into_response();
                    }
                    Json(json!({
                        "config_version": "sync-v42",
                        "enabled": false,
                        "tunnel_server_url": "",
                        "tunnel_shared_token": "",
                        "enabled_channels": ["webhook"],
                        "request_timeout_seconds": 20,
                        "tunnel_connections": 2
                    }))
                    .into_response()
                }),
            )
            .route(
                "/api/tunnel/internal/heartbeat/",
                post(move |headers: HeaderMap, Json(payload): Json<Value>| {
                    let heartbeat = Arc::clone(&heartbeat_clone);
                    async move {
                        if !verify_bearer_token_strict(&headers, "host-control-secret") {
                            return (StatusCode::UNAUTHORIZED, Json(json!({ "detail": "未授权" })))
                                .into_response();
                        }
                        *heartbeat.lock().await = payload;
                        Json(json!({ "ok": true })).into_response()
                    }
                }),
            );
        let host_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_address = host_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(host_listener, host_router).await;
        });

        let agent = Arc::new(
            ManagedAgentState::new(
                "sync-agent-1".to_string(),
                format!("http://{host_address}"),
                "host-control-secret".to_string(),
                Duration::from_millis(20),
                Duration::from_millis(100),
            )
            .unwrap(),
        );

        let (config_synced, heartbeat_sent) = sync_once_with_host(&agent).await;
        assert!(config_synced);
        assert!(heartbeat_sent);
        assert_eq!(agent.status().await.config_version, "sync-v42");
        let reported = heartbeat_received.lock().await.clone();
        assert_eq!(reported["instance_id"], json!("sync-agent-1"));
        assert_eq!(reported["config_version"], json!("sync-v42"));
    }
}
