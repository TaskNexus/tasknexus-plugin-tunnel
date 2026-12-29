use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use dashmap::DashMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub const RELAY_SERVICE_NAME: &str = "webhook.public_relay";
pub const RELAY_HEADER_NAME: &str = "X-Webhook-Relay-Token";
pub const AGENT_MANAGED_SERVICE_PORT: u16 = 8791;

const PLUGIN_ID: &str = "tunnel";
const AGENT_SERVICE_NAME: &str = "agent";
const CHANNEL_WEBHOOK: &str = "webhook";
const DEFAULT_SERVER_IMAGE: &str = "registry.cn-hangzhou.aliyuncs.com/tasknexus/tasknexus-tunnel:1.0.0";
const HEARTBEAT_TTL_SECONDS: i64 = 35;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHeartbeat {
    pub instance_id: String,
    pub config_version: String,
    pub enabled: bool,
    pub state: String,
    pub connected: bool,
    pub tunnel_server_url: String,
    pub enabled_channels: Vec<String>,
    pub desired_tunnels: u64,
    pub active_tunnels: u64,
    pub connected_at: Option<String>,
    pub last_heartbeat: String,
    pub requests_forwarded: u64,
    pub last_error: String,
    pub seen_at: i64,
}

#[derive(Debug, Clone)]
struct TunnelRuntimeConfig {
    enabled: bool,
    public_base_url: String,
    tunnel_server_url: String,
    request_timeout_seconds: u64,
    tunnel_connections: u64,
    enabled_channels: Vec<String>,
    tunnel_shared_token: String,
}

#[derive(Debug, Clone)]
struct ManagedServiceInfo {
    available: bool,
    service_name: String,
    status: String,
    runtime_driver: String,
    external_override_enabled: bool,
    endpoint_url: String,
    token: String,
}

impl ManagedServiceInfo {
    fn unavailable() -> Self {
        Self {
            available: false,
            service_name: AGENT_SERVICE_NAME.to_string(),
            status: "UNAVAILABLE".to_string(),
            runtime_driver: String::new(),
            external_override_enabled: false,
            endpoint_url: String::new(),
            token: String::new(),
        }
    }

    fn to_meta_json(&self) -> Value {
        json!({
            "available": self.available,
            "service_name": self.service_name,
            "status": self.status,
            "runtime_driver": self.runtime_driver,
            "external_override_enabled": self.external_override_enabled,
            "endpoint_url": self.endpoint_url
        })
    }
}

pub struct TunnelPluginState {
    pub pool: Option<PgPool>,
    pub host_url: String,
    pub data_dir: Option<PathBuf>,
    pub control_token: String,
    pub config: tokio::sync::RwLock<Value>,
    pub config_version: tokio::sync::RwLock<String>,
    pub heartbeats: DashMap<String, TunnelHeartbeat>,
    pub http_client: reqwest::Client,
}

impl Default for TunnelPluginState {
    fn default() -> Self {
        Self::new(None, String::new())
    }
}

impl TunnelPluginState {
    pub fn new(data_dir: Option<PathBuf>, control_token: String) -> Self {
        let host_url = std::env::var("TASKNEXUS_HOST_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
        Self::with_pg(None, host_url, data_dir, control_token)
    }

    pub fn with_pg(
        pool: Option<PgPool>,
        host_url: String,
        data_dir: Option<PathBuf>,
        control_token: String,
    ) -> Self {
        let initial_version = Utc::now().timestamp_nanos_opt().unwrap_or(0).to_string();
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            data_dir,
            control_token,
            config: tokio::sync::RwLock::new(json!({
                "enabled": false,
                "public_base_url": "",
                "tunnel_server_url": "",
                "allow_insecure_ws": false,
                "request_timeout_seconds": 15,
                "tunnel_connections": 1,
                "channels": { "webhook": { "enabled": true } }
            })),
            config_version: tokio::sync::RwLock::new(initial_version),
            heartbeats: DashMap::new(),
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap_or_default(),
        }
    }
}

pub fn build_public_webhook_url(
    public_base_url: &str,
    webhook_token: &str,
) -> Result<String, String> {
    let base = public_base_url.trim().trim_end_matches('/');
    if !base.starts_with("https://") && !base.starts_with("http://") {
        return Err("公网隧道根地址必须以 http:// 或 https:// 开头".to_string());
    }
    let token = webhook_token.trim();
    if token.is_empty()
        || !token
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_' || character == '-')
    {
        return Err("Webhook 令牌格式非法".to_string());
    }
    Ok(format!("{base}/api/tasks/webhook/{token}/trigger/"))
}

pub fn verify_relay_header(expected_secret: &str, provided_header: &str) -> Result<(), String> {
    if expected_secret.is_empty() {
        return Err("未配置隧道中继鉴权密钥".to_string());
    }
    let expected = expected_secret.as_bytes();
    let provided = provided_header.as_bytes();
    if expected.len() != provided.len() {
        return Err("隧道中继请求头校验失败".to_string());
    }
    let mut diff: u8 = 0;
    for (left, right) in expected.iter().zip(provided.iter()) {
        diff |= left ^ right;
    }
    if diff != 0 {
        return Err("隧道中继请求头校验失败".to_string());
    }
    Ok(())
}

pub fn validate_relay_ws_url(websocket_url: &str) -> Result<(), String> {
    let trimmed = websocket_url.trim();
    if !trimmed.starts_with("wss://") && !trimmed.starts_with("ws://") {
        return Err("隧道 WebSocket 地址必须以 ws:// 或 wss:// 开头".to_string());
    }
    Ok(())
}

fn extract_host_from_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|value| format!("{value}]"))
            .unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or("").to_string()
    }
}

fn derive_default_tunnel_server_url(public_base_url: &str) -> String {
    let trimmed = public_base_url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() {
            return format!("wss://{authority}/tunnel/ws");
        }
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() {
            return format!("ws://{authority}/tunnel/ws");
        }
    }
    String::new()
}

fn parse_runtime_config(config: &Value, secrets: &Value) -> TunnelRuntimeConfig {
    let enabled = config
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let public_base_url = config
        .get("public_base_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let raw_tunnel_url = config
        .get("tunnel_server_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let tunnel_server_url = if raw_tunnel_url.is_empty() && !public_base_url.is_empty() {
        derive_default_tunnel_server_url(&public_base_url)
    } else {
        raw_tunnel_url
    };
    let request_timeout_seconds = config
        .get("request_timeout_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(15)
        .clamp(1, 300);
    let tunnel_connections = config
        .get("tunnel_connections")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .clamp(1, 4);
    let webhook_enabled = config
        .pointer("/channels/webhook/enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut enabled_channels = Vec::new();
    if webhook_enabled {
        enabled_channels.push(CHANNEL_WEBHOOK.to_string());
    }
    let tunnel_shared_token = secrets
        .get("tunnel_shared_token")
        .or_else(|| secrets.get("tunnel_shared_token_encrypted"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    TunnelRuntimeConfig {
        enabled,
        public_base_url,
        tunnel_server_url,
        request_timeout_seconds,
        tunnel_connections,
        enabled_channels,
        tunnel_shared_token,
    }
}

async fn decrypt_via_host(state: &TunnelPluginState, ciphertext: &str) -> String {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let url = format!("{}/_internal/host/crypto/decrypt", state.host_url);
    if let Ok(response) = state
        .http_client
        .post(&url)
        .json(&json!({ "ciphertext": trimmed }))
        .send()
        .await
    {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                if let Some(plain) = parsed.get("plaintext").and_then(Value::as_str) {
                    return plain.trim().to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

async fn load_runtime_config(state: &TunnelPluginState) -> TunnelRuntimeConfig {
    let host_config_url = format!("{}/_internal/host/plugins/{PLUGIN_ID}/config", state.host_url);
    if let Ok(response) = state.http_client.get(&host_config_url).send().await {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                let config = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
                let secrets = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
                let has_data = config.as_object().is_some_and(|map| !map.is_empty())
                    || secrets.as_object().is_some_and(|map| !map.is_empty());
                if has_data {
                    return parse_runtime_config(&config, &secrets);
                }
            }
        }
    }

    if let Some(pool) = &state.pool {
        if let Ok(Some(record)) = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
        {
            let config: Value = record.try_get("config").unwrap_or_else(|_| json!({}));
            let mut secrets: Value = record.try_get("secrets").unwrap_or_else(|_| json!({}));
            if let Some(encrypted) = secrets
                .get("tunnel_shared_token_encrypted")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
            {
                let decrypted = decrypt_via_host(state, &encrypted).await;
                if let Some(object) = secrets.as_object_mut() {
                    object.insert("tunnel_shared_token".to_string(), Value::String(decrypted));
                }
            }
            return parse_runtime_config(&config, &secrets);
        }
    }

    let fallback = state.config.read().await.clone();
    parse_runtime_config(&fallback, &json!({}))
}

async fn load_managed_service(state: &TunnelPluginState) -> ManagedServiceInfo {
    if let Some(pool) = &state.pool {
        if let Ok(Some(record)) = sqlx::query(
            "SELECT service_name, status, runtime_driver, external_override_enabled,
                    endpoint_url, external_override_url, encrypted_token,
                    external_override_encrypted_token
             FROM public.plugin_system_pluginmanagedservice
             WHERE plugin_id = $1 AND service_name = $2
             LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .bind(AGENT_SERVICE_NAME)
        .fetch_optional(pool)
        .await
        {
            let external_override_enabled: bool = record
                .try_get("external_override_enabled")
                .unwrap_or(false);
            let raw_endpoint: String = if external_override_enabled {
                record.try_get("external_override_url").unwrap_or_default()
            } else {
                record.try_get("endpoint_url").unwrap_or_default()
            };
            let endpoint_url = raw_endpoint.trim().trim_end_matches('/').to_string();
            let raw_token: String = if external_override_enabled {
                record
                    .try_get("external_override_encrypted_token")
                    .unwrap_or_default()
            } else {
                record.try_get("encrypted_token").unwrap_or_default()
            };
            let token = decrypt_via_host(state, &raw_token).await;
            return ManagedServiceInfo {
                available: !endpoint_url.is_empty(),
                service_name: record
                    .try_get::<String, _>("service_name")
                    .unwrap_or_else(|_| AGENT_SERVICE_NAME.to_string()),
                status: record
                    .try_get::<String, _>("status")
                    .unwrap_or_else(|_| "PENDING".to_string()),
                runtime_driver: record.try_get::<String, _>("runtime_driver").unwrap_or_default(),
                external_override_enabled,
                endpoint_url,
                token,
            };
        }
    }

    let managed_url = format!(
        "{}/_internal/host/managed-services/{PLUGIN_ID}/{AGENT_SERVICE_NAME}",
        state.host_url
    );
    if let Ok(response) = state.http_client.get(&managed_url).send().await {
        if response.status().is_success() {
            if let Ok(parsed) = response.json::<Value>().await {
                let endpoint_url = parsed
                    .get("endpoint_url")
                    .or_else(|| parsed.get("base_url"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                if !endpoint_url.is_empty() {
                    let raw_token = parsed
                        .get("auth_token")
                        .or_else(|| parsed.get("token"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let token = decrypt_via_host(state, raw_token).await;
                    return ManagedServiceInfo {
                        available: true,
                        service_name: AGENT_SERVICE_NAME.to_string(),
                        status: parsed
                            .get("status")
                            .and_then(Value::as_str)
                            .unwrap_or("READY")
                            .to_string(),
                        runtime_driver: parsed
                            .get("runtime_driver")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        external_override_enabled: parsed
                            .get("is_override")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        endpoint_url,
                        token,
                    };
                }
            }
        }
    }

    ManagedServiceInfo::unavailable()
}

fn verify_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    let Some(provided) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
    else {
        return false;
    };
    verify_relay_header(expected, provided).is_ok()
}

pub fn build_router(state: Arc<TunnelPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/services/{service_name}/call",
            post(internal_call_service),
        )
        .route("/api/tunnel/internal/agent-config", get(get_agent_config))
        .route("/api/tunnel/internal/heartbeat", post(record_heartbeat))
        .route("/api/tunnel/status", get(get_status))
        .route("/api/tunnel/test-server", post(test_server))
        .route("/api/tunnel/deploy-templates", get(get_deploy_templates))
        .route("/api/tunnel/generate-token", post(generate_token))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<TunnelPluginState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({ "ok": true, "plugin_id": "tunnel", "version": "1.0.2" }))
}

async fn get_agent_config(
    State(state): State<Arc<TunnelPluginState>>,
    headers: HeaderMap,
) -> Response {
    let service = load_managed_service(&state).await;
    let expected_token = if !service.token.is_empty() {
        service.token.as_str()
    } else {
        state.control_token.as_str()
    };
    if !expected_token.is_empty() && !verify_bearer_token(&headers, expected_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "detail": "隧道代理鉴权令牌无效。" })),
        )
            .into_response();
    }
    let runtime = load_runtime_config(&state).await;
    let version = state.config_version.read().await.clone();
    Json(json!({
        "config_version": version,
        "enabled": runtime.enabled,
        "tunnel_server_url": runtime.tunnel_server_url,
        "tunnel_shared_token": runtime.tunnel_shared_token,
        "enabled_channels": runtime.enabled_channels,
        "request_timeout_seconds": runtime.request_timeout_seconds,
        "tunnel_connections": runtime.tunnel_connections
    }))
    .into_response()
}

fn parse_heartbeat_entry(payload: &Value) -> Result<TunnelHeartbeat, String> {
    let instance_id: String = payload
        .get("instance_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(128)
        .collect();
    if instance_id.is_empty() {
        return Err("心跳上报缺少 instance_id。".to_string());
    }
    let connected = payload
        .get("connected")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let connections = payload
        .get("connections")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let active_tunnels = payload
        .get("active_tunnels")
        .and_then(Value::as_u64)
        .unwrap_or(connections);
    let desired_tunnels = payload
        .get("desired_tunnels")
        .and_then(Value::as_u64)
        .unwrap_or(active_tunnels);
    let state_text = payload
        .get("state")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(if connected { "connected" } else { "idle" })
        .to_string();
    let enabled_channels = payload
        .get("enabled_channels")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let seen_at = payload
        .get("seen_at")
        .and_then(Value::as_i64)
        .unwrap_or_else(|| Utc::now().timestamp());

    Ok(TunnelHeartbeat {
        instance_id,
        config_version: payload
            .get("config_version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        enabled: payload
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(connected),
        state: state_text,
        connected,
        tunnel_server_url: payload
            .get("tunnel_server_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        enabled_channels,
        desired_tunnels,
        active_tunnels,
        connected_at: payload
            .get("connected_at")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        last_heartbeat: payload
            .get("last_heartbeat")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        requests_forwarded: payload
            .get("requests_forwarded")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        last_error: payload
            .get("last_error")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        seen_at,
    })
}

async fn record_heartbeat(
    State(state): State<Arc<TunnelPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let service = load_managed_service(&state).await;
    let expected_token = if !service.token.is_empty() {
        service.token.as_str()
    } else {
        state.control_token.as_str()
    };
    if !expected_token.is_empty() && !verify_bearer_token(&headers, expected_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "detail": "隧道代理鉴权令牌无效。" })),
        )
            .into_response();
    }
    match parse_heartbeat_entry(&payload) {
        Ok(entry) => {
            let instance_id = entry.instance_id.clone();
            state.heartbeats.insert(instance_id.clone(), entry);
            Json(json!({ "ok": true, "instance_id": instance_id })).into_response()
        }
        Err(message) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": message }))).into_response(),
    }
}

fn summarize_status(instances: Vec<TunnelHeartbeat>, service: &ManagedServiceInfo) -> Value {
    let connected_instances = instances.iter().filter(|item| item.connected).count();
    let active_tunnels: u64 = instances.iter().map(|item| item.active_tunnels).sum();
    let desired_tunnels: u64 = instances.iter().map(|item| item.desired_tunnels).sum();
    let requests_forwarded: u64 = instances.iter().map(|item| item.requests_forwarded).sum();
    let first_error = instances
        .iter()
        .find(|item| !item.last_error.is_empty())
        .map(|item| item.last_error.clone())
        .unwrap_or_default();

    let state_label = if instances.is_empty() {
        "idle"
    } else if connected_instances > 0 {
        "connected"
    } else if !first_error.is_empty() {
        "error"
    } else if instances.iter().any(|item| item.state == "connecting") {
        "connecting"
    } else {
        "idle"
    };

    let last_error = if !service.available && instances.is_empty() {
        "公网隧道内网托管代理尚未就绪，请在插件管理检查托管服务状态。".to_string()
    } else {
        first_error
    };

    json!({
        "connected": connected_instances > 0,
        "state": state_label,
        "online_instances": instances.len(),
        "connected_instances": connected_instances,
        "active_tunnels": active_tunnels,
        "desired_tunnels": desired_tunnels,
        "requests_forwarded": requests_forwarded,
        "last_error": last_error,
        "instances": instances,
        "service": service.to_meta_json()
    })
}

async fn fetch_tunnel_status(state: &TunnelPluginState) -> Value {
    let service = load_managed_service(state).await;
    let cutoff = Utc::now().timestamp() - HEARTBEAT_TTL_SECONDS;
    state.heartbeats.retain(|_, item| item.seen_at >= cutoff);

    let mut instances: Vec<TunnelHeartbeat> = state
        .heartbeats
        .iter()
        .map(|entry| entry.clone())
        .collect();
    instances.sort_by(|left, right| left.instance_id.cmp(&right.instance_id));

    if instances.is_empty() && service.available && !service.endpoint_url.is_empty() {
        let status_url = format!("{}/internal/status", service.endpoint_url);
        let mut request = state
            .http_client
            .get(&status_url)
            .header("Accept", "application/json")
            .timeout(Duration::from_secs(3));
        if !service.token.is_empty() {
            request = request.header("Authorization", format!("Bearer {}", service.token));
        }
        if let Ok(response) = request.send().await {
            if response.status().is_success() {
                if let Ok(parsed) = response.json::<Value>().await {
                    if let Ok(entry) = parse_heartbeat_entry(&parsed) {
                        instances.push(entry);
                    }
                }
            }
        }
    }

    summarize_status(instances, &service)
}

async fn get_status(State(state): State<Arc<TunnelPluginState>>) -> Json<Value> {
    Json(fetch_tunnel_status(&state).await)
}

#[derive(Deserialize)]
struct TestServerPayload {
    public_base_url: Option<String>,
}

async fn test_server(
    State(state): State<Arc<TunnelPluginState>>,
    Json(payload): Json<TestServerPayload>,
) -> Response {
    let mut base_url = payload
        .public_base_url
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();
    if base_url.is_empty() {
        base_url = load_runtime_config(&state).await.public_base_url;
    }
    if base_url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": "请先填写公网入口基址。" })),
        )
            .into_response();
    }
    if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": "公网入口基址格式不合法。" })),
        )
            .into_response();
    }
    let started = Instant::now();
    let health_url = format!("{base_url}/healthz");
    match state.http_client.get(&health_url).send().await {
        Ok(response) => {
            let status_code = response.status().as_u16();
            let latency_ms = started.elapsed().as_millis() as u64;
            if status_code >= 400 {
                return Json(json!({
                    "ok": false,
                    "latency_ms": latency_ms,
                    "status_code": status_code,
                    "detail": format!("公网隧道服务端健康检查失败（HTTP {status_code}）。")
                }))
                .into_response();
            }
            match response.json::<Value>().await {
                Ok(body) => {
                    let online_agents = body
                        .get("online_agents")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let allowed_channels = body
                        .get("allowed_channels")
                        .cloned()
                        .unwrap_or_else(|| json!([]));
                    Json(json!({
                        "ok": true,
                        "latency_ms": latency_ms,
                        "status_code": status_code,
                        "online_agents": online_agents,
                        "allowed_channels": allowed_channels,
                        "detail": format!("连接正常（在线代理 {online_agents} 条，耗时 {latency_ms}ms）。")
                    }))
                    .into_response()
                }
                Err(_) => Json(json!({
                    "ok": false,
                    "detail": "公网入口返回了非 JSON 响应，请确认指向 tasknexus-tunnel server。"
                }))
                .into_response(),
            }
        }
        Err(error) => Json(json!({
            "ok": false,
            "detail": format!("无法访问公网隧道服务端：{error}")
        }))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct TemplateQuery {
    include_secret: Option<String>,
}

async fn get_deploy_templates(
    State(state): State<Arc<TunnelPluginState>>,
    Query(query): Query<TemplateQuery>,
) -> Json<Value> {
    let include_secret = matches!(
        query
            .include_secret
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let runtime = load_runtime_config(&state).await;
    let channels = if runtime.enabled_channels.is_empty() {
        vec![CHANNEL_WEBHOOK.to_string()]
    } else {
        runtime.enabled_channels.clone()
    };
    let allowed_channels = channels.join(",");
    let has_secret = !runtime.tunnel_shared_token.is_empty();
    let shared_token = if include_secret && has_secret {
        runtime.tunnel_shared_token.as_str()
    } else {
        "<REPLACE_WITH_TUNNEL_SHARED_TOKEN>"
    };
    let timeout_seconds = runtime.request_timeout_seconds;
    let public_host = {
        let extracted = extract_host_from_url(if runtime.public_base_url.is_empty() {
            "https://tunnel.example.com"
        } else {
            &runtime.public_base_url
        });
        if extracted.is_empty() {
            "tunnel.example.com".to_string()
        } else {
            extracted
        }
    };

    let docker_compose = format!(
        concat!(
            "services:\n",
            "  tasknexus-tunnel-server:\n",
            "    image: {image}\n",
            "    command: [\"server\"]\n",
            "    ports:\n",
            "      - \"8090:8090\"\n",
            "    environment:\n",
            "      LISTEN_ADDR: \":8090\"\n",
            "      TUNNEL_SHARED_TOKEN: \"{shared_token}\"\n",
            "      ALLOWED_CHANNELS: \"{allowed_channels}\"\n",
            "      MAX_BODY_BYTES: \"1048576\"\n",
            "      AGENT_WAIT_TIMEOUT_SECONDS: \"2\"\n",
            "      REQUEST_TIMEOUT_SECONDS: \"{timeout_seconds}\"\n",
            "    healthcheck:\n",
            "      test: [\"CMD\", \"wget\", \"-qO-\", \"http://127.0.0.1:8090/healthz\"]\n",
            "      interval: 10s\n",
            "      timeout: 3s\n",
            "      retries: 5\n",
            "    restart: unless-stopped\n"
        ),
        image = DEFAULT_SERVER_IMAGE,
        shared_token = shared_token,
        allowed_channels = allowed_channels,
        timeout_seconds = timeout_seconds
    );

    let docker_run = format!(
        concat!(
            "docker run -d --name tasknexus-tunnel-server --restart unless-stopped \\\n",
            "  -p 8090:8090 \\\n",
            "  -e LISTEN_ADDR=\":8090\" \\\n",
            "  -e TUNNEL_SHARED_TOKEN=\"{shared_token}\" \\\n",
            "  -e ALLOWED_CHANNELS=\"{allowed_channels}\" \\\n",
            "  -e REQUEST_TIMEOUT_SECONDS=\"{timeout_seconds}\" \\\n",
            "  {image} server\n"
        ),
        image = DEFAULT_SERVER_IMAGE,
        shared_token = shared_token,
        allowed_channels = allowed_channels,
        timeout_seconds = timeout_seconds
    );

    let k8s_yaml = format!(
        concat!(
            "apiVersion: v1\n",
            "kind: Secret\n",
            "metadata:\n",
            "  name: tasknexus-tunnel-server-secret\n",
            "  namespace: tasknexus\n",
            "type: Opaque\n",
            "stringData:\n",
            "  tunnel_shared_token: \"{shared_token}\"\n",
            "---\n",
            "apiVersion: apps/v1\n",
            "kind: Deployment\n",
            "metadata:\n",
            "  name: tasknexus-tunnel-server\n",
            "  namespace: tasknexus\n",
            "spec:\n",
            "  replicas: 1\n",
            "  strategy:\n",
            "    type: Recreate\n",
            "  selector:\n",
            "    matchLabels:\n",
            "      app: tasknexus-tunnel-server\n",
            "  template:\n",
            "    metadata:\n",
            "      labels:\n",
            "        app: tasknexus-tunnel-server\n",
            "    spec:\n",
            "      containers:\n",
            "        - name: tasknexus-tunnel-server\n",
            "          image: {image}\n",
            "          args: [\"server\"]\n",
            "          ports:\n",
            "            - name: http\n",
            "              containerPort: 8090\n",
            "          env:\n",
            "            - name: LISTEN_ADDR\n",
            "              value: \":8090\"\n",
            "            - name: TUNNEL_SHARED_TOKEN\n",
            "              valueFrom:\n",
            "                secretKeyRef:\n",
            "                  name: tasknexus-tunnel-server-secret\n",
            "                  key: tunnel_shared_token\n",
            "            - name: ALLOWED_CHANNELS\n",
            "              value: \"{allowed_channels}\"\n",
            "            - name: REQUEST_TIMEOUT_SECONDS\n",
            "              value: \"{timeout_seconds}\"\n",
            "---\n",
            "apiVersion: v1\n",
            "kind: Service\n",
            "metadata:\n",
            "  name: tasknexus-tunnel-server\n",
            "  namespace: tasknexus\n",
            "spec:\n",
            "  type: ClusterIP\n",
            "  selector:\n",
            "    app: tasknexus-tunnel-server\n",
            "  ports:\n",
            "    - name: http\n",
            "      port: 8090\n",
            "      targetPort: http\n"
        ),
        image = DEFAULT_SERVER_IMAGE,
        shared_token = shared_token,
        allowed_channels = allowed_channels,
        timeout_seconds = timeout_seconds
    );

    Json(json!({
        "image": DEFAULT_SERVER_IMAGE,
        "public_host": public_host,
        "allowed_channels": channels,
        "has_secret": has_secret,
        "include_secret": include_secret,
        "docker_compose": docker_compose,
        "docker_run": docker_run,
        "k8s_yaml": k8s_yaml
    }))
}

async fn generate_token() -> Json<Value> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    Json(json!({ "token": URL_SAFE_NO_PAD.encode(raw) }))
}

async fn internal_call_service(
    State(state): State<Arc<TunnelPluginState>>,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        (RELAY_SERVICE_NAME, "get_status") => {
            Json(fetch_tunnel_status(&state).await).into_response()
        }
        (RELAY_SERVICE_NAME, "build_public_url") => {
            let runtime = load_runtime_config(&state).await;
            let token = payload
                .get("webhook_token")
                .or_else(|| payload.get("token"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match build_public_webhook_url(&runtime.public_base_url, token) {
                Ok(url) => Json(json!({
                    "enabled": runtime.enabled && runtime.enabled_channels.iter().any(|item| item == CHANNEL_WEBHOOK),
                    "public_url": url
                }))
                .into_response(),
                Err(error) => (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response(),
            }
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知隧道跨插件服务调用：{service_name}.{method}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn validates_urls_and_relay_headers() {
        let url = build_public_webhook_url("https://relay.example.com/", "wh_abc_123").unwrap();
        assert_eq!(
            url,
            "https://relay.example.com/api/tasks/webhook/wh_abc_123/trigger/"
        );
        assert!(verify_relay_header("relay-secret", "relay-secret").is_ok());
        assert!(verify_relay_header("relay-secret", "wrong").is_err());
        assert!(validate_relay_ws_url("wss://relay.example.com/tunnel/ws").is_ok());
    }

    #[tokio::test]
    async fn records_agent_heartbeats_and_returns_ten_key_status() {
        let state = Arc::new(TunnelPluginState::with_pg(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            String::new(),
        ));
        let service = build_service(state);

        let heartbeat_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tunnel/internal/heartbeat/")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "instance_id": "agent-1",
                            "connected": true,
                            "desired_tunnels": 2,
                            "active_tunnels": 2,
                            "requests_forwarded": 18,
                            "enabled_channels": ["webhook"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(heartbeat_response.status(), StatusCode::OK);

        let status_response = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/tunnel/status/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(status_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["connected"], json!(true));
        assert_eq!(status["state"], json!("connected"));
        assert_eq!(status["online_instances"], json!(1));
        assert_eq!(status["connected_instances"], json!(1));
        assert_eq!(status["active_tunnels"], json!(2));
        assert_eq!(status["desired_tunnels"], json!(2));
        assert_eq!(status["requests_forwarded"], json!(18));
        assert_eq!(status["last_error"], json!(""));
        assert!(status["instances"].is_array());
        assert!(status["service"].is_object());
    }
}
