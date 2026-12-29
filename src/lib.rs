pub mod auth;
pub mod config;
pub mod heartbeat;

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
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

use crate::auth::{
    TunnelAdminCaller, VerifiedInternalToken, auth_error_response, constant_time_equals,
    validate_public_server_url, verify_bearer_token_strict, verify_proxy_token_if_configured,
    verify_resolved_addresses_safe,
};
use crate::config::{
    ConfigError, build_deploy_templates_json, decrypt_host_secret, default_tunnel_global_config,
    load_runtime_config, serialize_global_config_with_secrets, validate_and_split_global_config,
};
use crate::heartbeat::{
    bump_persisted_config_version, get_persisted_config_version, list_live_heartbeats,
    parse_heartbeat_entry, persist_heartbeat,
};

pub use crate::heartbeat::{TunnelHeartbeat, ensure_tunnel_schema};

pub const RELAY_SERVICE_NAME: &str = "webhook.public_relay";
pub const RELAY_HEADER_NAME: &str = "X-Webhook-Relay-Token";
pub const AGENT_MANAGED_SERVICE_PORT: u16 = 8791;

pub(crate) const PLUGIN_ID: &str = "tunnel";
const AGENT_SERVICE_NAME: &str = "agent";
const SEALED_VALUE_PREFIX: &str = "__TN_SEALED__:";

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
    pub internal_token: String,
    pub control_token: String,
    pub config: tokio::sync::RwLock<Value>,
    pub secrets: tokio::sync::RwLock<Value>,
    pub config_version: tokio::sync::RwLock<String>,
    pub heartbeats: DashMap<String, TunnelHeartbeat>,
    pub http_client: reqwest::Client,
    pub probe_http_client: reqwest::Client,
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
        Self::with_tokens(pool, host_url, data_dir, String::new(), control_token)
    }

    pub fn with_tokens(
        pool: Option<PgPool>,
        host_url: String,
        data_dir: Option<PathBuf>,
        internal_token: String,
        control_token: String,
    ) -> Self {
        let initial_version = Utc::now().timestamp_nanos_opt().unwrap_or(0).to_string();
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("构建内部 HTTP 客户端失败");
        let probe_http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("构建探测 HTTP 客户端失败");
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            data_dir,
            internal_token: internal_token.trim().to_string(),
            control_token: control_token.trim().to_string(),
            config: tokio::sync::RwLock::new(default_tunnel_global_config()),
            secrets: tokio::sync::RwLock::new(json!({})),
            config_version: tokio::sync::RwLock::new(initial_version),
            heartbeats: DashMap::new(),
            http_client,
            probe_http_client,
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
    let expected = expected_secret.trim();
    if expected.is_empty() {
        return Err("未配置隧道中继鉴权密钥".to_string());
    }
    let provided = provided_header.trim();
    if !constant_time_equals(expected.as_bytes(), provided.as_bytes()) {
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

async fn resolve_managed_token(state: &TunnelPluginState, raw_token: &str) -> String {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let ciphertext = trimmed
        .strip_prefix(SEALED_VALUE_PREFIX)
        .unwrap_or(trimmed);
    if trimmed.starts_with(SEALED_VALUE_PREFIX) || ciphertext.starts_with("gAAAAA") {
        return decrypt_host_secret(&state.http_client, &state.host_url, ciphertext)
            .await
            .unwrap_or_default();
    }
    trimmed.to_string()
}

async fn load_managed_service(state: &TunnelPluginState) -> ManagedServiceInfo {
    if let Some(pool) = &state.pool
        && let Ok(Some(record)) = sqlx::query(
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
        let token = resolve_managed_token(state, &raw_token).await;
        return ManagedServiceInfo {
            available: !endpoint_url.is_empty(),
            service_name: record
                .try_get::<String, _>("service_name")
                .unwrap_or_else(|_| AGENT_SERVICE_NAME.to_string()),
            status: record
                .try_get::<String, _>("status")
                .unwrap_or_else(|_| "PENDING".to_string()),
            runtime_driver: record
                .try_get::<String, _>("runtime_driver")
                .unwrap_or_default(),
            external_override_enabled,
            endpoint_url,
            token,
        };
    }

    let managed_url = format!(
        "{}/_internal/host/managed-services/{PLUGIN_ID}/{AGENT_SERVICE_NAME}",
        state.host_url
    );
    if let Ok(response) = state.http_client.get(&managed_url).send().await
        && response.status().is_success()
        && let Ok(parsed) = response.json::<Value>().await
    {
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
            let token = resolve_managed_token(state, raw_token).await;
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

    ManagedServiceInfo::unavailable()
}

async fn resolve_expected_agent_token(state: &TunnelPluginState) -> String {
    let service = load_managed_service(state).await;
    if !service.token.trim().is_empty() {
        service.token.trim().to_string()
    } else {
        state.control_token.trim().to_string()
    }
}

async fn build_agent_config_payload(state: &TunnelPluginState) -> Value {
    let runtime = load_runtime_config(state).await;
    let version = get_persisted_config_version(state).await;
    json!({
        "config_version": version,
        "enabled": runtime.enabled,
        "tunnel_server_url": runtime.tunnel_server_url,
        "tunnel_shared_token": runtime.tunnel_shared_token,
        "enabled_channels": runtime.enabled_channels,
        "request_timeout_seconds": runtime.request_timeout_seconds,
        "tunnel_connections": runtime.tunnel_connections
    })
}

async fn push_config_to_agent(state: &TunnelPluginState) -> Value {
    let service = load_managed_service(state).await;
    if !service.available || service.endpoint_url.is_empty() {
        return json!({ "synced": false, "skipped": true });
    }
    let payload = build_agent_config_payload(state).await;
    let target_url = format!("{}/internal/config", service.endpoint_url);
    let mut request = state
        .http_client
        .put(&target_url)
        .timeout(Duration::from_secs(3))
        .json(&payload);
    if !service.token.is_empty() {
        request = request.header("Authorization", format!("Bearer {}", service.token));
    }
    match request.send().await {
        Ok(response) => {
            let status_code = response.status().as_u16();
            if status_code >= 400 {
                return json!({ "synced": false, "error": format!("HTTP {status_code}") });
            }
            let body = response.json::<Value>().await.unwrap_or_else(|_| json!({}));
            json!({ "synced": true, "status": body })
        }
        Err(error) => json!({ "synced": false, "error": error.to_string() }),
    }
}

pub fn build_router(state: Arc<TunnelPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/config/global/serialize",
            post(internal_config_global_serialize),
        )
        .route(
            "/_internal/config/global/validate_and_split",
            post(internal_config_global_validate_and_split),
        )
        .route(
            "/_internal/config/global/after_save",
            post(internal_config_global_after_save),
        )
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
    Json(json!({
        "ok": true,
        "plugin_id": PLUGIN_ID,
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn internal_config_global_serialize(
    _verified: VerifiedInternalToken,
    State(state): State<Arc<TunnelPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    let raw_secrets = body.get("secrets").cloned().unwrap_or_else(|| json!({}));
    match serialize_global_config_with_secrets(
        &state.http_client,
        &state.host_url,
        &raw_config,
        &raw_secrets,
    )
    .await
    {
        Ok(serialized) => Json(json!({ "config": serialized })).into_response(),
        Err(ConfigError::Crypto(error)) => auth_error_response(StatusCode::BAD_GATEWAY, error),
        Err(ConfigError::Validation(error)) => auth_error_response(StatusCode::BAD_REQUEST, error),
    }
}

async fn internal_config_global_validate_and_split(
    _verified: VerifiedInternalToken,
    State(state): State<Arc<TunnelPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let raw_config = body
        .get("raw_config")
        .or_else(|| body.get("config"))
        .cloned()
        .unwrap_or(Value::Null);
    let existing_secrets = body
        .get("existing_secrets")
        .cloned()
        .unwrap_or_else(|| json!({}));
    match validate_and_split_global_config(
        &state.http_client,
        &state.host_url,
        &raw_config,
        &existing_secrets,
    )
    .await
    {
        Ok((config, secrets)) => Json(json!({ "config": config, "secrets": secrets })).into_response(),
        Err(ConfigError::Crypto(error)) => auth_error_response(StatusCode::BAD_GATEWAY, error),
        Err(ConfigError::Validation(error)) => auth_error_response(StatusCode::BAD_REQUEST, error),
    }
}

async fn internal_config_global_after_save(
    _verified: VerifiedInternalToken,
    State(state): State<Arc<TunnelPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    if let Some(config) = body.get("config")
        && config.is_object()
    {
        *state.config.write().await = config.clone();
    }
    if let Some(secrets) = body.get("secrets")
        && secrets.is_object()
    {
        *state.secrets.write().await = secrets.clone();
    }
    let config_version = bump_persisted_config_version(&state).await;
    let agent_sync = push_config_to_agent(&state).await;
    Json(json!({
        "ok": true,
        "config_version": config_version,
        "agent_sync": agent_sync
    }))
    .into_response()
}

async fn get_agent_config(
    State(state): State<Arc<TunnelPluginState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = verify_proxy_token_if_configured(&headers, &state.internal_token)
    {
        return auth_error_response(status, message);
    }
    let expected_token = resolve_expected_agent_token(&state).await;
    if !verify_bearer_token_strict(&headers, &expected_token) {
        return auth_error_response(StatusCode::UNAUTHORIZED, "隧道代理鉴权令牌无效。");
    }
    Json(build_agent_config_payload(&state).await).into_response()
}

async fn record_heartbeat(
    State(state): State<Arc<TunnelPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if let Err((status, message)) = verify_proxy_token_if_configured(&headers, &state.internal_token)
    {
        return auth_error_response(status, message);
    }
    let expected_token = resolve_expected_agent_token(&state).await;
    if !verify_bearer_token_strict(&headers, &expected_token) {
        return auth_error_response(StatusCode::UNAUTHORIZED, "隧道代理鉴权令牌无效。");
    }
    let entry = match parse_heartbeat_entry(&payload) {
        Ok(parsed) => parsed,
        Err(message) => return auth_error_response(StatusCode::BAD_REQUEST, message),
    };
    if let Err(error) = persist_heartbeat(&state, &entry).await {
        return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR, error);
    }
    Json(json!({ "ok": true, "instance_id": entry.instance_id })).into_response()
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
    let mut instances = list_live_heartbeats(state).await;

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
        if let Ok(response) = request.send().await
            && response.status().is_success()
            && let Ok(parsed) = response.json::<Value>().await
            && let Ok(entry) = parse_heartbeat_entry(&parsed)
        {
            instances.push(entry);
        }
    }

    summarize_status(instances, &service)
}

async fn get_status(
    _caller: TunnelAdminCaller,
    State(state): State<Arc<TunnelPluginState>>,
) -> Json<Value> {
    Json(fetch_tunnel_status(&state).await)
}

#[derive(Deserialize)]
struct TestServerPayload {
    public_base_url: Option<String>,
}

async fn test_server(
    _caller: TunnelAdminCaller,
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
    let parsed_url = match validate_public_server_url(&base_url) {
        Ok(url) => url,
        Err(detail) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "detail": detail })),
            )
                .into_response();
        }
    };
    if let Err(detail) = verify_resolved_addresses_safe(&parsed_url).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": detail })),
        )
            .into_response();
    }

    let started = Instant::now();
    let health_url = format!("{}/healthz", parsed_url.as_str().trim_end_matches('/'));
    match state.probe_http_client.get(&health_url).send().await {
        Ok(response) => {
            let status_code = response.status().as_u16();
            let latency_ms = started.elapsed().as_millis() as u64;
            if status_code >= 300 {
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
    _caller: TunnelAdminCaller,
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
    Json(build_deploy_templates_json(&runtime, include_secret))
}

async fn generate_token(_caller: TunnelAdminCaller) -> Json<Value> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    Json(json!({ "token": URL_SAFE_NO_PAD.encode(raw) }))
}

fn find_header_case_insensitive<'a>(headers_object: &'a Value, target_name: &str) -> Option<&'a str> {
    let object = headers_object.as_object()?;
    for (name, value) in object {
        if name.eq_ignore_ascii_case(target_name) {
            return value.as_str().map(str::trim);
        }
    }
    None
}

async fn verify_relay_request_payload(state: &TunnelPluginState, payload: &Value) -> Value {
    let runtime = load_runtime_config(state).await;
    if !runtime.is_webhook_channel_active() {
        return json!({
            "valid": false,
            "verified": false,
            "detail": "公网隧道 Webhook 通道未启用。"
        });
    }
    let expected_token = resolve_expected_agent_token(state).await;
    if expected_token.is_empty() {
        return json!({
            "valid": false,
            "verified": false,
            "detail": "未配置隧道中继鉴权令牌。"
        });
    }

    let mut candidate_token = String::new();
    if let Some(headers_value) = payload.get("headers") {
        if let Some(relay_flag) = find_header_case_insensitive(headers_value, "X-Webhook-Relay")
            && !relay_flag.is_empty()
            && relay_flag != "1"
        {
            return json!({
                "valid": false,
                "verified": false,
                "detail": "中继请求标识头非法。"
            });
        }
        if let Some(token) = find_header_case_insensitive(headers_value, RELAY_HEADER_NAME)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                find_header_case_insensitive(headers_value, "X-Tunnel-Token")
                    .filter(|value| !value.is_empty())
            })
        {
            candidate_token = token.to_string();
        }
    }
    if candidate_token.is_empty() {
        candidate_token = payload
            .get("relay_token")
            .or_else(|| payload.get("tunnel_token"))
            .or_else(|| payload.get("token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
    }

    let is_valid = !candidate_token.is_empty()
        && constant_time_equals(candidate_token.as_bytes(), expected_token.as_bytes());
    if is_valid {
        json!({ "valid": true, "verified": true })
    } else {
        json!({
            "valid": false,
            "verified": false,
            "detail": "中继代理内部令牌校验失败。"
        })
    }
}

async fn internal_call_service(
    _verified: VerifiedInternalToken,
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
        (RELAY_SERVICE_NAME, "get_public_base_url") => {
            let runtime = load_runtime_config(&state).await;
            let active = runtime.is_webhook_channel_active() && !runtime.public_base_url.is_empty();
            let public_base_url = if active {
                runtime.public_base_url
            } else {
                String::new()
            };
            Json(json!({
                "enabled": active,
                "public_base_url": public_base_url
            }))
            .into_response()
        }
        (RELAY_SERVICE_NAME, "verify_relay_request") => {
            Json(verify_relay_request_payload(&state, &payload).await).into_response()
        }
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
                    "enabled": runtime.is_webhook_channel_active(),
                    "public_url": url
                }))
                .into_response(),
                Err(error) => auth_error_response(StatusCode::BAD_REQUEST, error),
            }
        }
        _ => auth_error_response(
            StatusCode::NOT_FOUND,
            format!("未知隧道跨插件服务调用：{service_name}.{method}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::put;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    async fn spawn_mock_host_crypto_server() -> (String, Arc<AtomicUsize>) {
        let agent_push_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&agent_push_count);
        let router = Router::new()
            .route(
                "/_internal/host/crypto/encrypt",
                post(|Json(payload): Json<Value>| async move {
                    let plaintext = payload
                        .get("plaintext")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    Json(json!({ "ciphertext": format!("enc:{plaintext}") }))
                }),
            )
            .route(
                "/_internal/host/crypto/decrypt",
                post(|Json(payload): Json<Value>| async move {
                    let ciphertext = payload
                        .get("ciphertext")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let plaintext = ciphertext.strip_prefix("enc:").unwrap_or(ciphertext);
                    Json(json!({ "plaintext": plaintext }))
                }),
            )
            .route(
                "/internal/config",
                put(move |Json(_payload): Json<Value>| {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "connected": false }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{address}"), agent_push_count)
    }

    async fn read_json(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn validates_urls_relay_headers_percent_decoding_and_manifest_version() {
        let url = build_public_webhook_url("https://relay.example.com/", "wh_abc_123").unwrap();
        assert_eq!(
            url,
            "https://relay.example.com/api/tasks/webhook/wh_abc_123/trigger/"
        );
        assert!(verify_relay_header("relay-secret", "relay-secret").is_ok());
        assert!(verify_relay_header("relay-secret", "wrong").is_err());
        assert!(verify_relay_header("", "").is_err());
        assert!(validate_relay_ws_url("wss://relay.example.com/tunnel/ws").is_ok());
        assert_eq!(
            auth::percent_decode_header_value("%E6%9E%97%E7%BA%AF%E6%9D%B0"),
            "林纯杰"
        );

        let manifest: Value =
            serde_json::from_str(include_str!("../plugin.json")).expect("解析 plugin.json 失败");
        assert_eq!(manifest["version"], json!(env!("CARGO_PKG_VERSION")));
        assert_eq!(manifest["services"], json!([RELAY_SERVICE_NAME]));
        assert_eq!(
            manifest["anonymous_routes"],
            json!([
                "/api/tunnel/internal/agent-config",
                "/api/tunnel/internal/heartbeat"
            ])
        );
        assert_eq!(
            manifest["managed_services"][0]["container"]["image"],
            json!("registry.cn-hangzhou.aliyuncs.com/tasknexus/tasknexus-tunnel:1.0.0")
        );
        assert_eq!(manifest["managed_services"][0]["replicas"], json!(2));
        assert_eq!(manifest["permissions"]["tunnel.manage"], json!("MAINTAINER"));
    }

    #[test]
    fn ssrf_guard_blocks_cloud_metadata_loopback_private_and_invalid_schemes() {
        assert!(validate_public_server_url("http://169.254.169.254").is_err());
        assert!(validate_public_server_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_public_server_url("http://metadata.google.internal").is_err());
        assert!(validate_public_server_url("http://100.100.100.200").is_err());
        assert!(validate_public_server_url("http://[fd00:ec2::254]").is_err());
        assert!(validate_public_server_url("http://[::ffff:169.254.169.254]").is_err());
        assert!(validate_public_server_url("http://127.0.0.1:8080").is_err());
        assert!(validate_public_server_url("http://localhost:8080").is_err());
        assert!(validate_public_server_url("http://10.0.0.1:8090").is_err());
        assert!(validate_public_server_url("http://192.168.1.10:8090").is_err());
        assert!(validate_public_server_url("file:///etc/passwd").is_err());
        assert!(validate_public_server_url("gopher://127.0.0.1:6379/_INFO").is_err());
        assert!(validate_public_server_url("ftp://tunnel.example.com").is_err());
        assert!(validate_public_server_url("ws://tunnel.example.com/tunnel/ws").is_err());
        assert!(validate_public_server_url("https://user:pass@tunnel.example.com").is_err());

        assert!(validate_public_server_url("https://tunnel.example.com").is_ok());
        assert!(validate_public_server_url("http://93.184.216.34:8090").is_ok());
    }

    #[tokio::test]
    async fn enforces_fail_closed_auth_and_admin_rbac_on_all_management_routes() {
        let state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            "internal-secret-token".to_string(),
            "agent-control-token".to_string(),
        ));
        *state.secrets.write().await = json!({
            "tunnel_shared_token": "super-secret-shared-token-123"
        });
        let service = build_service(state);

        let routes = [
            ("GET", "/api/tunnel/status/", ""),
            ("GET", "/api/tunnel/deploy-templates/?include_secret=1", ""),
            ("POST", "/api/tunnel/test-server/", r#"{"public_base_url":"http://169.254.169.254"}"#),
            ("POST", "/api/tunnel/generate-token/", "{}"),
        ];

        for (method, uri, body_text) in routes {
            let anonymous_response = service
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("x-tasknexus-plugin-token", "internal-secret-token")
                        .header("content-type", "application/json")
                        .body(Body::from(body_text))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                anonymous_response.status(),
                StatusCode::UNAUTHORIZED,
                "route {uri} must reject anonymous requests"
            );

            let reporter_response = service
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("x-tasknexus-plugin-token", "internal-secret-token")
                        .header("x-tasknexus-user-id", "11")
                        .header("x-tasknexus-username", "%E6%B5%8B%E8%AF%95%E7%94%A8%E6%88%B7")
                        .header("x-tasknexus-role", "REPORTER")
                        .header("content-type", "application/json")
                        .body(Body::from(body_text))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                reporter_response.status(),
                StatusCode::FORBIDDEN,
                "route {uri} must reject REPORTER"
            );

            let developer_response = service
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("x-tasknexus-plugin-token", "internal-secret-token")
                        .header("x-tasknexus-user-id", "12")
                        .header("x-tasknexus-role", "DEVELOPER")
                        .header("content-type", "application/json")
                        .body(Body::from(body_text))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                developer_response.status(),
                StatusCode::FORBIDDEN,
                "route {uri} must reject DEVELOPER"
            );

            let wrong_proxy_token_response = service
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("x-tasknexus-plugin-token", "wrong-internal-token")
                        .header("x-tasknexus-user-id", "1")
                        .header("x-tasknexus-role", "OWNER")
                        .header("content-type", "application/json")
                        .body(Body::from(body_text))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                wrong_proxy_token_response.status(),
                StatusCode::UNAUTHORIZED,
                "route {uri} must reject wrong proxy token"
            );
        }

        let admin_templates = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/tunnel/deploy-templates/?include_secret=1")
                    .header("x-tasknexus-plugin-token", "internal-secret-token")
                    .header("x-tasknexus-user-id", "1")
                    .header("x-tasknexus-username", "%E6%9E%97%E7%BA%AF%E6%9D%B0")
                    .header("x-tasknexus-role", "MAINTAINER")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_templates.status(), StatusCode::OK);
        let templates_json = read_json(admin_templates).await;
        assert!(
            templates_json["docker_compose"]
                .as_str()
                .unwrap()
                .contains("super-secret-shared-token-123")
        );

        let admin_ssrf = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tunnel/test-server/")
                    .header("x-tasknexus-plugin-token", "internal-secret-token")
                    .header("x-tasknexus-user-id", "1")
                    .header("x-tasknexus-role", "OWNER")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"public_base_url":"http://169.254.169.254"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_ssrf.status(), StatusCode::BAD_REQUEST);
        let ssrf_json = read_json(admin_ssrf).await;
        assert_eq!(ssrf_json["ok"], json!(false));

        let admin_generate = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tunnel/generate-token/")
                    .header("x-tasknexus-plugin-token", "internal-secret-token")
                    .header("x-tasknexus-user-id", "1")
                    .header("x-tasknexus-role", "OWNER")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_generate.status(), StatusCode::OK);
        let generated_json = read_json(admin_generate).await;
        assert!(generated_json["token"].as_str().unwrap().len() >= 32);
    }

    #[tokio::test]
    async fn internal_endpoints_fail_closed_when_tokens_are_empty_or_invalid() {
        let empty_token_state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            String::new(),
            String::new(),
        ));
        let empty_service = build_service(empty_token_state);

        let agent_config_response = empty_service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/tunnel/internal/agent-config/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(agent_config_response.status(), StatusCode::UNAUTHORIZED);

        let heartbeat_response = empty_service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tunnel/internal/heartbeat/")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"instance_id":"agent-1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(heartbeat_response.status(), StatusCode::UNAUTHORIZED);

        let internal_service_response = empty_service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"method":"get_public_base_url","payload":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(internal_service_response.status(), StatusCode::UNAUTHORIZED);

        let internal_config_response = empty_service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/serialize")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"config":{},"secrets":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(internal_config_response.status(), StatusCode::UNAUTHORIZED);

        let health_response = empty_service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/_internal/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_response.status(), StatusCode::OK);
        let health_json = read_json(health_response).await;
        assert_eq!(health_json["version"], json!(env!("CARGO_PKG_VERSION")));
    }

    #[tokio::test]
    async fn global_config_handlers_split_encrypt_mask_and_bump_version() {
        let (mock_host_url, _) = spawn_mock_host_crypto_server().await;
        let state = Arc::new(TunnelPluginState::with_tokens(
            None,
            mock_host_url,
            None,
            "plugin-internal-token".to_string(),
            "agent-control-token".to_string(),
        ));
        let initial_version = state.config_version.read().await.clone();
        let service = build_service(Arc::clone(&state));

        let validate_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "https://tunnel.example.com/",
                                "tunnel_shared_token": "my-super-secret-shared-token",
                                "channels": { "webhook": { "enabled": true } }
                            },
                            "existing_config": {},
                            "existing_secrets": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate_response.status(), StatusCode::OK);
        let split_json = read_json(validate_response).await;
        assert_eq!(
            split_json["config"]["public_base_url"],
            json!("https://tunnel.example.com")
        );
        assert_eq!(
            split_json["config"]["tunnel_server_url"],
            json!("wss://tunnel.example.com/tunnel/ws")
        );
        assert!(split_json["config"].get("tunnel_shared_token").is_none());
        assert!(split_json["config"].get("shared_token").is_none());
        assert_eq!(
            split_json["secrets"]["tunnel_shared_token_encrypted"],
            json!("enc:my-super-secret-shared-token")
        );

        let short_secret_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "https://tunnel.example.com",
                                "tunnel_shared_token": "short"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(short_secret_response.status(), StatusCode::BAD_REQUEST);

        let insecure_ws_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "http://tunnel.example.com",
                                "allow_insecure_ws": false,
                                "tunnel_shared_token": "my-super-secret-shared-token"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(insecure_ws_response.status(), StatusCode::BAD_REQUEST);

        let serialize_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/serialize")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "config": split_json["config"],
                            "secrets": split_json["secrets"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(serialize_response.status(), StatusCode::OK);
        let serialized_json = read_json(serialize_response).await;
        assert_eq!(serialized_json["config"]["has_tunnel_shared_token"], json!(true));
        assert_eq!(serialized_json["config"]["has_shared_token"], json!(true));
        assert_eq!(
            serialized_json["config"]["tunnel_shared_token_masked"],
            json!("my-sup***")
        );
        assert_eq!(
            serialized_json["config"]["tunnel_shared_token"],
            json!("my-sup***")
        );

        let after_save_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/after_save")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "config": split_json["config"],
                            "secrets": split_json["secrets"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_save_response.status(), StatusCode::OK);
        let after_save_json = read_json(after_save_response).await;
        let bumped_version = after_save_json["config_version"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(bumped_version, initial_version);

        let agent_config_response = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/tunnel/internal/agent-config/")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("authorization", "Bearer agent-control-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(agent_config_response.status(), StatusCode::OK);
        let agent_config_json = read_json(agent_config_response).await;
        assert_eq!(agent_config_json["config_version"], json!(bumped_version));
        assert_eq!(
            agent_config_json["tunnel_shared_token"],
            json!("my-super-secret-shared-token")
        );
    }

    #[tokio::test]
    async fn webhook_public_relay_service_supports_get_public_base_url_and_verify_relay_request() {
        let state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            "plugin-internal-token".to_string(),
            "managed-control-token".to_string(),
        ));
        *state.config.write().await = json!({
            "enabled": true,
            "public_base_url": "https://tunnel.example.com",
            "tunnel_server_url": "wss://tunnel.example.com/tunnel/ws",
            "channels": { "webhook": { "enabled": true } }
        });
        let service = build_service(Arc::clone(&state));

        let url_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "method": "get_public_base_url", "payload": {} }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(url_response.status(), StatusCode::OK);
        let url_json = read_json(url_response).await;
        assert_eq!(url_json["enabled"], json!(true));
        assert_eq!(url_json["public_base_url"], json!("https://tunnel.example.com"));

        let valid_verify = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "verify_relay_request",
                            "payload": {
                                "headers": {
                                    "X-Webhook-Relay": "1",
                                    "X-Webhook-Relay-Token": "managed-control-token"
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(valid_verify.status(), StatusCode::OK);
        assert_eq!(read_json(valid_verify).await["valid"], json!(true));

        let invalid_verify = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "verify_relay_request",
                            "payload": {
                                "headers": {
                                    "X-Webhook-Relay": "1",
                                    "X-Webhook-Relay-Token": "wrong-token"
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_verify.status(), StatusCode::OK);
        assert_eq!(read_json(invalid_verify).await["valid"], json!(false));

        *state.config.write().await = json!({
            "enabled": true,
            "public_base_url": "https://tunnel.example.com",
            "tunnel_server_url": "wss://tunnel.example.com/tunnel/ws",
            "channels": { "webhook": { "enabled": false } }
        });

        let disabled_url = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "method": "get_public_base_url", "payload": {} }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let disabled_url_json = read_json(disabled_url).await;
        assert_eq!(disabled_url_json["enabled"], json!(false));
        assert_eq!(disabled_url_json["public_base_url"], json!(""));

        let disabled_verify = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "verify_relay_request",
                            "payload": {
                                "headers": {
                                    "X-Webhook-Relay-Token": "managed-control-token"
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_json(disabled_verify).await["valid"], json!(false));
    }

    #[tokio::test]
    async fn records_agent_heartbeats_and_returns_ten_key_status() {
        let state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            "plugin-internal-token".to_string(),
            "agent-control-token".to_string(),
        ));
        let service = build_service(state);

        let heartbeat_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tunnel/internal/heartbeat/")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("authorization", "Bearer agent-control-token")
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
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("x-tasknexus-user-id", "1")
                    .header("x-tasknexus-role", "OWNER")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_response.status(), StatusCode::OK);
        let status = read_json(status_response).await;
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

    #[tokio::test]
    async fn config_handler_fails_closed_when_host_crypto_unavailable_and_handles_secret_aliases() {
        let unreachable_state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            "plugin-internal-token".to_string(),
            "agent-control-token".to_string(),
        ));
        let unreachable_service = build_service(unreachable_state);

        let failed_encrypt = unreachable_service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "https://tunnel.example.com",
                                "shared_token": "alias-secret-token-12345"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(failed_encrypt.status(), StatusCode::BAD_GATEWAY);

        let (mock_host_url, _) = spawn_mock_host_crypto_server().await;
        let state = Arc::new(TunnelPluginState::with_tokens(
            None,
            mock_host_url,
            None,
            "plugin-internal-token".to_string(),
            "agent-control-token".to_string(),
        ));
        let service = build_service(Arc::clone(&state));

        let alias_response = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "https://tunnel.example.com",
                                "secret": "alias-secret-token-12345"
                            },
                            "existing_secrets": {}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alias_response.status(), StatusCode::OK);
        let alias_json = read_json(alias_response).await;
        assert!(alias_json["config"].get("secret").is_none());
        assert_eq!(
            alias_json["secrets"]["tunnel_shared_token_encrypted"],
            json!("enc:alias-secret-token-12345")
        );

        let keep_masked = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "https://tunnel.example.com",
                                "tunnel_shared_token": "alias-***"
                            },
                            "existing_secrets": alias_json["secrets"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(keep_masked.status(), StatusCode::OK);
        let keep_json = read_json(keep_masked).await;
        assert_eq!(
            keep_json["secrets"]["tunnel_shared_token_encrypted"],
            json!("enc:alias-secret-token-12345")
        );

        let cleared_while_enabled = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/validate_and_split")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "raw_config": {
                                "enabled": true,
                                "public_base_url": "https://tunnel.example.com",
                                "clear_tunnel_shared_token": true
                            },
                            "existing_secrets": alias_json["secrets"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cleared_while_enabled.status(), StatusCode::BAD_REQUEST);

        let first_after = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/after_save")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"config":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let first_version = read_json(first_after).await["config_version"]
            .as_str()
            .unwrap()
            .to_string();

        let second_after = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/config/global/after_save")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"config":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let second_version = read_json(second_after).await["config_version"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(first_version, second_version);
    }

    #[tokio::test]
    async fn verify_relay_request_supports_case_insensitive_headers_and_fail_closed_empty_token() {
        let empty_control_state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            "plugin-internal-token".to_string(),
            String::new(),
        ));
        *empty_control_state.config.write().await = json!({
            "enabled": true,
            "public_base_url": "https://tunnel.example.com",
            "tunnel_server_url": "wss://tunnel.example.com/tunnel/ws",
            "channels": { "webhook": { "enabled": true } }
        });
        let empty_service = build_service(empty_control_state);
        let fail_closed = empty_service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "verify_relay_request",
                            "payload": {
                                "headers": {
                                    "X-Webhook-Relay-Token": ""
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_json(fail_closed).await["valid"], json!(false));

        let configured_state = Arc::new(TunnelPluginState::with_tokens(
            None,
            "http://127.0.0.1:1".to_string(),
            None,
            "plugin-internal-token".to_string(),
            "relay-control-secret".to_string(),
        ));
        *configured_state.config.write().await = json!({
            "enabled": true,
            "public_base_url": "https://tunnel.example.com",
            "tunnel_server_url": "wss://tunnel.example.com/tunnel/ws",
            "channels": { "webhook": { "enabled": true } }
        });
        let configured_service = build_service(configured_state);

        let via_tunnel_header = configured_service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "verify_relay_request",
                            "payload": {
                                "headers": {
                                    "x-tunnel-token": "relay-control-secret"
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_json(via_tunnel_header).await["valid"], json!(true));

        let invalid_flag = configured_service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/services/webhook.public_relay/call")
                    .header("x-tasknexus-plugin-token", "plugin-internal-token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "method": "verify_relay_request",
                            "payload": {
                                "headers": {
                                    "X-Webhook-Relay": "0",
                                    "X-Webhook-Relay-Token": "relay-control-secret"
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_json(invalid_flag).await["valid"], json!(false));
    }

    #[test]
    fn rbac_policy_evaluates_action_overrides_and_inactive_users() {
        let reporter = auth::AuthenticatedCaller {
            id: 21,
            username: "林纯杰".to_string(),
            platform_role: "REPORTER".to_string(),
            is_superuser: false,
            is_active: true,
        };
        let default_policy = auth::PluginAccessPolicy::default();
        assert!(auth::evaluate_tunnel_manage_permission(&reporter, &default_policy, None).is_err());

        let policy_with_override = auth::parse_access_policy(
            &json!([]),
            &json!([]),
            &json!({
                "tunnel.manage": {
                    "allowed_roles": [],
                    "allowed_user_ids": [21]
                }
            }),
        );
        assert!(
            auth::evaluate_tunnel_manage_permission(&reporter, &policy_with_override, None).is_ok()
        );

        let inactive_owner = auth::AuthenticatedCaller {
            id: 1,
            username: "admin".to_string(),
            platform_role: "OWNER".to_string(),
            is_superuser: true,
            is_active: false,
        };
        assert!(
            auth::evaluate_tunnel_manage_permission(&inactive_owner, &default_policy, None)
                .is_err()
        );
    }
}
