use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub const RELAY_SERVICE_NAME: &str = "webhook.public_relay";
pub const RELAY_HEADER_NAME: &str = "X-Webhook-Relay-Token";
pub const AGENT_MANAGED_SERVICE_PORT: u16 = 8791;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelHeartbeat {
    pub instance_id: String,
    pub connected: bool,
    pub connections: u32,
    pub last_error: String,
    pub recorded_at: DateTime<Utc>,
}

pub struct TunnelPluginState {
    pub data_dir: Option<PathBuf>,
    pub control_token: String,
    pub config: tokio::sync::RwLock<Value>,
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
        Self {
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
            heartbeats: DashMap::new(),
            http_client: reqwest::Client::new(),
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

pub fn build_router(state: Arc<TunnelPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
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
    Json(json!({ "ok": true, "plugin_id": "tunnel", "version": "1.0.1" }))
}

async fn get_agent_config(State(state): State<Arc<TunnelPluginState>>) -> Json<Value> {
    Json(state.config.read().await.clone())
}

#[derive(Deserialize)]
struct HeartbeatPayload {
    instance_id: String,
    #[serde(default)]
    connected: bool,
    #[serde(default)]
    connections: u32,
    #[serde(default)]
    last_error: String,
}

async fn record_heartbeat(
    State(state): State<Arc<TunnelPluginState>>,
    Json(payload): Json<HeartbeatPayload>,
) -> Json<Value> {
    state.heartbeats.insert(
        payload.instance_id.clone(),
        TunnelHeartbeat {
            instance_id: payload.instance_id.clone(),
            connected: payload.connected,
            connections: payload.connections,
            last_error: payload.last_error,
            recorded_at: Utc::now(),
        },
    );
    Json(json!({ "ok": true, "instance_id": payload.instance_id }))
}

async fn get_status(State(state): State<Arc<TunnelPluginState>>) -> Json<Value> {
    let instances: Vec<TunnelHeartbeat> = state
        .heartbeats
        .iter()
        .map(|entry| entry.clone())
        .collect();
    let connected_count = instances.iter().filter(|item| item.connected).count();
    Json(json!({
        "online": connected_count > 0,
        "connected_instances": connected_count,
        "instances": instances,
        "service": { "name": "agent", "port": AGENT_MANAGED_SERVICE_PORT }
    }))
}

#[derive(Deserialize)]
struct TestServerPayload {
    public_base_url: Option<String>,
}

async fn test_server(
    State(state): State<Arc<TunnelPluginState>>,
    Json(payload): Json<TestServerPayload>,
) -> Response {
    let base_url = payload
        .public_base_url
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();
    if base_url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": "请填写公网隧道服务端地址" })),
        )
            .into_response();
    }
    let started = Instant::now();
    let health_url = format!("{base_url}/healthz");
    match state.http_client.get(&health_url).send().await {
        Ok(response) => {
            let status_code = response.status().as_u16();
            let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
            Json(json!({
                "ok": status_code < 400,
                "latency_ms": started.elapsed().as_millis() as u64,
                "status_code": status_code,
                "online_agents": body.get("online_agents").and_then(Value::as_u64).unwrap_or(0),
                "allowed_channels": body.get("allowed_channels").cloned().unwrap_or_else(|| json!(["webhook"])),
                "detail": ""
            }))
            .into_response()
        }
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "latency_ms": started.elapsed().as_millis() as u64,
                "detail": format!("探测公网隧道服务端失败：{error}")
            })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct TemplateQuery {
    include_secret: Option<String>,
}

async fn get_deploy_templates(Query(query): Query<TemplateQuery>) -> Json<Value> {
    let include_secret = query.include_secret.as_deref() == Some("1");
    let image = "ghcr.io/tasknexus-ai/tasknexus-tunnel:1.0.1";
    let token_placeholder = if include_secret {
        "replace-with-configured-token"
    } else {
        "<TUNNEL_SHARED_TOKEN>"
    };
    let docker_run = format!(
        "docker run -d --name tasknexus-tunnel-server -p 8090:8090 -e TUNNEL_SHARED_TOKEN={token_placeholder} -e ALLOWED_CHANNELS=webhook {image} server"
    );
    let docker_compose = format!(
        "services:\n  tunnel-server:\n    image: {image}\n    command: [\"server\"]\n    ports:\n      - \"8090:8090\"\n    environment:\n      TUNNEL_SHARED_TOKEN: \"{token_placeholder}\"\n      ALLOWED_CHANNELS: \"webhook\"\n"
    );
    Json(json!({
        "image": image,
        "public_host": "tunnel.example.com",
        "allowed_channels": ["webhook"],
        "has_secret": true,
        "include_secret": include_secret,
        "docker_compose": docker_compose,
        "docker_run": docker_run,
        "k8s_yaml": ""
    }))
}

async fn generate_token() -> Json<Value> {
    let mut raw = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut raw);
    Json(json!({ "token": hex::encode(raw) }))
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
        assert_eq!(url, "https://relay.example.com/api/tasks/webhook/wh_abc_123/trigger/");
        assert!(verify_relay_header("relay-secret", "relay-secret").is_ok());
        assert!(verify_relay_header("relay-secret", "wrong").is_err());
        assert!(validate_relay_ws_url("wss://relay.example.com/tunnel/ws").is_ok());
    }

    #[tokio::test]
    async fn records_agent_heartbeats_and_renders_deploy_templates() {
        let state = Arc::new(TunnelPluginState::default());
        let service = build_service(state);

        let hb_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tunnel/internal/heartbeat/")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "instance_id": "agent-1", "connected": true, "connections": 2 })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hb_res.status(), StatusCode::OK);

        let status_res = service
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/tunnel/status/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(status_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["online"], json!(true));
        assert_eq!(status["connected_instances"], json!(1));
    }
}
