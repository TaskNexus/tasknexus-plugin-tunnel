use reqwest::Url;
use serde_json::{Map, Value, json};
use sqlx::Row;

use crate::{PLUGIN_ID, TunnelPluginState};

pub const CHANNEL_WEBHOOK: &str = "webhook";
pub const SHARED_TOKEN_SECRET_KEY: &str = "tunnel_shared_token_encrypted";
pub const DEFAULT_SERVER_IMAGE: &str =
    "registry.cn-hangzhou.aliyuncs.com/tasknexus/tasknexus-tunnel:1.0.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Validation(String),
    Crypto(String),
}

impl ConfigError {
    pub fn message(self) -> String {
        match self {
            Self::Validation(message) | Self::Crypto(message) => message,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TunnelRuntimeConfig {
    pub enabled: bool,
    pub public_base_url: String,
    pub tunnel_server_url: String,
    pub allow_insecure_ws: bool,
    pub request_timeout_seconds: u64,
    pub tunnel_connections: u64,
    pub enabled_channels: Vec<String>,
    pub tunnel_shared_token: String,
}

impl TunnelRuntimeConfig {
    pub fn is_webhook_channel_active(&self) -> bool {
        self.enabled
            && self
                .enabled_channels
                .iter()
                .any(|channel| channel == CHANNEL_WEBHOOK)
    }
}

pub fn default_tunnel_global_config() -> Value {
    json!({
        "enabled": false,
        "public_base_url": "",
        "tunnel_server_url": "",
        "allow_insecure_ws": false,
        "request_timeout_seconds": 15,
        "tunnel_connections": 1,
        "channels": {
            CHANNEL_WEBHOOK: {
                "enabled": true
            }
        }
    })
}

pub fn mask_secret(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    if secret.chars().count() > 6 {
        let prefix: String = secret.chars().take(6).collect();
        format!("{prefix}***")
    } else {
        "***".to_string()
    }
}

pub fn derive_default_tunnel_server_url(public_base_url: &str) -> String {
    let normalized = public_base_url.trim().trim_end_matches('/');
    if normalized.is_empty() {
        return String::new();
    }
    let Ok(parsed) = Url::parse(normalized) else {
        return String::new();
    };
    let Some(host) = parsed.host_str() else {
        return String::new();
    };
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    match parsed.scheme() {
        "https" => format!("wss://{authority}/tunnel/ws"),
        "http" => format!("ws://{authority}/tunnel/ws"),
        _ => String::new(),
    }
}

fn normalize_public_base_url(raw_value: Option<&Value>) -> Result<String, String> {
    let value = match raw_value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.trim().trim_end_matches('/').to_string(),
        Some(_) => {
            return Err("公网入口基址必须为合法的 http:// 或 https:// 域名地址。".to_string());
        }
    };
    if value.is_empty() {
        return Ok(String::new());
    }
    let parsed = Url::parse(&value)
        .map_err(|_| "公网入口基址必须为合法的 http:// 或 https:// 域名地址。".to_string())?;
    if (parsed.scheme() != "http" && parsed.scheme() != "https") || parsed.host_str().is_none() {
        return Err("公网入口基址必须为合法的 http:// 或 https:// 域名地址。".to_string());
    }
    if (parsed.path() != "" && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("公网入口基址不能包含路径、查询参数或锚点。".to_string());
    }
    Ok(value)
}

fn normalize_tunnel_server_url(
    raw_value: &str,
    allow_insecure_ws: bool,
) -> Result<String, String> {
    let value = raw_value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    let parsed = Url::parse(value)
        .map_err(|_| "隧道服务端地址必须以 wss:// 或 ws:// 开头。".to_string())?;
    match parsed.scheme() {
        "wss" => {
            if parsed.host_str().is_none() {
                return Err("隧道服务端地址缺少主机名。".to_string());
            }
            Ok(value.to_string())
        }
        "ws" => {
            if !allow_insecure_ws {
                return Err(
                    "隧道服务端地址默认仅允许 wss://，如需本地测试请勾选允许非加密 ws://。"
                        .to_string(),
                );
            }
            if parsed.host_str().is_none() {
                return Err("隧道服务端地址缺少主机名。".to_string());
            }
            Ok(value.to_string())
        }
        _ => Err("隧道服务端地址必须以 wss:// 或 ws:// 开头。".to_string()),
    }
}

fn normalize_integer_range(
    raw_value: Option<&Value>,
    field_label: &str,
    minimum: i64,
    maximum: i64,
    default_value: u64,
) -> Result<u64, String> {
    let parsed = match raw_value {
        None | Some(Value::Null) => return Ok(default_value),
        Some(Value::String(text)) if text.trim().is_empty() => return Ok(default_value),
        Some(Value::Bool(_)) => return Err(format!("{field_label} 必须是整数。")),
        Some(Value::Number(number)) => number
            .as_i64()
            .ok_or_else(|| format!("{field_label} 必须是整数。"))?,
        Some(Value::String(text)) => text
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("{field_label} 必须是整数。"))?,
        Some(_) => return Err(format!("{field_label} 必须是整数。")),
    };
    if parsed < minimum || parsed > maximum {
        return Err(format!("{field_label} 必须在 {minimum} 到 {maximum} 之间。"));
    }
    Ok(parsed as u64)
}

pub fn normalize_tunnel_global_config(raw_config: &Value) -> Result<Value, String> {
    if raw_config.is_null() || raw_config.as_str() == Some("") {
        return Ok(default_tunnel_global_config());
    }
    let Some(object) = raw_config.as_object() else {
        return Err("公网隧道配置必须是 JSON 对象。".to_string());
    };
    let allow_insecure_ws = object
        .get("allow_insecure_ws")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let public_base_url = normalize_public_base_url(object.get("public_base_url"))?;
    let raw_tunnel_url = object
        .get("tunnel_server_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let candidate_tunnel_url = if raw_tunnel_url.is_empty() && !public_base_url.is_empty() {
        derive_default_tunnel_server_url(&public_base_url)
    } else {
        raw_tunnel_url
    };
    let tunnel_server_url = normalize_tunnel_server_url(&candidate_tunnel_url, allow_insecure_ws)?;
    let request_timeout_seconds = normalize_integer_range(
        object.get("request_timeout_seconds"),
        "请求超时时间",
        1,
        300,
        15,
    )?;
    let tunnel_connections = normalize_integer_range(
        object.get("tunnel_connections"),
        "单实例隧道连接数",
        1,
        4,
        1,
    )?;
    let webhook_enabled = object
        .get("channels")
        .and_then(Value::as_object)
        .and_then(|channels| channels.get(CHANNEL_WEBHOOK))
        .and_then(Value::as_object)
        .and_then(|webhook| webhook.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let enabled = object
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(json!({
        "enabled": enabled,
        "public_base_url": public_base_url,
        "tunnel_server_url": tunnel_server_url,
        "allow_insecure_ws": allow_insecure_ws,
        "request_timeout_seconds": request_timeout_seconds,
        "tunnel_connections": tunnel_connections,
        "channels": {
            CHANNEL_WEBHOOK: {
                "enabled": webhook_enabled
            }
        }
    }))
}

pub async fn encrypt_host_secret(
    http_client: &reqwest::Client,
    host_url: &str,
    plaintext: &str,
) -> Result<String, String> {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let url = format!("{}/_internal/host/crypto/encrypt", host_url.trim_end_matches('/'));
    let response = http_client
        .post(&url)
        .json(&json!({ "plaintext": trimmed }))
        .send()
        .await
        .map_err(|error| format!("调用宿主加密服务失败：{error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "宿主加密服务返回异常状态（HTTP {}），已拒绝明文存储。",
            response.status().as_u16()
        ));
    }
    let parsed: Value = response
        .json()
        .await
        .map_err(|error| format!("解析宿主加密服务响应失败：{error}"))?;
    let ciphertext = parsed
        .get("ciphertext")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "宿主加密服务未返回有效密文，已拒绝明文存储。".to_string())?;
    Ok(ciphertext.to_string())
}

pub async fn decrypt_host_secret(
    http_client: &reqwest::Client,
    host_url: &str,
    ciphertext: &str,
) -> Result<String, String> {
    let trimmed = ciphertext.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let url = format!("{}/_internal/host/crypto/decrypt", host_url.trim_end_matches('/'));
    let response = http_client
        .post(&url)
        .json(&json!({ "ciphertext": trimmed }))
        .send()
        .await
        .map_err(|error| format!("调用宿主解密服务失败：{error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "宿主解密服务返回异常状态（HTTP {}）。",
            response.status().as_u16()
        ));
    }
    let parsed: Value = response
        .json()
        .await
        .map_err(|error| format!("解析宿主解密服务响应失败：{error}"))?;
    let plaintext = parsed
        .get("plaintext")
        .and_then(Value::as_str)
        .ok_or_else(|| "宿主解密服务未返回有效明文。".to_string())?;
    Ok(plaintext.trim().to_string())
}

pub async fn resolve_shared_token_from_secrets(
    http_client: &reqwest::Client,
    host_url: &str,
    secrets: &Value,
) -> Result<String, String> {
    if let Some(encrypted) = secrets
        .get(SHARED_TOKEN_SECRET_KEY)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return decrypt_host_secret(http_client, host_url, encrypted).await;
    }
    if let Some(plain) = secrets
        .get("tunnel_shared_token")
        .or_else(|| secrets.get("shared_token"))
        .or_else(|| secrets.get("secret"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Ok(plain.to_string());
    }
    Ok(String::new())
}

pub async fn serialize_global_config_with_secrets(
    http_client: &reqwest::Client,
    host_url: &str,
    raw_config: &Value,
    raw_secrets: &Value,
) -> Result<Value, ConfigError> {
    let normalized = normalize_tunnel_global_config(raw_config).map_err(ConfigError::Validation)?;
    let shared_token = resolve_shared_token_from_secrets(http_client, host_url, raw_secrets)
        .await
        .map_err(ConfigError::Crypto)?;
    let masked = mask_secret(&shared_token);
    let has_token = !shared_token.is_empty();
    let mut output = normalized.as_object().cloned().unwrap_or_default();
    output.insert("has_tunnel_shared_token".to_string(), json!(has_token));
    output.insert("has_shared_token".to_string(), json!(has_token));
    output.insert("tunnel_shared_token_masked".to_string(), json!(masked));
    output.insert("tunnel_shared_token".to_string(), json!(masked));
    Ok(Value::Object(output))
}

fn find_incoming_secret_field(object: &Map<String, Value>) -> Option<&Value> {
    object
        .get("tunnel_shared_token")
        .or_else(|| object.get("shared_token"))
        .or_else(|| object.get("secret"))
}

pub async fn validate_and_split_global_config(
    http_client: &reqwest::Client,
    host_url: &str,
    raw_config: &Value,
    existing_secrets: &Value,
) -> Result<(Value, Value), ConfigError> {
    let Some(incoming_object) = raw_config.as_object() else {
        return Err(ConfigError::Validation(
            "公网隧道配置必须是 JSON 对象。".to_string(),
        ));
    };
    let normalized = normalize_tunnel_global_config(raw_config).map_err(ConfigError::Validation)?;
    let mut next_secrets = existing_secrets.as_object().cloned().unwrap_or_default();
    next_secrets.remove("tunnel_shared_token");
    next_secrets.remove("shared_token");
    next_secrets.remove("secret");

    let clear_requested = incoming_object
        .get("clear_tunnel_shared_token")
        .or_else(|| incoming_object.get("clear_shared_token"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let keep_existing = incoming_object
        .get("keep_tunnel_shared_token")
        .or_else(|| incoming_object.get("keep_shared_token"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut plain_shared_token: Option<String> = None;
    if clear_requested {
        next_secrets.remove(SHARED_TOKEN_SECRET_KEY);
        plain_shared_token = Some(String::new());
    } else if let Some(raw_token_value) = find_incoming_secret_field(incoming_object) {
        let incoming_token = raw_token_value.as_str().unwrap_or("").trim();
        if !incoming_token.is_empty() && !incoming_token.ends_with("***") {
            if incoming_token.chars().count() < 12 {
                return Err(ConfigError::Validation(
                    "隧道共享密钥长度不能少于 12 位。".to_string(),
                ));
            }
            let encrypted = encrypt_host_secret(http_client, host_url, incoming_token)
                .await
                .map_err(ConfigError::Crypto)?;
            next_secrets.insert(
                SHARED_TOKEN_SECRET_KEY.to_string(),
                Value::String(encrypted),
            );
            plain_shared_token = Some(incoming_token.to_string());
        } else if incoming_token.is_empty() && !keep_existing {
            next_secrets.remove(SHARED_TOKEN_SECRET_KEY);
            plain_shared_token = Some(String::new());
        }
    }

    let enabled = normalized
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if enabled {
        let tunnel_server_url = normalized
            .get("tunnel_server_url")
            .and_then(Value::as_str)
            .unwrap_or("");
        if tunnel_server_url.is_empty() {
            return Err(ConfigError::Validation(
                "启用公网隧道时必须填写公网入口基址或隧道服务端地址。".to_string(),
            ));
        }
        let next_secrets_value = Value::Object(next_secrets.clone());
        let resolved_token = match plain_shared_token {
            Some(token) => token,
            None => {
                resolve_shared_token_from_secrets(http_client, host_url, &next_secrets_value)
                    .await
                    .map_err(ConfigError::Crypto)?
            }
        };
        if resolved_token.is_empty() {
            return Err(ConfigError::Validation(
                "启用公网隧道时必须配置隧道共享密钥。".to_string(),
            ));
        }
    }

    Ok((normalized, Value::Object(next_secrets)))
}

pub fn parse_runtime_config(config: &Value, secrets: &Value) -> TunnelRuntimeConfig {
    let enabled = config
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_insecure_ws = config
        .get("allow_insecure_ws")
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
        .or_else(|| secrets.get("shared_token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    TunnelRuntimeConfig {
        enabled,
        public_base_url,
        tunnel_server_url,
        allow_insecure_ws,
        request_timeout_seconds,
        tunnel_connections,
        enabled_channels,
        tunnel_shared_token,
    }
}

pub async fn load_runtime_config(state: &TunnelPluginState) -> TunnelRuntimeConfig {
    let host_config_url = format!("{}/_internal/host/plugins/{PLUGIN_ID}/config", state.host_url);
    if let Ok(response) = state.http_client.get(&host_config_url).send().await
        && response.status().is_success()
        && let Ok(parsed) = response.json::<Value>().await
    {
        let config = parsed.get("config").cloned().unwrap_or_else(|| json!({}));
        let secrets = parsed.get("secrets").cloned().unwrap_or_else(|| json!({}));
        let has_data = config.as_object().is_some_and(|map| !map.is_empty())
            || secrets.as_object().is_some_and(|map| !map.is_empty());
        if has_data {
            return parse_runtime_config(&config, &secrets);
        }
    }

    if let Some(pool) = &state.pool
        && let Ok(Some(record)) = sqlx::query(
            "SELECT config, secrets FROM public.plugin_system_pluginglobalconfig WHERE plugin_id = $1 LIMIT 1",
        )
        .bind(PLUGIN_ID)
        .fetch_optional(pool)
        .await
    {
        let config: Value = record.try_get("config").unwrap_or_else(|_| json!({}));
        let mut secrets: Value = record.try_get("secrets").unwrap_or_else(|_| json!({}));
        if let Some(encrypted) = secrets
            .get(SHARED_TOKEN_SECRET_KEY)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            && let Ok(decrypted) =
                decrypt_host_secret(&state.http_client, &state.host_url, &encrypted).await
            && let Some(object) = secrets.as_object_mut()
        {
            object.insert("tunnel_shared_token".to_string(), Value::String(decrypted));
        }
        return parse_runtime_config(&config, &secrets);
    }

    let fallback_config = state.config.read().await.clone();
    let mut fallback_secrets = state.secrets.read().await.clone();
    if fallback_secrets
        .get("tunnel_shared_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        && let Some(encrypted) = fallback_secrets
            .get(SHARED_TOKEN_SECRET_KEY)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
        && let Ok(decrypted) =
            decrypt_host_secret(&state.http_client, &state.host_url, &encrypted).await
        && let Some(object) = fallback_secrets.as_object_mut()
    {
        object.insert("tunnel_shared_token".to_string(), Value::String(decrypted));
    }
    parse_runtime_config(&fallback_config, &fallback_secrets)
}

pub fn build_deploy_templates_json(
    runtime: &TunnelRuntimeConfig,
    include_secret: bool,
) -> Value {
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
    let public_host = Url::parse(if runtime.public_base_url.is_empty() {
        "https://tunnel.example.com"
    } else {
        &runtime.public_base_url
    })
    .ok()
    .and_then(|parsed| parsed.host_str().map(str::to_string))
    .filter(|host| !host.is_empty())
    .unwrap_or_else(|| "tunnel.example.com".to_string());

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

    json!({
        "image": DEFAULT_SERVER_IMAGE,
        "public_host": public_host,
        "allowed_channels": channels,
        "has_secret": has_secret,
        "include_secret": include_secret,
        "docker_compose": docker_compose,
        "docker_run": docker_run,
        "k8s_yaml": k8s_yaml
    })
}
