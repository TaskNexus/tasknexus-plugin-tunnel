use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::response::{IntoResponse, Response};
use reqwest::Url;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};

use crate::{PLUGIN_ID, TunnelPluginState};

pub const PERMISSION_TUNNEL_MANAGE: &str = "tunnel.manage";
const PLATFORM_PERMISSION_PLUGIN_MANAGE: &str = "platform.plugin_manage";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub id: i64,
    pub username: String,
    pub platform_role: String,
    pub is_superuser: bool,
    pub is_active: bool,
}

impl AuthenticatedCaller {
    pub fn is_platform_owner(&self) -> bool {
        self.is_superuser
            || matches!(
                self.platform_role.trim().to_ascii_uppercase().as_str(),
                "OWNER" | "SUPER_ADMIN" | "SUPERADMIN"
            )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginActionRule {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: HashSet<i64>,
}

impl PluginActionRule {
    pub fn is_configured(&self) -> bool {
        !self.allowed_roles.is_empty() || !self.allowed_user_ids.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginAccessPolicy {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: HashSet<i64>,
    pub action_permissions: HashMap<String, PluginActionRule>,
}

pub struct VerifiedInternalToken;

impl FromRequestParts<Arc<TunnelPluginState>> for VerifiedInternalToken {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<TunnelPluginState>,
    ) -> Result<Self, Self::Rejection> {
        verify_internal_token_strict(&parts.headers, &state.internal_token)
            .map(|()| Self)
            .map_err(|(status, message)| auth_error_response(status, message))
    }
}

pub struct TunnelAdminCaller(pub AuthenticatedCaller);

impl FromRequestParts<Arc<TunnelPluginState>> for TunnelAdminCaller {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<TunnelPluginState>,
    ) -> Result<Self, Self::Rejection> {
        require_tunnel_manage_caller(state, &parts.headers)
            .await
            .map(Self)
            .map_err(|(status, message)| auth_error_response(status, message))
    }
}

pub fn auth_error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

pub fn constant_time_equals(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (&left_byte, &right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

pub fn percent_decode_header_value(raw_value: &str) -> String {
    let bytes = raw_value.trim().as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (
                hex_digit_value(bytes[index + 1]),
                hex_digit_value(bytes[index + 2]),
            )
        {
            output.push((high << 4) | low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).unwrap_or_else(|error| {
        String::from_utf8_lossy(error.as_bytes()).into_owned()
    })
}

fn hex_digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn verify_internal_token_strict(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "未配置插件内部鉴权令牌，拒绝访问内部接口。".to_string(),
        ));
    }
    let provided = headers
        .get("x-tasknexus-plugin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_equals(provided.as_bytes(), expected.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "插件内部鉴权令牌缺失或校验失败。".to_string(),
        ));
    }
    Ok(())
}

pub fn verify_proxy_token_if_configured(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    if expected_token.trim().is_empty() {
        return Ok(());
    }
    verify_internal_token_strict(headers, expected_token)
}

pub fn verify_bearer_token_strict(headers: &HeaderMap, expected_token: &str) -> bool {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return false;
    }
    let Some(raw_authorization) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    let Some(provided) = raw_authorization
        .strip_prefix("Bearer ")
        .or_else(|| raw_authorization.strip_prefix("bearer "))
        .map(str::trim)
    else {
        return false;
    };
    !provided.is_empty() && constant_time_equals(provided.as_bytes(), expected.as_bytes())
}

pub fn extract_header_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|user_id| *user_id > 0)
}

pub fn extract_header_username(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .map(percent_decode_header_value)
        .unwrap_or_default()
        .trim()
        .to_string()
}

pub fn extract_header_role(headers: &HeaderMap) -> String {
    let decoded = headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .map(percent_decode_header_value)
        .unwrap_or_default();
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        "REPORTER".to_string()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

pub fn role_rank(role: &str) -> i32 {
    match role.trim().to_ascii_uppercase().as_str() {
        "REPORTER" => 0,
        "DEVELOPER" | "MEMBER" => 1,
        "MAINTAINER" | "ADMIN" => 2,
        "OWNER" | "SUPER_ADMIN" | "SUPERADMIN" => 3,
        _ => -1,
    }
}

fn parse_role_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|role| role.trim().to_ascii_uppercase())
                .filter(|role| !role.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_user_id_set(value: &Value) -> HashSet<i64> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|entry| {
                    entry.as_i64().or_else(|| {
                        entry
                            .as_str()
                            .and_then(|text| text.trim().parse::<i64>().ok())
                    })
                })
                .filter(|user_id| *user_id > 0)
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_access_policy(
    allowed_roles: &Value,
    allowed_user_ids: &Value,
    action_permissions: &Value,
) -> PluginAccessPolicy {
    let mut rules = HashMap::new();
    if let Some(entries) = action_permissions.as_object() {
        for (action_key, rule_value) in entries {
            if let Some(rule_object) = rule_value.as_object() {
                let rule = PluginActionRule {
                    allowed_roles: rule_object
                        .get("allowed_roles")
                        .map(parse_role_list)
                        .unwrap_or_default(),
                    allowed_user_ids: rule_object
                        .get("allowed_user_ids")
                        .map(parse_user_id_set)
                        .unwrap_or_default(),
                };
                if rule.is_configured() {
                    rules.insert(action_key.trim().to_string(), rule);
                }
            }
        }
    }
    PluginAccessPolicy {
        allowed_roles: parse_role_list(allowed_roles),
        allowed_user_ids: parse_user_id_set(allowed_user_ids),
        action_permissions: rules,
    }
}

pub fn evaluate_plugin_access(caller: &AuthenticatedCaller, policy: &PluginAccessPolicy) -> bool {
    if !caller.is_active {
        return false;
    }
    if caller.is_platform_owner() {
        return true;
    }
    let restricted = !policy.allowed_roles.is_empty() || !policy.allowed_user_ids.is_empty();
    if !restricted {
        return true;
    }
    if policy.allowed_user_ids.contains(&caller.id) {
        return true;
    }
    policy
        .allowed_roles
        .iter()
        .any(|role| role.eq_ignore_ascii_case(&caller.platform_role))
}

pub fn evaluate_tunnel_manage_permission(
    caller: &AuthenticatedCaller,
    policy: &PluginAccessPolicy,
    platform_matrix_override: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    if !caller.is_active {
        return Err((StatusCode::UNAUTHORIZED, "当前用户已被禁用。".to_string()));
    }
    if caller.is_platform_owner() {
        return Ok(());
    }
    if !evaluate_plugin_access(caller, policy) {
        return Err((
            StatusCode::FORBIDDEN,
            "当前用户无权访问公网隧道插件。".to_string(),
        ));
    }

    if let Some(action_rule) = policy.action_permissions.get(PERMISSION_TUNNEL_MANAGE)
        && action_rule.is_configured()
    {
        let user_allowed = action_rule.allowed_user_ids.contains(&caller.id);
        let role_allowed = action_rule
            .allowed_roles
            .iter()
            .any(|role| role.eq_ignore_ascii_case(&caller.platform_role));
        if user_allowed || role_allowed {
            return Ok(());
        }
        return Err((StatusCode::FORBIDDEN, "无权管理公网隧道配置。".to_string()));
    }

    let required_role = platform_matrix_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("MAINTAINER");

    if role_rank(&caller.platform_role) >= role_rank(required_role) {
        return Ok(());
    }

    Err((StatusCode::FORBIDDEN, "无权管理公网隧道配置。".to_string()))
}

async fn load_active_caller(
    pool: &PgPool,
    user_id: i64,
    header_username: &str,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id,
                username,
                COALESCE(platform_role, 'REPORTER') AS platform_role,
                is_superuser,
                is_active
         FROM public.users_user
         WHERE id = $1
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询用户身份信息失败：{error}"),
        )
    })?
    .ok_or_else(|| (StatusCode::UNAUTHORIZED, "认证用户不存在或已失效。".to_string()))?;

    let is_active: bool = row.try_get("is_active").unwrap_or(false);
    if !is_active {
        return Err((StatusCode::UNAUTHORIZED, "当前用户已被禁用。".to_string()));
    }

    let database_username: String = row.try_get("username").unwrap_or_default();
    let username = if !header_username.trim().is_empty() {
        header_username.trim().to_string()
    } else {
        database_username
    };
    let platform_role: String = row
        .try_get("platform_role")
        .unwrap_or_else(|_| "REPORTER".to_string());
    let is_superuser: bool = row.try_get("is_superuser").unwrap_or(false);

    Ok(AuthenticatedCaller {
        id: row.try_get("id").unwrap_or(user_id),
        username,
        platform_role: platform_role.trim().to_ascii_uppercase(),
        is_superuser,
        is_active,
    })
}

async fn load_plugin_access_policy(pool: &PgPool) -> Result<PluginAccessPolicy, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT allowed_roles, allowed_user_ids, action_permissions
         FROM public.plugin_system_installedplugin
         WHERE plugin_id = $1
         LIMIT 1",
    )
    .bind(PLUGIN_ID)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询公网隧道插件访问策略失败：{error}"),
        )
    })?;

    Ok(match row {
        Some(record) => {
            let allowed_roles: Value = record
                .try_get("allowed_roles")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            let allowed_user_ids: Value = record
                .try_get("allowed_user_ids")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            let action_permissions: Value = record
                .try_get("action_permissions")
                .unwrap_or_else(|_| Value::Object(Default::default()));
            parse_access_policy(&allowed_roles, &allowed_user_ids, &action_permissions)
        }
        None => PluginAccessPolicy::default(),
    })
}

async fn load_platform_matrix_override(
    pool: &PgPool,
) -> Result<Option<String>, (StatusCode, String)> {
    let config: Option<Value> = sqlx::query_scalar(
        "SELECT config FROM public.platform_config_platformconfig ORDER BY id ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询平台权限矩阵失败：{error}"),
        )
    })?;
    let override_role = config.as_ref().and_then(|value| {
        value
            .pointer(&format!("/permission_matrix/{PERMISSION_TUNNEL_MANAGE}"))
            .or_else(|| {
                value.pointer(&format!(
                    "/permission_matrix/{PLATFORM_PERMISSION_PLUGIN_MANAGE}"
                ))
            })
            .and_then(Value::as_str)
            .map(|role| role.trim().to_ascii_uppercase())
            .filter(|role| !role.is_empty())
    });
    Ok(override_role)
}

pub async fn require_tunnel_manage_caller(
    state: &TunnelPluginState,
    headers: &HeaderMap,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    verify_proxy_token_if_configured(headers, &state.internal_token)?;
    let user_id = extract_header_user_id(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            "未认证或缺少用户身份请求头 x-tasknexus-user-id。".to_string(),
        )
    })?;
    let header_username = extract_header_username(headers);

    if let Some(pool) = &state.pool {
        let caller = load_active_caller(pool, user_id, &header_username).await?;
        let policy = load_plugin_access_policy(pool).await?;
        let matrix_override = load_platform_matrix_override(pool).await?;
        evaluate_tunnel_manage_permission(&caller, &policy, matrix_override.as_deref())?;
        return Ok(caller);
    }

    let role = extract_header_role(headers);
    let caller = AuthenticatedCaller {
        id: user_id,
        username: header_username,
        platform_role: role,
        is_superuser: false,
        is_active: true,
    };
    evaluate_tunnel_manage_permission(&caller, &PluginAccessPolicy::default(), None)?;
    Ok(caller)
}

pub fn is_blocked_ssrf_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_unspecified()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || octets[0] >= 240
}

pub fn is_blocked_ssrf_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_blocked_ssrf_ipv4(mapped);
    }
    let segments = address.segments();
    address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
}

pub fn is_blocked_ssrf_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ipv4) => is_blocked_ssrf_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_blocked_ssrf_ipv6(ipv6),
    }
}

pub fn is_blocked_ssrf_host(host: &str) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    let normalized = normalized.trim_end_matches('.');
    if normalized.is_empty()
        || normalized.contains('\0')
        || normalized.contains('\r')
        || normalized.contains('\n')
        || normalized.contains(' ')
    {
        return true;
    }
    if matches!(
        normalized,
        "localhost"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
    ) || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".cluster.local")
    {
        return true;
    }
    let stripped = normalized.trim_start_matches('[').trim_end_matches(']');
    match stripped.parse::<IpAddr>() {
        Ok(ip_address) => is_blocked_ssrf_ip(ip_address),
        Err(_) => false,
    }
}

pub fn validate_public_server_url(raw_url: &str) -> Result<Url, String> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|_| "公网入口基址格式不合法。".to_string())?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("公网入口基址必须使用 http:// 或 https:// 协议。".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("公网入口基址不能包含认证凭据。".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("公网入口基址不能包含查询参数或锚点。".to_string());
    }
    let Some(host) = parsed.host_str() else {
        return Err("公网入口基址缺少主机名。".to_string());
    };
    if is_blocked_ssrf_host(host) {
        return Err("公网入口基址禁止指向内网地址或云元数据服务。".to_string());
    }
    Ok(parsed)
}

pub async fn verify_resolved_addresses_safe(parsed_url: &Url) -> Result<(), String> {
    let Some(host) = parsed_url.host_str() else {
        return Err("公网入口基址缺少主机名。".to_string());
    };
    if is_blocked_ssrf_host(host) {
        return Err("公网入口基址禁止指向内网地址或云元数据服务。".to_string());
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    if stripped.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let Some(port) = parsed_url.port_or_known_default() else {
        return Err("无法解析公网入口端口。".to_string());
    };
    let resolved = tokio::net::lookup_host((stripped, port))
        .await
        .map_err(|error| format!("解析公网入口域名失败：{error}"))?;
    let mut found_address = false;
    for socket_address in resolved {
        found_address = true;
        if is_blocked_ssrf_ip(socket_address.ip()) {
            return Err("公网入口基址解析到受限内网或云元数据地址，已拒绝访问。".to_string());
        }
    }
    if !found_address {
        return Err("公网入口域名未解析到有效 IP 地址。".to_string());
    }
    Ok(())
}
