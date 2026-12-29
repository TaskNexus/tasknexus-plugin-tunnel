use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};

use crate::TunnelPluginState;

pub const HEARTBEAT_TTL_SECONDS: i64 = 35;
const CONFIG_VERSION_STATE_KEY: &str = "config_version";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

pub async fn ensure_tunnel_schema(pool: &PgPool) -> Result<(), String> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS public.tunnel_agent_heartbeat (
            instance_id VARCHAR(128) PRIMARY KEY,
            config_version VARCHAR(128) NOT NULL DEFAULT '',
            enabled BOOLEAN NOT NULL DEFAULT FALSE,
            state VARCHAR(32) NOT NULL DEFAULT 'idle',
            connected BOOLEAN NOT NULL DEFAULT FALSE,
            tunnel_server_url TEXT NOT NULL DEFAULT '',
            enabled_channels JSONB NOT NULL DEFAULT '[]'::jsonb,
            desired_tunnels BIGINT NOT NULL DEFAULT 0,
            active_tunnels BIGINT NOT NULL DEFAULT 0,
            connected_at VARCHAR(64),
            last_heartbeat VARCHAR(64) NOT NULL DEFAULT '',
            requests_forwarded BIGINT NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            seen_at BIGINT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )",
    )
    .execute(pool)
    .await
    .map_err(|error| format!("初始化公网隧道心跳表失败：{error}"))?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS public.tunnel_plugin_state (
            key VARCHAR(64) PRIMARY KEY,
            value TEXT NOT NULL DEFAULT '',
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )",
    )
    .execute(pool)
    .await
    .map_err(|error| format!("初始化公网隧道状态表失败：{error}"))?;

    Ok(())
}

pub fn parse_heartbeat_entry(payload: &Value) -> Result<TunnelHeartbeat, String> {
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

pub async fn persist_heartbeat(
    state: &TunnelPluginState,
    entry: &TunnelHeartbeat,
) -> Result<(), String> {
    state
        .heartbeats
        .insert(entry.instance_id.clone(), entry.clone());
    if let Some(pool) = &state.pool {
        sqlx::query(
            "INSERT INTO public.tunnel_agent_heartbeat (
                instance_id, config_version, enabled, state, connected,
                tunnel_server_url, enabled_channels, desired_tunnels, active_tunnels,
                connected_at, last_heartbeat, requests_forwarded, last_error,
                seen_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12, $13,
                $14, NOW()
             )
             ON CONFLICT (instance_id) DO UPDATE SET
                config_version = EXCLUDED.config_version,
                enabled = EXCLUDED.enabled,
                state = EXCLUDED.state,
                connected = EXCLUDED.connected,
                tunnel_server_url = EXCLUDED.tunnel_server_url,
                enabled_channels = EXCLUDED.enabled_channels,
                desired_tunnels = EXCLUDED.desired_tunnels,
                active_tunnels = EXCLUDED.active_tunnels,
                connected_at = EXCLUDED.connected_at,
                last_heartbeat = EXCLUDED.last_heartbeat,
                requests_forwarded = EXCLUDED.requests_forwarded,
                last_error = EXCLUDED.last_error,
                seen_at = EXCLUDED.seen_at,
                updated_at = NOW()",
        )
        .bind(&entry.instance_id)
        .bind(&entry.config_version)
        .bind(entry.enabled)
        .bind(&entry.state)
        .bind(entry.connected)
        .bind(&entry.tunnel_server_url)
        .bind(json!(&entry.enabled_channels))
        .bind(entry.desired_tunnels as i64)
        .bind(entry.active_tunnels as i64)
        .bind(&entry.connected_at)
        .bind(&entry.last_heartbeat)
        .bind(entry.requests_forwarded as i64)
        .bind(&entry.last_error)
        .bind(entry.seen_at)
        .execute(pool)
        .await
        .map_err(|error| format!("持久化隧道代理心跳状态失败：{error}"))?;
    }
    Ok(())
}

pub async fn list_live_heartbeats(state: &TunnelPluginState) -> Vec<TunnelHeartbeat> {
    let cutoff = Utc::now().timestamp() - HEARTBEAT_TTL_SECONDS;
    if let Some(pool) = &state.pool {
        let _ = sqlx::query("DELETE FROM public.tunnel_agent_heartbeat WHERE seen_at < $1")
            .bind(cutoff)
            .execute(pool)
            .await;

        if let Ok(rows) = sqlx::query(
            "SELECT instance_id, config_version, enabled, state, connected,
                    tunnel_server_url, enabled_channels, desired_tunnels, active_tunnels,
                    connected_at, last_heartbeat, requests_forwarded, last_error, seen_at
             FROM public.tunnel_agent_heartbeat
             WHERE seen_at >= $1
             ORDER BY instance_id ASC",
        )
        .bind(cutoff)
        .fetch_all(pool)
        .await
        {
            let mut instances = Vec::with_capacity(rows.len());
            state.heartbeats.clear();
            for row in rows {
                let channels_value: Value = row
                    .try_get("enabled_channels")
                    .unwrap_or_else(|_| Value::Array(Vec::new()));
                let enabled_channels = channels_value
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let entry = TunnelHeartbeat {
                    instance_id: row.try_get("instance_id").unwrap_or_default(),
                    config_version: row.try_get("config_version").unwrap_or_default(),
                    enabled: row.try_get("enabled").unwrap_or(false),
                    state: row
                        .try_get("state")
                        .unwrap_or_else(|_| "idle".to_string()),
                    connected: row.try_get("connected").unwrap_or(false),
                    tunnel_server_url: row.try_get("tunnel_server_url").unwrap_or_default(),
                    enabled_channels,
                    desired_tunnels: row.try_get::<i64, _>("desired_tunnels").unwrap_or(0).max(0)
                        as u64,
                    active_tunnels: row.try_get::<i64, _>("active_tunnels").unwrap_or(0).max(0)
                        as u64,
                    connected_at: row.try_get("connected_at").ok().flatten(),
                    last_heartbeat: row.try_get("last_heartbeat").unwrap_or_default(),
                    requests_forwarded: row
                        .try_get::<i64, _>("requests_forwarded")
                        .unwrap_or(0)
                        .max(0) as u64,
                    last_error: row.try_get("last_error").unwrap_or_default(),
                    seen_at: row.try_get("seen_at").unwrap_or(cutoff),
                };
                state
                    .heartbeats
                    .insert(entry.instance_id.clone(), entry.clone());
                instances.push(entry);
            }
            return instances;
        }
    }

    state.heartbeats.retain(|_, item| item.seen_at >= cutoff);
    let mut instances: Vec<TunnelHeartbeat> = state
        .heartbeats
        .iter()
        .map(|entry| entry.clone())
        .collect();
    instances.sort_by(|left, right| left.instance_id.cmp(&right.instance_id));
    instances
}

pub async fn get_persisted_config_version(state: &TunnelPluginState) -> String {
    if let Some(pool) = &state.pool
        && let Ok(Some(version)) = sqlx::query_scalar::<_, String>(
            "SELECT value FROM public.tunnel_plugin_state WHERE key = $1 LIMIT 1",
        )
        .bind(CONFIG_VERSION_STATE_KEY)
        .fetch_optional(pool)
        .await
        && !version.trim().is_empty()
    {
        *state.config_version.write().await = version.clone();
        return version;
    }
    state.config_version.read().await.clone()
}

pub async fn bump_persisted_config_version(state: &TunnelPluginState) -> String {
    let mut guard = state.config_version.write().await;
    let now_nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u128;
    let previous = guard.parse::<u128>().unwrap_or(0);
    let next = if now_nanos > previous {
        now_nanos
    } else {
        previous + 1
    };
    let next_version = next.to_string();
    *guard = next_version.clone();
    drop(guard);

    if let Some(pool) = &state.pool {
        let _ = sqlx::query(
            "INSERT INTO public.tunnel_plugin_state (key, value, updated_at)
             VALUES ($1, $2, NOW())
             ON CONFLICT (key) DO UPDATE SET
                value = EXCLUDED.value,
                updated_at = NOW()",
        )
        .bind(CONFIG_VERSION_STATE_KEY)
        .bind(&next_version)
        .execute(pool)
        .await;
    }

    next_version
}
