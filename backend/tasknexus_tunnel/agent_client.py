import hmac
import logging

import requests

from plugin_system.sdk.managed_services import (
    ManagedServiceEndpoint,
    get_managed_service_endpoint,
)

from .config_schema import (
    PLUGIN_ID,
    get_enabled_channel_names,
    get_tunnel_config_version,
    get_tunnel_runtime_config,
)
from .heartbeat import list_live_agent_heartbeats, summarize_agent_heartbeats

logger = logging.getLogger("django")

AGENT_SERVICE_NAME = "agent"
AGENT_TIMEOUT_SECONDS = 3


def get_agent_endpoint() -> ManagedServiceEndpoint | None:
    return get_managed_service_endpoint(PLUGIN_ID, AGENT_SERVICE_NAME)


def verify_agent_bearer_token(request) -> bool:
    endpoint = get_agent_endpoint()
    if endpoint is None or not endpoint.token:
        return False
    auth_header = str(request.headers.get("Authorization") or "").strip()
    if not auth_header.startswith("Bearer "):
        return False
    candidate = auth_header[len("Bearer "):].strip()
    return hmac.compare_digest(candidate, endpoint.token)


def verify_internal_relay_token(request) -> bool:
    endpoint = get_agent_endpoint()
    if endpoint is None or not endpoint.token:
        return False
    candidate = str(
        request.headers.get("X-Webhook-Relay-Token")
        or request.headers.get("X-Tunnel-Token")
        or ""
    ).strip()
    if not candidate:
        return False
    return hmac.compare_digest(candidate, endpoint.token)


def build_agent_config_payload() -> dict:
    runtime_config = get_tunnel_runtime_config()
    return {
        "config_version": get_tunnel_config_version(),
        "enabled": bool(runtime_config["enabled"]),
        "tunnel_server_url": runtime_config["tunnel_server_url"],
        "tunnel_shared_token": runtime_config["tunnel_shared_token"],
        "enabled_channels": get_enabled_channel_names(runtime_config),
        "request_timeout_seconds": runtime_config["request_timeout_seconds"],
        "tunnel_connections": runtime_config["tunnel_connections"],
    }


def push_config_to_agent() -> dict:
    endpoint = get_agent_endpoint()
    if endpoint is None:
        return {"synced": False, "skipped": True}
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if endpoint.token:
        headers["Authorization"] = f"Bearer {endpoint.token}"
    try:
        response = requests.put(
            f"{endpoint.base_url}/internal/config",
            headers=headers,
            json=build_agent_config_payload(),
            timeout=AGENT_TIMEOUT_SECONDS,
        )
        if not response.ok:
            logger.warning(
                "同步公网隧道配置到内网托管代理失败（HTTP %s）：%s",
                response.status_code,
                response.text[:200],
            )
            return {"synced": False, "error": f"HTTP {response.status_code}"}
        return {"synced": True, "status": response.json()}
    except requests.RequestException as exc:
        logger.warning("同步公网隧道配置到内网托管代理失败: %s", exc)
        return {"synced": False, "error": str(exc)}


def serialize_service_meta(endpoint: ManagedServiceEndpoint | None) -> dict:
    if endpoint is None:
        return {
            "available": False,
            "service_name": AGENT_SERVICE_NAME,
            "status": "UNAVAILABLE",
            "runtime_driver": "",
            "external_override_enabled": False,
            "endpoint_url": "",
        }
    return {
        "available": True,
        "service_name": endpoint.service_name,
        "status": endpoint.status,
        "runtime_driver": endpoint.runtime_driver,
        "external_override_enabled": endpoint.external_override_enabled,
        "endpoint_url": endpoint.base_url,
    }


def fetch_tunnel_status() -> dict:
    endpoint = get_agent_endpoint()
    service_meta = serialize_service_meta(endpoint)
    heartbeats = list_live_agent_heartbeats()

    if not heartbeats and endpoint is not None:
        headers = {"Accept": "application/json"}
        if endpoint.token:
            headers["Authorization"] = f"Bearer {endpoint.token}"
        try:
            response = requests.get(
                f"{endpoint.base_url}/internal/status",
                headers=headers,
                timeout=AGENT_TIMEOUT_SECONDS,
            )
            if response.ok:
                payload = response.json()
                if isinstance(payload, dict) and payload.get("instance_id"):
                    heartbeats = [payload]
        except requests.RequestException:
            pass

    summary = summarize_agent_heartbeats(heartbeats)
    if endpoint is None and not heartbeats:
        summary["last_error"] = "公网隧道内网托管代理尚未就绪，请在插件管理检查托管服务状态。"
    return {
        **summary,
        "service": service_meta,
    }
