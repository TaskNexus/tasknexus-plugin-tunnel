import secrets
import time
from urllib.parse import urlparse

import requests
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from config.permissions import check_platform_permission

from .agent_client import (
    build_agent_config_payload,
    fetch_tunnel_status,
    verify_agent_bearer_token,
)
from .config_schema import get_tunnel_runtime_config
from .deploy_templates import build_deploy_templates
from .heartbeat import record_agent_heartbeat


def _require_plugin_manage_permission(request) -> Response | None:
    if not check_platform_permission(request.user, "platform.plugin_manage"):
        return Response({"detail": "无权管理公网隧道配置。"}, status=status.HTTP_403_FORBIDDEN)
    return None


@api_view(["GET"])
@authentication_classes([])
@permission_classes([AllowAny])
def tunnel_internal_agent_config(request):
    if not verify_agent_bearer_token(request):
        return Response({"detail": "隧道代理鉴权令牌无效。"}, status=status.HTTP_401_UNAUTHORIZED)
    return Response(build_agent_config_payload())


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def tunnel_internal_heartbeat(request):
    if not verify_agent_bearer_token(request):
        return Response({"detail": "隧道代理鉴权令牌无效。"}, status=status.HTTP_401_UNAUTHORIZED)
    payload = request.data if isinstance(request.data, dict) else {}
    try:
        recorded = record_agent_heartbeat(payload)
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    return Response({"ok": True, "instance_id": recorded["instance_id"]})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def tunnel_status(request):
    denied = _require_plugin_manage_permission(request)
    if denied is not None:
        return denied
    return Response(fetch_tunnel_status())


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def tunnel_test_server(request):
    denied = _require_plugin_manage_permission(request)
    if denied is not None:
        return denied

    raw_base_url = ""
    if isinstance(request.data, dict):
        raw_base_url = str(request.data.get("public_base_url") or "").strip().rstrip("/")
    if not raw_base_url:
        raw_base_url = get_tunnel_runtime_config()["public_base_url"]
    if not raw_base_url:
        return Response(
            {"ok": False, "detail": "请先填写公网入口基址。"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    parsed = urlparse(raw_base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return Response(
            {"ok": False, "detail": "公网入口基址格式不合法。"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    health_url = f"{raw_base_url}/healthz"
    started = time.monotonic()
    try:
        response = requests.get(health_url, timeout=5)
        latency_ms = int((time.monotonic() - started) * 1000)
        if not response.ok:
            return Response(
                {
                    "ok": False,
                    "latency_ms": latency_ms,
                    "status_code": response.status_code,
                    "detail": f"公网隧道服务端健康检查失败（HTTP {response.status_code}）。",
                }
            )
        body = response.json()
        return Response(
            {
                "ok": True,
                "latency_ms": latency_ms,
                "status_code": response.status_code,
                "online_agents": int(body.get("online_agents") or 0),
                "allowed_channels": list(body.get("allowed_channels") or []),
                "detail": f"连接正常（在线代理 {int(body.get('online_agents') or 0)} 条，耗时 {latency_ms}ms）。",
            }
        )
    except requests.RequestException as exc:
        return Response(
            {
                "ok": False,
                "detail": f"无法访问公网隧道服务端：{exc}",
            }
        )
    except ValueError:
        return Response(
            {
                "ok": False,
                "detail": "公网入口返回了非 JSON 响应，请确认指向 tasknexus-tunnel server。",
            }
        )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def tunnel_deploy_templates(request):
    denied = _require_plugin_manage_permission(request)
    if denied is not None:
        return denied
    include_secret = str(request.query_params.get("include_secret") or "").lower() in ("1", "true", "yes")
    return Response(build_deploy_templates(include_secret=include_secret))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def tunnel_generate_token(request):
    denied = _require_plugin_manage_permission(request)
    if denied is not None:
        return denied
    return Response({"token": secrets.token_urlsafe(32)})
