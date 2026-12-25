import time
from urllib.parse import urlparse

from django.core.cache import cache

from plugin_system.base import PluginGlobalConfigHandler
from plugin_system.crypto import decrypt_secret, encrypt_secret

PLUGIN_ID = "tunnel"
CHANNEL_WEBHOOK = "webhook"
CONFIG_VERSION_CACHE_KEY = "tasknexus:tunnel:config_version"
SHARED_TOKEN_SECRET_KEY = "tunnel_shared_token_encrypted"


def bump_tunnel_config_version() -> str:
    version = str(time.time_ns())
    cache.set(CONFIG_VERSION_CACHE_KEY, version, timeout=None)
    return version


def get_tunnel_config_version() -> str:
    cached = cache.get(CONFIG_VERSION_CACHE_KEY)
    if cached:
        return str(cached)
    return bump_tunnel_config_version()


def mask_secret(secret: str) -> str:
    if not secret:
        return ""
    return f"{secret[:6]}***" if len(secret) > 6 else "***"


def derive_default_tunnel_server_url(public_base_url: str) -> str:
    normalized = str(public_base_url or "").strip().rstrip("/")
    if not normalized:
        return ""
    parsed = urlparse(normalized)
    if parsed.scheme == "https" and parsed.netloc:
        return f"wss://{parsed.netloc}/tunnel/ws"
    if parsed.scheme == "http" and parsed.netloc:
        return f"ws://{parsed.netloc}/tunnel/ws"
    return ""


def default_tunnel_global_config() -> dict:
    return {
        "enabled": False,
        "public_base_url": "",
        "tunnel_server_url": "",
        "allow_insecure_ws": False,
        "request_timeout_seconds": 15,
        "tunnel_connections": 1,
        "channels": {
            CHANNEL_WEBHOOK: {
                "enabled": True,
            }
        },
    }


def _normalize_public_base_url(raw_value: object) -> str:
    value = str(raw_value or "").strip().rstrip("/")
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("公网入口基址必须为合法的 http:// 或 https:// 域名地址。")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("公网入口基址不能包含路径、查询参数或锚点。")
    return value


def _normalize_tunnel_server_url(raw_value: object, *, allow_insecure_ws: bool) -> str:
    value = str(raw_value or "").strip()
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme == "wss":
        if not parsed.netloc:
            raise ValueError("隧道服务端地址缺少主机名。")
        return value
    if parsed.scheme == "ws":
        if not allow_insecure_ws:
            raise ValueError("隧道服务端地址默认仅允许 wss://，如需本地测试请勾选允许非加密 ws://。")
        if not parsed.netloc:
            raise ValueError("隧道服务端地址缺少主机名。")
        return value
    raise ValueError("隧道服务端地址必须以 wss:// 或 ws:// 开头。")


def _normalize_int_range(raw_value: object, field_label: str, *, minimum: int, maximum: int, default: int) -> int:
    if raw_value in (None, ""):
        return default
    if isinstance(raw_value, bool):
        raise ValueError(f"{field_label} 必须是整数。")
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_label} 必须是整数。") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"{field_label} 必须在 {minimum} 到 {maximum} 之间。")
    return parsed


def normalize_tunnel_global_config(raw_config: object) -> dict:
    source = raw_config if isinstance(raw_config, dict) else {}
    allow_insecure_ws = bool(source.get("allow_insecure_ws", False))
    public_base_url = _normalize_public_base_url(source.get("public_base_url"))
    raw_tunnel_url = str(source.get("tunnel_server_url") or "").strip()
    if not raw_tunnel_url and public_base_url:
        raw_tunnel_url = derive_default_tunnel_server_url(public_base_url)
    tunnel_server_url = _normalize_tunnel_server_url(
        raw_tunnel_url,
        allow_insecure_ws=allow_insecure_ws,
    )
    raw_channels = source.get("channels") if isinstance(source.get("channels"), dict) else {}
    raw_webhook = raw_channels.get(CHANNEL_WEBHOOK)
    webhook_enabled = bool(raw_webhook.get("enabled", True)) if isinstance(raw_webhook, dict) else True

    return {
        "enabled": bool(source.get("enabled", False)),
        "public_base_url": public_base_url,
        "tunnel_server_url": tunnel_server_url,
        "allow_insecure_ws": allow_insecure_ws,
        "request_timeout_seconds": _normalize_int_range(
            source.get("request_timeout_seconds"),
            "请求超时时间",
            minimum=1,
            maximum=300,
            default=15,
        ),
        "tunnel_connections": _normalize_int_range(
            source.get("tunnel_connections"),
            "单实例隧道连接数",
            minimum=1,
            maximum=4,
            default=1,
        ),
        "channels": {
            CHANNEL_WEBHOOK: {
                "enabled": webhook_enabled,
            }
        },
    }


def resolve_decrypted_shared_token(secrets: dict) -> str:
    encrypted = str((secrets or {}).get(SHARED_TOKEN_SECRET_KEY) or "").strip()
    if not encrypted:
        return ""
    return decrypt_secret(encrypted)


def get_tunnel_runtime_config() -> dict:
    from plugin_system.models import PluginGlobalConfig

    record = PluginGlobalConfig.objects.filter(plugin_id=PLUGIN_ID).first()
    raw_config = record.config if record is not None else {}
    raw_secrets = record.secrets if record is not None and isinstance(record.secrets, dict) else {}
    normalized = normalize_tunnel_global_config(raw_config)
    normalized["tunnel_shared_token"] = resolve_decrypted_shared_token(raw_secrets)
    return normalized


def get_enabled_channel_names(config: dict) -> list[str]:
    channels = config.get("channels") or {}
    enabled: list[str] = []
    webhook = channels.get(CHANNEL_WEBHOOK) or {}
    if webhook.get("enabled"):
        enabled.append(CHANNEL_WEBHOOK)
    return enabled


def is_webhook_channel_active(config: dict | None = None) -> bool:
    runtime_config = config if config is not None else get_tunnel_runtime_config()
    if not runtime_config.get("enabled"):
        return False
    webhook = (runtime_config.get("channels") or {}).get(CHANNEL_WEBHOOK) or {}
    return bool(webhook.get("enabled"))


class TunnelGlobalConfigHandler(PluginGlobalConfigHandler):
    plugin_id = PLUGIN_ID

    def get_default_config(self) -> dict:
        return default_tunnel_global_config()

    def normalize_config(self, value: object) -> dict:
        if value in (None, ""):
            return self.get_default_config()
        if not isinstance(value, dict):
            raise ValueError("公网隧道配置必须是 JSON 对象。")
        return normalize_tunnel_global_config(value)

    def serialize_with_secrets(self, config: dict, secrets: dict) -> dict:
        normalized = self.normalize_config(config)
        shared_token = resolve_decrypted_shared_token(secrets)
        return {
            **normalized,
            "has_tunnel_shared_token": bool(shared_token),
            "tunnel_shared_token_masked": mask_secret(shared_token),
            "tunnel_shared_token": mask_secret(shared_token),
        }

    def validate_and_split(
        self,
        raw_config: object,
        existing_config: dict,
        existing_secrets: dict,
    ) -> tuple[dict, dict]:
        if not isinstance(raw_config, dict):
            raise ValueError("公网隧道配置必须是 JSON 对象。")
        normalized = self.normalize_config(raw_config)
        next_secrets = dict(existing_secrets or {})

        if raw_config.get("clear_tunnel_shared_token"):
            next_secrets.pop(SHARED_TOKEN_SECRET_KEY, None)
        elif "tunnel_shared_token" in raw_config:
            incoming = str(raw_config.get("tunnel_shared_token") or "").strip()
            if incoming and not incoming.endswith("***"):
                if len(incoming) < 12:
                    raise ValueError("隧道共享密钥长度不能少于 12 位。")
                next_secrets[SHARED_TOKEN_SECRET_KEY] = encrypt_secret(incoming)
            elif not incoming and not raw_config.get("keep_tunnel_shared_token", True):
                next_secrets.pop(SHARED_TOKEN_SECRET_KEY, None)

        if normalized["enabled"]:
            if not normalized["tunnel_server_url"]:
                raise ValueError("启用公网隧道时必须填写公网入口基址或隧道服务端地址。")
            if not resolve_decrypted_shared_token(next_secrets):
                raise ValueError("启用公网隧道时必须配置隧道共享密钥。")

        return normalized, next_secrets

    def after_save(self, config: dict) -> None:
        bump_tunnel_config_version()
        from .agent_client import push_config_to_agent

        push_config_to_agent()
