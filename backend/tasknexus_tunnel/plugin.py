from plugin_system.base import (
    PluginGlobalConfigHandler,
    PluginUrlMount,
    TaskNexusPlugin,
)

from .config_schema import (
    PLUGIN_ID,
    TunnelGlobalConfigHandler,
    get_tunnel_runtime_config,
    is_webhook_channel_active,
)


class TunnelWebhookPublicRelayService:
    def get_public_base_url(self) -> str:
        runtime_config = get_tunnel_runtime_config()
        if not is_webhook_channel_active(runtime_config):
            return ""
        return runtime_config["public_base_url"]

    def verify_relay_request(self, request) -> bool:
        if not is_webhook_channel_active():
            return False
        from .agent_client import verify_internal_relay_token

        return verify_internal_relay_token(request)


class TunnelPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "公网隧道"
    version = "1.0.0"
    description = (
        "通过出向 WSS 多路复用反向隧道连接公网与内网，在不暴露内网入站端口的前提下"
        "按能力开关安全开放指定入口（当前支持 Webhook 工作流触发）。"
    )

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_tunnel.apps.TunnelConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [
            PluginUrlMount(prefix="api/tunnel/", urlconf="tasknexus_tunnel.urls"),
        ]

    def get_global_config_handler(self) -> PluginGlobalConfigHandler:
        return TunnelGlobalConfigHandler()

    def get_services(self) -> dict:
        return {
            "webhook.public_relay": TunnelWebhookPublicRelayService(),
        }
