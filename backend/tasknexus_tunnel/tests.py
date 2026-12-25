from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework import status
from rest_framework.test import APIClient

from plugin_system.crypto import encrypt_secret
from plugin_system.models import PluginGlobalConfig
from plugin_system.sdk.managed_services import ManagedServiceEndpoint

from .config_schema import (
    PLUGIN_ID,
    SHARED_TOKEN_SECRET_KEY,
    TunnelGlobalConfigHandler,
    derive_default_tunnel_server_url,
    get_tunnel_runtime_config,
)
from .deploy_templates import build_deploy_templates
from .heartbeat import list_live_agent_heartbeats, record_agent_heartbeat, summarize_agent_heartbeats
from .plugin import TunnelWebhookPublicRelayService

User = get_user_model()

TEST_CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "tasknexus-tunnel-tests",
    }
}


@override_settings(CACHES=TEST_CACHES)
class TunnelPluginTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = User.objects.create_superuser(
            username="tunnel_admin",
            email="tunnel_admin@example.com",
            password="password123",
        )
        self.reporter = User.objects.create_user(
            username="tunnel_reporter",
            email="tunnel_reporter@example.com",
            password="password123",
        )
        self.client = APIClient()

    def test_config_validation_derives_wss_and_enforces_rules(self):
        handler = TunnelGlobalConfigHandler()
        self.assertEqual(
            derive_default_tunnel_server_url("https://tunnel.example.com/"),
            "wss://tunnel.example.com/tunnel/ws",
        )

        normalized, secrets_map = handler.validate_and_split(
            {
                "enabled": True,
                "public_base_url": "https://tunnel.example.com/",
                "tunnel_shared_token": "super-secret-shared-token",
                "channels": {"webhook": {"enabled": True}},
            },
            {},
            {},
        )
        self.assertEqual(normalized["public_base_url"], "https://tunnel.example.com")
        self.assertEqual(normalized["tunnel_server_url"], "wss://tunnel.example.com/tunnel/ws")
        self.assertIn(SHARED_TOKEN_SECRET_KEY, secrets_map)

        with self.assertRaises(ValueError):
            handler.validate_and_split(
                {
                    "enabled": True,
                    "public_base_url": "http://tunnel.example.com",
                    "allow_insecure_ws": False,
                    "tunnel_shared_token": "super-secret-shared-token",
                },
                {},
                {},
            )

        with self.assertRaises(ValueError):
            handler.validate_and_split(
                {
                    "enabled": True,
                    "public_base_url": "https://tunnel.example.com",
                    "tunnel_shared_token": "short",
                },
                {},
                {},
            )

    def test_webhook_public_relay_service_respects_channel_switch_and_token(self):
        PluginGlobalConfig.objects.create(
            plugin_id=PLUGIN_ID,
            config={
                "enabled": True,
                "public_base_url": "https://tunnel.example.com",
                "tunnel_server_url": "wss://tunnel.example.com/tunnel/ws",
                "channels": {"webhook": {"enabled": True}},
            },
            secrets={SHARED_TOKEN_SECRET_KEY: encrypt_secret("shared-token-123456")},
        )
        service = TunnelWebhookPublicRelayService()
        self.assertEqual(service.get_public_base_url(), "https://tunnel.example.com")

        endpoint = ManagedServiceEndpoint(
            plugin_id=PLUGIN_ID,
            service_name="agent",
            base_url="http://127.0.0.1:8791",
            token="managed-bearer-token",
            status="READY",
            runtime_driver="k8s",
            external_override_enabled=False,
        )
        good_request = MagicMock(headers={"X-Webhook-Relay-Token": "managed-bearer-token"})
        bad_request = MagicMock(headers={"X-Webhook-Relay-Token": "wrong-token"})
        with patch("tasknexus_tunnel.agent_client.get_managed_service_endpoint", return_value=endpoint):
            self.assertTrue(service.verify_relay_request(good_request))
            self.assertFalse(service.verify_relay_request(bad_request))

        record = PluginGlobalConfig.objects.get(plugin_id=PLUGIN_ID)
        record.config["channels"] = {"webhook": {"enabled": False}}
        record.save()
        self.assertEqual(service.get_public_base_url(), "")
        with patch("tasknexus_tunnel.agent_client.get_managed_service_endpoint", return_value=endpoint):
            self.assertFalse(service.verify_relay_request(good_request))

    def test_heartbeat_aggregation_and_deploy_templates(self):
        record_agent_heartbeat(
            {
                "instance_id": "pod-1",
                "enabled": True,
                "state": "connected",
                "connected": True,
                "active_tunnels": 1,
                "desired_tunnels": 1,
                "requests_forwarded": 12,
            }
        )
        record_agent_heartbeat(
            {
                "instance_id": "pod-2",
                "enabled": True,
                "state": "connected",
                "connected": True,
                "active_tunnels": 1,
                "desired_tunnels": 1,
                "requests_forwarded": 8,
            }
        )
        instances = list_live_agent_heartbeats()
        self.assertEqual(len(instances), 2)
        summary = summarize_agent_heartbeats(instances)
        self.assertTrue(summary["connected"])
        self.assertEqual(summary["connected_instances"], 2)
        self.assertEqual(summary["requests_forwarded"], 20)

        PluginGlobalConfig.objects.create(
            plugin_id=PLUGIN_ID,
            config={
                "enabled": True,
                "public_base_url": "https://tunnel.example.com",
                "tunnel_server_url": "wss://tunnel.example.com/tunnel/ws",
                "channels": {"webhook": {"enabled": True}},
            },
            secrets={SHARED_TOKEN_SECRET_KEY: encrypt_secret("my-shared-token-123456")},
        )
        masked = build_deploy_templates(include_secret=False)
        self.assertNotIn("my-shared-token-123456", masked["docker_compose"])
        self.assertIn("ALLOWED_CHANNELS: \"webhook\"", masked["docker_compose"])

        revealed = build_deploy_templates(include_secret=True)
        self.assertIn("my-shared-token-123456", revealed["docker_compose"])
        self.assertEqual(get_tunnel_runtime_config()["public_base_url"], "https://tunnel.example.com")
