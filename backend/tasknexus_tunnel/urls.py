from django.urls import path

from .views import (
    tunnel_deploy_templates,
    tunnel_generate_token,
    tunnel_internal_agent_config,
    tunnel_internal_heartbeat,
    tunnel_status,
    tunnel_test_server,
)

urlpatterns = [
    path("internal/agent-config/", tunnel_internal_agent_config, name="tunnel-internal-agent-config"),
    path("internal/heartbeat/", tunnel_internal_heartbeat, name="tunnel-internal-heartbeat"),
    path("status/", tunnel_status, name="tunnel-status"),
    path("test-server/", tunnel_test_server, name="tunnel-test-server"),
    path("deploy-templates/", tunnel_deploy_templates, name="tunnel-deploy-templates"),
    path("generate-token/", tunnel_generate_token, name="tunnel-generate-token"),
]
