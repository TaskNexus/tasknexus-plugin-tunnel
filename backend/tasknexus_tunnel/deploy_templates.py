from urllib.parse import urlparse

from .config_schema import CHANNEL_WEBHOOK, get_enabled_channel_names, get_tunnel_runtime_config

DEFAULT_SERVER_IMAGE = "registry.cn-hangzhou.aliyuncs.com/tasknexus/tasknexus-tunnel:1.0.0"


def build_deploy_templates(*, include_secret: bool = False) -> dict:
    runtime_config = get_tunnel_runtime_config()
    channels = get_enabled_channel_names(runtime_config) or [CHANNEL_WEBHOOK]
    allowed_channels = ",".join(channels)
    shared_token = (
        runtime_config["tunnel_shared_token"]
        if include_secret and runtime_config["tunnel_shared_token"]
        else "<REPLACE_WITH_TUNNEL_SHARED_TOKEN>"
    )
    timeout_seconds = runtime_config["request_timeout_seconds"]
    parsed_public = urlparse(runtime_config["public_base_url"] or "https://tunnel.example.com")
    public_host = parsed_public.hostname or "tunnel.example.com"

    docker_compose = (
        "services:\n"
        "  tasknexus-tunnel-server:\n"
        f"    image: {DEFAULT_SERVER_IMAGE}\n"
        "    command: [\"server\"]\n"
        "    ports:\n"
        "      - \"8090:8090\"\n"
        "    environment:\n"
        "      LISTEN_ADDR: \":8090\"\n"
        f"      TUNNEL_SHARED_TOKEN: \"{shared_token}\"\n"
        f"      ALLOWED_CHANNELS: \"{allowed_channels}\"\n"
        "      MAX_BODY_BYTES: \"1048576\"\n"
        "      AGENT_WAIT_TIMEOUT_SECONDS: \"2\"\n"
        f"      REQUEST_TIMEOUT_SECONDS: \"{timeout_seconds}\"\n"
        "    healthcheck:\n"
        "      test: [\"CMD\", \"wget\", \"-qO-\", \"http://127.0.0.1:8090/healthz\"]\n"
        "      interval: 10s\n"
        "      timeout: 3s\n"
        "      retries: 5\n"
        "    restart: unless-stopped\n"
    )

    docker_run = (
        "docker run -d --name tasknexus-tunnel-server --restart unless-stopped \\\n"
        "  -p 8090:8090 \\\n"
        "  -e LISTEN_ADDR=\":8090\" \\\n"
        f"  -e TUNNEL_SHARED_TOKEN=\"{shared_token}\" \\\n"
        f"  -e ALLOWED_CHANNELS=\"{allowed_channels}\" \\\n"
        f"  -e REQUEST_TIMEOUT_SECONDS=\"{timeout_seconds}\" \\\n"
        f"  {DEFAULT_SERVER_IMAGE} server\n"
    )

    k8s_yaml = (
        "apiVersion: v1\n"
        "kind: Secret\n"
        "metadata:\n"
        "  name: tasknexus-tunnel-server-secret\n"
        "  namespace: tasknexus\n"
        "type: Opaque\n"
        "stringData:\n"
        f"  tunnel_shared_token: \"{shared_token}\"\n"
        "---\n"
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: tasknexus-tunnel-server\n"
        "  namespace: tasknexus\n"
        "spec:\n"
        "  replicas: 1\n"
        "  strategy:\n"
        "    type: Recreate\n"
        "  selector:\n"
        "    matchLabels:\n"
        "      app: tasknexus-tunnel-server\n"
        "  template:\n"
        "    metadata:\n"
        "      labels:\n"
        "        app: tasknexus-tunnel-server\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: tasknexus-tunnel-server\n"
        f"          image: {DEFAULT_SERVER_IMAGE}\n"
        "          args: [\"server\"]\n"
        "          ports:\n"
        "            - name: http\n"
        "              containerPort: 8090\n"
        "          env:\n"
        "            - name: LISTEN_ADDR\n"
        "              value: \":8090\"\n"
        "            - name: TUNNEL_SHARED_TOKEN\n"
        "              valueFrom:\n"
        "                secretKeyRef:\n"
        "                  name: tasknexus-tunnel-server-secret\n"
        "                  key: tunnel_shared_token\n"
        "            - name: ALLOWED_CHANNELS\n"
        f"              value: \"{allowed_channels}\"\n"
        "            - name: REQUEST_TIMEOUT_SECONDS\n"
        f"              value: \"{timeout_seconds}\"\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: tasknexus-tunnel-server\n"
        "  namespace: tasknexus\n"
        "spec:\n"
        "  type: ClusterIP\n"
        "  selector:\n"
        "    app: tasknexus-tunnel-server\n"
        "  ports:\n"
        "    - name: http\n"
        "      port: 8090\n"
        "      targetPort: http\n"
    )

    return {
        "image": DEFAULT_SERVER_IMAGE,
        "public_host": public_host,
        "allowed_channels": channels,
        "has_secret": bool(runtime_config["tunnel_shared_token"]),
        "include_secret": include_secret,
        "docker_compose": docker_compose,
        "docker_run": docker_run,
        "k8s_yaml": k8s_yaml,
    }
