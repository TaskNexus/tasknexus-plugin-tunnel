import { http } from '@tasknexus/plugin-sdk'

export type TunnelChannelConfig = {
  enabled: boolean
}

export type TunnelGlobalConfig = {
  enabled: boolean
  public_base_url: string
  tunnel_server_url: string
  allow_insecure_ws: boolean
  request_timeout_seconds: number
  tunnel_connections: number
  channels: {
    webhook: TunnelChannelConfig
  }
  has_tunnel_shared_token?: boolean
  tunnel_shared_token_masked?: string
  tunnel_shared_token?: string
}

export type TunnelAgentInstanceStatus = {
  instance_id: string
  config_version: string
  enabled: boolean
  state: 'connected' | 'connecting' | 'idle' | 'error' | string
  connected: boolean
  tunnel_server_url: string
  enabled_channels: string[]
  desired_tunnels: number
  active_tunnels: number
  connected_at?: string | null
  last_heartbeat: string
  requests_forwarded: number
  last_error: string
}

export type TunnelServiceMeta = {
  available: boolean
  service_name: string
  status: string
  runtime_driver: string
  external_override_enabled: boolean
  endpoint_url: string
}

export type TunnelStatusResponse = {
  connected: boolean
  state: 'connected' | 'connecting' | 'idle' | 'error' | string
  online_instances: number
  connected_instances: number
  active_tunnels: number
  desired_tunnels: number
  requests_forwarded: number
  last_error: string
  instances: TunnelAgentInstanceStatus[]
  service: TunnelServiceMeta
}

export type TunnelTestServerResponse = {
  ok: boolean
  latency_ms?: number
  status_code?: number
  online_agents?: number
  allowed_channels?: string[]
  detail: string
}

export type TunnelDeployTemplatesResponse = {
  image: string
  public_host: string
  allowed_channels: string[]
  has_secret: boolean
  include_secret: boolean
  docker_compose: string
  docker_run: string
  k8s_yaml: string
}

export const tunnelKeys = {
  all: ['tunnel'] as const,
  status: () => ['tunnel', 'status'] as const,
  deployTemplates: (includeSecret: boolean) => ['tunnel', 'deploy-templates', includeSecret] as const,
}

export const tunnelApi = {
  getStatus: () => http.get<TunnelStatusResponse>('/api/tunnel/status/').then((response) => response.data),
  testServer: (publicBaseUrl?: string) =>
    http
      .post<TunnelTestServerResponse>('/api/tunnel/test-server/', {
        public_base_url: publicBaseUrl ?? '',
      })
      .then((response) => response.data),
  getDeployTemplates: (includeSecret: boolean) =>
    http
      .get<TunnelDeployTemplatesResponse>('/api/tunnel/deploy-templates/', {
        params: { include_secret: includeSecret ? '1' : '0' },
      })
      .then((response) => response.data),
  generateToken: () =>
    http.post<{ token: string }>('/api/tunnel/generate-token/').then((response) => response.data),
}
