import '@testing-library/jest-dom/vitest'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import tunnelPlugin from '@/index'
import { TunnelSettingsPanel } from '@/features/settings/tunnel-settings-panel'
import { http, pluginsApi } from '@tasknexus/plugin-sdk'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => key,
  }),
}))

describe('tasknexus-plugin-tunnel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(pluginsApi.getGlobalConfig).mockResolvedValue({
      plugin_id: 'tunnel',
      config: {
        enabled: true,
        public_base_url: 'https://tunnel.example.com',
        tunnel_server_url: 'wss://tunnel.example.com/tunnel/ws',
        allow_insecure_ws: false,
        request_timeout_seconds: 15,
        tunnel_connections: 1,
        channels: { webhook: { enabled: true } },
        has_tunnel_shared_token: true,
        tunnel_shared_token_masked: 'secret***',
      },
    } as never)
    vi.mocked(http.get).mockImplementation((url: string) => {
      if (url === '/api/tunnel/status/') {
        return Promise.resolve({
          data: {
            connected: true,
            state: 'connected',
            online_instances: 2,
            connected_instances: 2,
            active_tunnels: 2,
            desired_tunnels: 2,
            requests_forwarded: 42,
            last_error: '',
            instances: [
              {
                instance_id: 'tn-psvc-tunnel-agent-1',
                config_version: '1',
                enabled: true,
                state: 'connected',
                connected: true,
                tunnel_server_url: 'wss://tunnel.example.com/tunnel/ws',
                enabled_channels: ['webhook'],
                desired_tunnels: 1,
                active_tunnels: 1,
                last_heartbeat: '2026-12-25T11:00:00Z',
                requests_forwarded: 22,
                last_error: '',
              },
            ],
            service: {
              available: true,
              service_name: 'agent',
              status: 'READY',
              runtime_driver: 'k8s',
              external_override_enabled: false,
              endpoint_url: 'http://tn-psvc-tunnel-agent.tasknexus.svc.cluster.local:8791',
            },
          },
        }) as never
      }
      return Promise.resolve({
        data: {
          image: 'registry.cn-hangzhou.aliyuncs.com/tasknexus/tasknexus-tunnel:1.0.0',
          public_host: 'tunnel.example.com',
          allowed_channels: ['webhook'],
          has_secret: true,
          include_secret: false,
          docker_compose: 'services:\n  tasknexus-tunnel-server:\n',
          docker_run: 'docker run -d tasknexus-tunnel server',
          k8s_yaml: 'kind: Deployment',
        },
      }) as never
    })
  })

  it('exports tunnel plugin definition with general settings section', () => {
    expect(tunnelPlugin.id).toBe('tunnel')
    expect(tunnelPlugin.settings?.general).toHaveLength(1)
    expect(tunnelPlugin.locales?.zh?.tunnelSettings).toBeDefined()
    expect(tunnelPlugin.locales?.en?.tunnelSettings).toBeDefined()
  })

  it('renders live agent instances and deploy templates', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    render(
      <QueryClientProvider client={queryClient}>
        <TunnelSettingsPanel onDirtyChange={() => {}} />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('tn-psvc-tunnel-agent-1')).toBeInTheDocument()
    expect(await screen.findByText(/tasknexus-tunnel-server/)).toBeInTheDocument()
  })
})
