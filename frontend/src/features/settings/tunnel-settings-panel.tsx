import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  ConnectionTestBar,
  errorMessage,
  Field,
  formatDateTime,
  Input,
  pluginKeys,
  pluginsApi,
  SaveBar,
  SecretField,
  SettingsQueryGuard,
  SettingsSection,
  SettingSwitch,
  toast,
  type PluginGeneralSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import {
  tunnelApi,
  tunnelKeys,
  type TunnelGlobalConfig,
  type TunnelTestServerResponse,
} from '@/service/tunnel'
import { TunnelDeployTemplatesSection } from './tunnel-deploy-templates'

type EditableTunnelForm = {
  enabled: boolean
  public_base_url: string
  tunnel_server_url: string
  allow_insecure_ws: boolean
  request_timeout_seconds: string
  tunnel_connections: string
  webhook_enabled: boolean
}

const INITIAL_FORM: EditableTunnelForm = {
  enabled: false,
  public_base_url: '',
  tunnel_server_url: '',
  allow_insecure_ws: false,
  request_timeout_seconds: '15',
  tunnel_connections: '1',
  webhook_enabled: true,
}

function toEditableForm(config: TunnelGlobalConfig): EditableTunnelForm {
  return {
    enabled: Boolean(config.enabled),
    public_base_url: config.public_base_url ?? '',
    tunnel_server_url: config.tunnel_server_url ?? '',
    allow_insecure_ws: Boolean(config.allow_insecure_ws),
    request_timeout_seconds: String(config.request_timeout_seconds ?? 15),
    tunnel_connections: String(config.tunnel_connections ?? 1),
    webhook_enabled: config.channels?.webhook?.enabled !== false,
  }
}

export function TunnelSettingsPanel({ onDirtyChange }: PluginGeneralSettingsSectionProps) {
  const { t } = useTranslation('tunnelSettings')
  const queryClient = useQueryClient()

  const configQuery = useQuery({
    queryKey: pluginKeys.globalConfig('tunnel'),
    queryFn: () => pluginsApi.getGlobalConfig<TunnelGlobalConfig>('tunnel'),
  })

  const statusQuery = useQuery({
    queryKey: tunnelKeys.status(),
    queryFn: () => tunnelApi.getStatus(),
    refetchInterval: 10000,
  })

  const [form, setForm] = useState<EditableTunnelForm>(INITIAL_FORM)
  const [baseline, setBaseline] = useState<EditableTunnelForm>(INITIAL_FORM)
  const [sharedToken, setSharedToken] = useState('')
  const [initialized, setInitialized] = useState(false)
  const [testResult, setTestResult] = useState<TunnelTestServerResponse | null>(null)

  const savedConfig = configQuery.data?.config
  const maskedToken = savedConfig?.tunnel_shared_token_masked || savedConfig?.tunnel_shared_token || ''

  useEffect(() => {
    if (!savedConfig || initialized) return
    const next = toEditableForm(savedConfig)
    setForm(next)
    setBaseline(next)
    setInitialized(true)
  }, [savedConfig, initialized])

  const dirty =
    initialized &&
    (JSON.stringify(form) !== JSON.stringify(baseline) || sharedToken.trim().length > 0)

  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  const saveMutation = useMutation({
    mutationFn: () =>
      pluginsApi.updateGlobalConfig<TunnelGlobalConfig>('tunnel', {
        enabled: form.enabled,
        public_base_url: form.public_base_url.trim().replace(/\/+$/, ''),
        tunnel_server_url: form.tunnel_server_url.trim(),
        allow_insecure_ws: form.allow_insecure_ws,
        request_timeout_seconds: Number(form.request_timeout_seconds || 15),
        tunnel_connections: Number(form.tunnel_connections || 1),
        channels: {
          webhook: {
            enabled: form.webhook_enabled,
          },
        },
        ...(sharedToken.trim()
          ? { tunnel_shared_token: sharedToken.trim() }
          : { keep_tunnel_shared_token: true }),
      }),
    onSuccess: (response) => {
      const next = toEditableForm(response.config)
      setForm(next)
      setBaseline(next)
      setSharedToken('')
      void queryClient.invalidateQueries({ queryKey: pluginKeys.globalConfig('tunnel') })
      void queryClient.invalidateQueries({ queryKey: tunnelKeys.all })
      toast.success(t('saved'))
    },
    onError: (error) => {
      toast.error(errorMessage(error))
    },
  })

  const testServerMutation = useMutation({
    mutationFn: () => tunnelApi.testServer(form.public_base_url.trim()),
    onSuccess: (result) => {
      setTestResult(result)
      if (result.ok) {
        toast.success(result.detail)
      } else {
        toast.error(result.detail)
      }
    },
    onError: (error) => {
      const detail = errorMessage(error)
      setTestResult({ ok: false, detail })
      toast.error(detail)
    },
  })

  const generateTokenMutation = useMutation({
    mutationFn: () => tunnelApi.generateToken(),
    onSuccess: (result) => {
      setSharedToken(result.token)
      toast.success(t('tokenGenerated'))
    },
    onError: (error) => {
      toast.error(errorMessage(error))
    },
  })

  const handleReset = () => {
    setForm(baseline)
    setSharedToken('')
    setTestResult(null)
  }

  const statusData = statusQuery.data
  const stateTone =
    statusData?.state === 'connected'
      ? 'green'
      : statusData?.state === 'error'
        ? 'red'
        : statusData?.state === 'connecting'
          ? 'orange'
          : 'gray'

  const stateLabel =
    statusData?.state === 'connected'
      ? t('stateConnected')
      : statusData?.state === 'error'
        ? t('stateError')
        : statusData?.state === 'connecting'
          ? t('stateConnecting')
          : t('stateIdle')

  const driverLabel =
    statusData?.service?.runtime_driver === 'k8s'
      ? t('driverK8s')
      : statusData?.service?.runtime_driver === 'process'
        ? t('driverProcess')
        : statusData?.service?.runtime_driver === 'external'
          ? t('driverExternal')
          : ''

  const enabledChannelsCount = form.webhook_enabled ? 1 : 0
  const connectionStatus = testResult ? (testResult.ok ? 'success' : 'error') : 'idle'

  return (
    <SettingsQueryGuard
      isLoading={configQuery.isPending}
      isError={configQuery.isError}
      error={configQuery.error}
      errorTitle={t('loadFailed')}
      onRetry={() => void configQuery.refetch()}
    >
      <div className="flex flex-col gap-5">
        <SettingsSection
          icon="icon-[ri--flashlight-line]"
          iconTone="accent"
          title={t('capabilitiesTitle')}
          description={t('capabilitiesDescription')}
          badge={
            <Badge
              tone={form.enabled && enabledChannelsCount > 0 ? 'accent' : 'gray'}
              className="tabular-nums"
            >
              {`${enabledChannelsCount} / 1`}
            </Badge>
          }
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <SettingSwitch
              title={t('tunnelEnabled')}
              description={t('tunnelEnabledHint')}
              checked={form.enabled}
              onChange={(checked: boolean) =>
                setForm((current) => ({ ...current, enabled: checked }))
              }
            />
            <SettingSwitch
              title={t('webhookChannel')}
              description={t('webhookChannelHint')}
              checked={form.webhook_enabled}
              onChange={(checked: boolean) =>
                setForm((current) => ({ ...current, webhook_enabled: checked }))
              }
            />
          </div>
        </SettingsSection>

        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
          <SettingsSection
            className="xl:col-span-7"
            icon="icon-[ri--links-line]"
            iconTone="accent"
            title={t('connectionTitle')}
            description={t('connectionDescription')}
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Field label={t('publicBaseUrl')} hint={t('publicBaseUrlHint')}>
                <Input
                  value={form.public_base_url}
                  placeholder={t('publicBaseUrlPlaceholder')}
                  onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                    setForm((current) => ({ ...current, public_base_url: event.target.value }))
                  }
                />
              </Field>
              <Field label={t('tunnelServerUrl')} hint={t('tunnelServerUrlHint')}>
                <Input
                  value={form.tunnel_server_url}
                  placeholder={t('tunnelServerUrlPlaceholder')}
                  onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                    setForm((current) => ({ ...current, tunnel_server_url: event.target.value }))
                  }
                />
              </Field>
              <div className="flex items-end gap-2 md:col-span-2">
                <div className="flex-1">
                  <SecretField
                    label={t('sharedToken')}
                    value={sharedToken}
                    masked={maskedToken}
                    configured={savedConfig?.has_tunnel_shared_token}
                    placeholder={maskedToken ? undefined : t('sharedTokenPlaceholder')}
                    onChange={setSharedToken}
                  />
                </div>
                <Button
                  size="medium"
                  variant="secondary"
                  loading={generateTokenMutation.isPending}
                  onClick={() => generateTokenMutation.mutate()}
                >
                  <span className="icon-[ri--key-2-line] size-4" />
                  {t('generateToken')}
                </Button>
              </div>
              <Field label={t('requestTimeout')} hint={t('requestTimeoutHint')}>
                <Input
                  type="number"
                  min={1}
                  max={300}
                  value={form.request_timeout_seconds}
                  onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                    setForm((current) => ({
                      ...current,
                      request_timeout_seconds: event.target.value,
                    }))
                  }
                />
              </Field>
              <Field label={t('tunnelConnections')} hint={t('tunnelConnectionsHint')}>
                <Input
                  type="number"
                  min={1}
                  max={4}
                  value={form.tunnel_connections}
                  onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                    setForm((current) => ({ ...current, tunnel_connections: event.target.value }))
                  }
                />
              </Field>
              <div className="md:col-span-2">
                <SettingSwitch
                  title={t('allowInsecureWs')}
                  description={t('allowInsecureWsHint')}
                  checked={form.allow_insecure_ws}
                  onChange={(checked: boolean) =>
                    setForm((current) => ({ ...current, allow_insecure_ws: checked }))
                  }
                />
              </div>
            </div>

            <ConnectionTestBar
              status={connectionStatus}
              title={
                testResult
                  ? testResult.ok
                    ? t('testPassed')
                    : t('testFailed')
                  : t('diagnosticsTitle')
              }
              description={testResult ? testResult.detail : t('diagnosticsDescription')}
              actionLabel={t('testConnection')}
              loading={testServerMutation.isPending}
              onTest={() => testServerMutation.mutate()}
            />
          </SettingsSection>

          <SettingsSection
            className="xl:col-span-5"
            icon="icon-[ri--pulse-line]"
            iconTone="neutral"
            title={t('statusTitle')}
            description={t('statusDescription')}
            badge={<Badge tone={stateTone}>{stateLabel}</Badge>}
            actions={
              <Button
                size="small"
                variant="secondary"
                loading={statusQuery.isFetching}
                onClick={() => void statusQuery.refetch()}
              >
                <span className="icon-[ri--refresh-line] size-3.5" />
                {t('refreshStatus')}
              </Button>
            }
          >
            <div className="flex flex-col gap-3">
              <div className="grid grid-cols-3 gap-2">
                <div className="rounded-xl border-[0.5px] border-divider-subtle bg-background-section px-3 py-2.5">
                  <div className="text-text-tertiary system-xs-regular">{t('summaryInstances')}</div>
                  <div className="mt-1 text-text-primary title-lg-semibold tabular-nums">
                    {`${statusData?.connected_instances ?? 0} / ${statusData?.online_instances ?? 0}`}
                  </div>
                </div>
                <div className="rounded-xl border-[0.5px] border-divider-subtle bg-background-section px-3 py-2.5">
                  <div className="text-text-tertiary system-xs-regular">{t('summaryTunnels')}</div>
                  <div className="mt-1 text-text-primary title-lg-semibold tabular-nums">
                    {`${statusData?.active_tunnels ?? 0} / ${statusData?.desired_tunnels ?? 0}`}
                  </div>
                </div>
                <div className="rounded-xl border-[0.5px] border-divider-subtle bg-background-section px-3 py-2.5">
                  <div className="text-text-tertiary system-xs-regular">{t('summaryRequests')}</div>
                  <div className="mt-1 text-text-primary title-lg-semibold tabular-nums">
                    {statusData?.requests_forwarded ?? 0}
                  </div>
                </div>
              </div>

              {driverLabel && (
                <div className="flex items-center gap-2 text-text-secondary system-xs-regular">
                  <Badge tone="accent">{driverLabel}</Badge>
                  {statusData?.service?.status && (
                    <span className="text-text-tertiary">{statusData.service.status}</span>
                  )}
                </div>
              )}

              {statusData?.last_error && (
                <div className="rounded-lg border-[0.5px] border-divider-subtle bg-background-section px-3 py-2 text-text-warning system-xs-regular">
                  {statusData.last_error}
                </div>
              )}

              {statusData?.instances && statusData.instances.length > 0 ? (
                <div className="flex flex-col gap-2">
                  {statusData.instances.map((instance) => (
                    <div
                      key={instance.instance_id}
                      className="flex flex-col gap-1 rounded-xl border-[0.5px] border-divider-subtle bg-background-section px-3 py-2.5 system-xs-regular"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-text-primary system-xs-medium">
                          {instance.instance_id}
                        </span>
                        <Badge tone={instance.connected ? 'green' : 'gray'}>
                          {instance.connected ? t('stateConnected') : instance.state}
                        </Badge>
                      </div>
                      <div className="flex flex-wrap items-center gap-3 text-text-tertiary tabular-nums">
                        <span>{`${t('summaryTunnels')}: ${instance.active_tunnels}/${instance.desired_tunnels}`}</span>
                        <span>{`${t('forwarded')}: ${instance.requests_forwarded}`}</span>
                        {instance.last_heartbeat && (
                          <span>{`${t('lastHeartbeat')}: ${formatDateTime(instance.last_heartbeat)}`}</span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="rounded-xl border-[0.5px] border-divider-subtle bg-background-section px-3.5 py-3 text-text-tertiary system-xs-regular">
                  {t('noInstances')}
                </div>
              )}
            </div>
          </SettingsSection>
        </div>

        <TunnelDeployTemplatesSection hasSavedToken={Boolean(savedConfig?.has_tunnel_shared_token)} />

        <SaveBar
          dirty={dirty}
          loading={saveMutation.isPending}
          label={t('save')}
          disableWhenClean
          onSave={() => saveMutation.mutate()}
          onReset={handleReset}
        />
      </div>
    </SettingsQueryGuard>
  )
}
