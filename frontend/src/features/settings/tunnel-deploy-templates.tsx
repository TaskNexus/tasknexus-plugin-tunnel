import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Button,
  CodeSnippet,
  SegmentedControl,
  SettingsSection,
} from '@tasknexus/plugin-sdk'
import { tunnelApi, tunnelKeys } from '@/service/tunnel'

type DeployTab = 'compose' | 'docker' | 'k8s'

export function TunnelDeployTemplatesSection({ hasSavedToken }: { hasSavedToken: boolean }) {
  const { t } = useTranslation('tunnelSettings')
  const [activeTab, setActiveTab] = useState<DeployTab>('compose')
  const [includeSecret, setIncludeSecret] = useState(false)

  const templatesQuery = useQuery({
    queryKey: tunnelKeys.deployTemplates(includeSecret),
    queryFn: () => tunnelApi.getDeployTemplates(includeSecret),
  })

  const templates = templatesQuery.data
  const code =
    activeTab === 'compose'
      ? (templates?.docker_compose ?? '')
      : activeTab === 'docker'
        ? (templates?.docker_run ?? '')
        : (templates?.k8s_yaml ?? '')

  const snippetLabel =
    activeTab === 'compose'
      ? 'docker-compose.public-server.yml'
      : activeTab === 'docker'
        ? 'docker run'
        : 'k8s-public-server.yaml'

  return (
    <SettingsSection
      icon="icon-[ri--server-line]"
      iconTone="neutral"
      title={t('deployTitle')}
      description={t('deployDescription')}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {hasSavedToken && (
            <Button
              size="small"
              variant="secondary"
              onClick={() => setIncludeSecret((current) => !current)}
            >
              <span
                className={
                  includeSecret
                    ? 'icon-[ri--eye-off-line] size-3.5'
                    : 'icon-[ri--eye-line] size-3.5'
                }
              />
              {includeSecret ? t('hideSecret') : t('revealSecret')}
            </Button>
          )}
          <SegmentedControl
            size="small"
            value={activeTab}
            options={[
              { value: 'compose', label: t('tabCompose') },
              { value: 'docker', label: t('tabDocker') },
              { value: 'k8s', label: t('tabK8s') },
            ]}
            onChange={(value: DeployTab) => setActiveTab(value)}
          />
        </div>
      }
    >
      <CodeSnippet
        code={code}
        label={snippetLabel}
        copyMessage={t('copiedSnippet')}
      />
    </SettingsSection>
  )
}
