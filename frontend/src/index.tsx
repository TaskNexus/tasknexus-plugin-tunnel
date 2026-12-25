import { definePlugin } from '@tasknexus/plugin-sdk'
import { TunnelSettingsPanel } from '@/features/settings/tunnel-settings-panel'
import { tunnelSettingsLocale } from '@/locales'
import './style.css'

const tunnelPlugin = definePlugin({
  id: 'tunnel',
  version: __TASKNEXUS_PLUGIN_VERSION__,
  settings: {
    general: [
      {
        key: 'general',
        labelKey: 'nav.general',
        titleKey: 'generalTitle',
        descriptionKey: 'generalDescription',
        namespace: 'tunnelSettings',
        icon: 'icon-[ri--links-line]',
        wide: true,
        component: TunnelSettingsPanel,
      },
    ],
  },
  locales: {
    zh: {
      tunnelSettings: tunnelSettingsLocale.zh,
    },
    en: {
      tunnelSettings: tunnelSettingsLocale.en,
    },
  },
})

export default tunnelPlugin
