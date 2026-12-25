import React from 'react'

export function definePlugin<T>(plugin: T): T {
  return plugin
}

export const http = {
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  put: vi.fn(),
  delete: vi.fn(),
}

export function errorMessage(error: unknown, fallback = '操作失败'): string {
  if (error instanceof Error && error.message) return error.message
  return fallback
}

export const pluginKeys = {
  globalConfig: (pluginId: string) => ['platform-plugins', 'global-config', pluginId] as const,
}

export const pluginsApi = {
  getGlobalConfig: vi.fn(),
  updateGlobalConfig: vi.fn(),
}

export function formatDateTime(value?: string | null): string {
  return value || '-'
}

export const toast = {
  success: vi.fn(),
  error: vi.fn(),
}

export function Badge({ children }: { children?: React.ReactNode }) {
  return React.createElement('span', null, children)
}

export function Button({
  children,
  onClick,
}: {
  children?: React.ReactNode
  onClick?: () => void
}) {
  return React.createElement('button', { onClick }, children)
}

export function Input(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return React.createElement('input', props)
}

export function Field({ label, children }: { label?: React.ReactNode; children?: React.ReactNode }) {
  return React.createElement('label', null, React.createElement('span', null, label), children)
}

export function SecretField({
  label,
  value,
  onChange,
}: {
  label?: React.ReactNode
  value?: string
  onChange?: (value: string) => void
}) {
  return React.createElement(
    'label',
    null,
    React.createElement('span', null, label),
    React.createElement('input', {
      value: value ?? '',
      onChange: (event: React.ChangeEvent<HTMLInputElement>) => onChange?.(event.target.value),
    }),
  )
}

export function SettingSwitch({
  title,
  checked,
  onChange,
}: {
  title?: React.ReactNode
  checked?: boolean
  onChange?: (checked: boolean) => void
}) {
  return React.createElement(
    'label',
    null,
    React.createElement('input', {
      type: 'checkbox',
      checked: Boolean(checked),
      onChange: (event: React.ChangeEvent<HTMLInputElement>) => onChange?.(event.target.checked),
    }),
    React.createElement('span', null, title),
  )
}

export function SettingsSection({
  title,
  children,
  actions,
}: {
  title?: React.ReactNode
  children?: React.ReactNode
  actions?: React.ReactNode
}) {
  return React.createElement(
    'section',
    null,
    React.createElement('h2', null, title),
    React.createElement('div', null, actions),
    React.createElement('div', null, children),
  )
}

export function SettingsQueryGuard({ children }: { children?: React.ReactNode }) {
  return React.createElement(React.Fragment, null, children)
}

export function ConnectionTestBar({
  title,
  description,
  actionLabel,
  onTest,
}: {
  title?: React.ReactNode
  description?: React.ReactNode
  actionLabel?: React.ReactNode
  onTest?: () => void
}) {
  return React.createElement(
    'div',
    null,
    React.createElement('div', null, title),
    React.createElement('div', null, description),
    React.createElement('button', { onClick: onTest }, actionLabel),
  )
}

export function CodeSnippet({ code, label }: { code: string; label?: React.ReactNode }) {
  return React.createElement(
    'div',
    null,
    React.createElement('div', null, label),
    React.createElement('pre', null, code),
  )
}

export function SegmentedControl({
  options,
  onChange,
}: {
  options: Array<{ value: string; label: React.ReactNode }>
  onChange?: (value: string) => void
}) {
  return React.createElement(
    'div',
    null,
    options.map((option) =>
      React.createElement(
        'button',
        { key: option.value, onClick: () => onChange?.(option.value) },
        option.label,
      ),
    ),
  )
}

export function SaveBar({
  label,
  onSave,
}: {
  label?: React.ReactNode
  onSave?: () => void
}) {
  return React.createElement('button', { onClick: onSave }, label)
}
