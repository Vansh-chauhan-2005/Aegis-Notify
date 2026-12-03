export type DashboardTabId =
  | 'feed'
  | 'catalog'
  | 'whatsapp'
  | 'gmail'
  | 'settings'
  | 'vault'
  | 'assistant'
  | 'telemetry'
  | 'instagram';

export type SettingsSubTabId = 'integrations' | 'priorities' | 'dedup' | 'keys' | 'account';

export interface NavEntry {
  tab: DashboardTabId;
  settingsSubTab?: SettingsSubTabId;
}

export interface NavHistoryState {
  current: NavEntry;
  stack: NavEntry[];
}

const TAB_LABELS: Record<DashboardTabId, string> = {
  feed: 'Live Alerts Feed',
  catalog: 'App Catalog',
  whatsapp: 'WhatsApp Direct',
  gmail: 'Gmail Inbox',
  settings: 'Settings',
  vault: 'Ephemeral Vault',
  assistant: 'AI Assistant',
  telemetry: 'Security Telemetry',
  instagram: 'Instagram Inbox',
};

const SETTINGS_SUB_LABELS: Record<SettingsSubTabId, string> = {
  integrations: 'Connected Apps & API',
  priorities: 'My Priorities',
  dedup: 'Deduplication',
  keys: 'Signing Keys',
  account: 'Account & Devices',
};

const MAX_HISTORY_DEPTH = 40;

export function areNavEntriesEqual(a: NavEntry, b: NavEntry): boolean {
  if (a.tab !== b.tab) return false;
  if (a.tab === 'settings') {
    return (a.settingsSubTab || 'integrations') === (b.settingsSubTab || 'integrations');
  }
  return true;
}

export function normalizeNavEntry(entry: NavEntry): NavEntry {
  if (entry.tab === 'settings') {
    return {
      tab: 'settings',
      settingsSubTab: entry.settingsSubTab || 'integrations',
    };
  }
  return { tab: entry.tab };
}

export function createNavHistory(initial: NavEntry): NavHistoryState {
  return {
    current: normalizeNavEntry(initial),
    stack: [],
  };
}

export function pushNavEntry(state: NavHistoryState, next: NavEntry): NavHistoryState {
  const normalizedNext = normalizeNavEntry(next);
  if (areNavEntriesEqual(state.current, normalizedNext)) {
    return state;
  }
  const nextStack = [...state.stack, state.current];
  if (nextStack.length > MAX_HISTORY_DEPTH) {
    nextStack.splice(0, nextStack.length - MAX_HISTORY_DEPTH);
  }
  return {
    current: normalizedNext,
    stack: nextStack,
  };
}

export function popNavEntry(
  state: NavHistoryState,
  fallback: NavEntry = { tab: 'feed' }
): NavHistoryState {
  if (state.stack.length > 0) {
    const previous = state.stack[state.stack.length - 1];
    return {
      current: previous,
      stack: state.stack.slice(0, -1),
    };
  }
  const normalizedFallback = normalizeNavEntry(fallback);
  if (areNavEntriesEqual(state.current, normalizedFallback)) {
    return state;
  }
  return {
    current: normalizedFallback,
    stack: [],
  };
}

export function peekPreviousNavEntry(
  state: NavHistoryState,
  fallback: NavEntry = { tab: 'feed' }
): NavEntry | null {
  if (state.stack.length > 0) {
    return state.stack[state.stack.length - 1];
  }
  const normalizedFallback = normalizeNavEntry(fallback);
  if (!areNavEntriesEqual(state.current, normalizedFallback)) {
    return normalizedFallback;
  }
  return null;
}

export function formatNavEntryLabel(entry: NavEntry): string {
  if (entry.tab === 'settings' && entry.settingsSubTab) {
    return `${TAB_LABELS.settings} · ${SETTINGS_SUB_LABELS[entry.settingsSubTab] || entry.settingsSubTab}`;
  }
  return TAB_LABELS[entry.tab] || entry.tab;
}

export function isValidDashboardTab(value: string | null | undefined): value is DashboardTabId {
  return Boolean(value && value in TAB_LABELS);
}

export function isValidSettingsSubTab(value: string | null | undefined): value is SettingsSubTabId {
  return Boolean(value && value in SETTINGS_SUB_LABELS);
}
