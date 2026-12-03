import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createNavHistory,
  pushNavEntry,
  popNavEntry,
  peekPreviousNavEntry,
  formatNavEntryLabel,
  isValidDashboardTab,
  isValidSettingsSubTab,
} from '../historyStack.js';

test('pushNavEntry records previous pages and ignores duplicate transitions', () => {
  let nav = createNavHistory({ tab: 'feed' });
  nav = pushNavEntry(nav, { tab: 'feed' });
  assert.equal(nav.stack.length, 0);

  nav = pushNavEntry(nav, { tab: 'catalog' });
  nav = pushNavEntry(nav, { tab: 'gmail' });
  nav = pushNavEntry(nav, { tab: 'settings', settingsSubTab: 'integrations' });
  nav = pushNavEntry(nav, { tab: 'settings', settingsSubTab: 'dedup' });

  assert.equal(nav.current.tab, 'settings');
  assert.equal(nav.current.settingsSubTab, 'dedup');
  assert.equal(nav.stack.length, 4);

  const prev = peekPreviousNavEntry(nav);
  assert.deepEqual(prev, { tab: 'settings', settingsSubTab: 'integrations' });
  assert.equal(formatNavEntryLabel(prev!), 'Settings · Connected Apps & API');
});

test('popNavEntry walks back step-by-step without losing prior views', () => {
  let nav = createNavHistory({ tab: 'feed' });
  nav = pushNavEntry(nav, { tab: 'catalog' });
  nav = pushNavEntry(nav, { tab: 'gmail' });

  nav = popNavEntry(nav);
  assert.deepEqual(nav.current, { tab: 'catalog' });
  assert.equal(nav.stack.length, 1);

  nav = popNavEntry(nav);
  assert.deepEqual(nav.current, { tab: 'feed' });
  assert.equal(nav.stack.length, 0);
  assert.equal(peekPreviousNavEntry(nav), null);
});

test('popNavEntry falls back to Live Alerts Feed when opened directly on a deep tab', () => {
  const nav = createNavHistory({ tab: 'gmail' });
  const prev = peekPreviousNavEntry(nav);
  assert.deepEqual(prev, { tab: 'feed' });
  assert.equal(formatNavEntryLabel(prev!), 'Live Alerts Feed');

  const afterPop = popNavEntry(nav);
  assert.deepEqual(afterPop.current, { tab: 'feed' });
});

test('tab and settings sub-tab validators accept only known values', () => {
  assert.equal(isValidDashboardTab('gmail'), true);
  assert.equal(isValidDashboardTab('unknown'), false);
  assert.equal(isValidSettingsSubTab('priorities'), true);
  assert.equal(isValidSettingsSubTab('bad'), false);
});
