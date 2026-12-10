import assert from 'node:assert/strict';
import test from 'node:test';

import { isWebsiteIconProxyEnabled, parseBooleanFlag } from '../src/config/feature-flags';

function envWith(value: string | undefined) {
  return { WEBSITE_ICONS: value };
}

// The icon proxy is the only code path that sends vault login hosts to a third
// party, so it must stay off unless the operator opts in explicitly.
test('website icon proxy is off when WEBSITE_ICONS is unset or empty', () => {
  assert.equal(isWebsiteIconProxyEnabled(envWith(undefined)), false);
  assert.equal(isWebsiteIconProxyEnabled(envWith('')), false);
  assert.equal(isWebsiteIconProxyEnabled(envWith('   ')), false);
  assert.equal(isWebsiteIconProxyEnabled({}), false);
});

test('website icon proxy only turns on for explicit truthy values', () => {
  for (const value of ['1', 'true', 'TRUE', 'yes', 'on', ' 1 ']) {
    assert.equal(isWebsiteIconProxyEnabled(envWith(value)), true, `expected on: ${JSON.stringify(value)}`);
  }
  for (const value of ['0', 'false', 'no', 'off', 'enabled', '2']) {
    assert.equal(isWebsiteIconProxyEnabled(envWith(value)), false, `expected off: ${JSON.stringify(value)}`);
  }
});

test('parseBooleanFlag falls back to the provided default for unknown values', () => {
  assert.equal(parseBooleanFlag(undefined, true), true);
  assert.equal(parseBooleanFlag('', true), true);
  assert.equal(parseBooleanFlag('maybe', true), true);
  assert.equal(parseBooleanFlag('maybe', false), false);
  assert.equal(parseBooleanFlag(' Yes ', true), true);
  assert.equal(parseBooleanFlag('OFF', true), false);
});
