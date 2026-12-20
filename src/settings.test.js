import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createBridgeSetupActions, SECRET_KVS_KEY, WEBTRIGGER_KEY } from './settings.js';

const STORED_SECRET = 'kvs-stored-secret-value';
const ENV_SECRET = 'env-configured-secret-value';

// Builds the injectable fakes used by the settings actions, recording every
// call so tests can assert exactly what was read, stored, or deleted.
const createFakes = ({ storedSecret, env = {} } = {}) => {
  const calls = { getUrl: [], getSecret: [], setSecret: [], deleteSecret: [] };
  const webTriggerClient = {
    getUrl: async (key) => {
      calls.getUrl.push(key);
      return `https://example.webtrigger.forge.app/${key}`;
    }
  };
  const kvsClient = {
    getSecret: async (key) => {
      calls.getSecret.push(key);
      return storedSecret;
    },
    setSecret: async (key, value) => {
      calls.setSecret.push({ key, value });
    },
    deleteSecret: async (key) => {
      calls.deleteSecret.push(key);
    }
  };
  return { webTriggerClient, kvsClient, env, calls };
};

// ---------------------------------------------------------------------------
// get-bridge-setup
// ---------------------------------------------------------------------------

test('get-bridge-setup reports a KVS secret without ever returning its value', async () => {
  const fakes = createFakes({ storedSecret: STORED_SECRET, env: { LANDFALL_BRIDGE_SECRET: ENV_SECRET } });
  const actions = createBridgeSetupActions(fakes);

  const result = await actions.getBridgeSetup();

  assert.deepEqual(result, {
    webTriggerUrl: `https://example.webtrigger.forge.app/${WEBTRIGGER_KEY}`,
    hasSecret: true,
    secretSource: 'kvs'
  });
  // The secret value must not appear anywhere in the response.
  assert.equal(JSON.stringify(result).includes(STORED_SECRET), false);
  assert.equal(JSON.stringify(result).includes(ENV_SECRET), false);
  assert.deepEqual(fakes.calls.getUrl, [WEBTRIGGER_KEY]);
  assert.deepEqual(fakes.calls.getSecret, [SECRET_KVS_KEY]);
});

test('get-bridge-setup falls back to the environment secret when KVS is empty', async () => {
  const fakes = createFakes({ storedSecret: undefined, env: { LANDFALL_BRIDGE_SECRET: ENV_SECRET } });
  const actions = createBridgeSetupActions(fakes);

  const result = await actions.getBridgeSetup();

  assert.deepEqual(result, {
    webTriggerUrl: `https://example.webtrigger.forge.app/${WEBTRIGGER_KEY}`,
    hasSecret: true,
    secretSource: 'env'
  });
  assert.equal(JSON.stringify(result).includes(ENV_SECRET), false);
});

test('get-bridge-setup reports no secret when neither KVS nor the environment is set', async () => {
  const fakes = createFakes({ storedSecret: undefined, env: {} });
  const actions = createBridgeSetupActions(fakes);

  const result = await actions.getBridgeSetup();

  assert.deepEqual(result, {
    webTriggerUrl: `https://example.webtrigger.forge.app/${WEBTRIGGER_KEY}`,
    hasSecret: false,
    secretSource: 'none'
  });
});

// ---------------------------------------------------------------------------
// rotate-bridge-secret
// ---------------------------------------------------------------------------

test('rotate-bridge-secret generates a 32-byte hex secret and stores it as a KVS secret', async () => {
  const fakes = createFakes({ storedSecret: undefined });
  const requestedLengths = [];
  // Deterministic stand-in for crypto.randomBytes that records the requested
  // byte length and returns a known buffer.
  const randomBytes = (length) => {
    requestedLengths.push(length);
    return Buffer.alloc(length, 0xab);
  };
  const actions = createBridgeSetupActions({ ...fakes, randomBytes });

  const result = await actions.rotateBridgeSecret();

  // 32 random bytes -> 64 hex characters.
  assert.deepEqual(requestedLengths, [32]);
  const expectedSecret = 'ab'.repeat(32);
  assert.equal(result.secret, expectedSecret);
  assert.match(result.secret, /^[0-9a-f]{64}$/);
  assert.deepEqual(result, { secret: expectedSecret, hasSecret: true, secretSource: 'kvs' });
  // Exactly one secret was stored, under the shared KVS key, with the returned value.
  assert.deepEqual(fakes.calls.setSecret, [{ key: SECRET_KVS_KEY, value: expectedSecret }]);
});

// ---------------------------------------------------------------------------
// clear-bridge-secret
// ---------------------------------------------------------------------------

test('clear-bridge-secret deletes the KVS secret and reports disconnected', async () => {
  const fakes = createFakes({ storedSecret: STORED_SECRET, env: {} });
  const actions = createBridgeSetupActions(fakes);

  const result = await actions.clearBridgeSecret();

  assert.deepEqual(fakes.calls.deleteSecret, [SECRET_KVS_KEY]);
  assert.deepEqual(result, { hasSecret: false, secretSource: 'none' });
});

test('clear-bridge-secret still reports the environment fallback when present', async () => {
  const fakes = createFakes({ storedSecret: STORED_SECRET, env: { LANDFALL_BRIDGE_SECRET: ENV_SECRET } });
  const actions = createBridgeSetupActions(fakes);

  const result = await actions.clearBridgeSecret();

  assert.deepEqual(fakes.calls.deleteSecret, [SECRET_KVS_KEY]);
  assert.deepEqual(result, { hasSecret: true, secretSource: 'env' });
});
