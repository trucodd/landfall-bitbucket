import crypto from 'node:crypto';
import { makeResolver } from '@forge/resolver';
import { webTrigger } from '@forge/api';
import { kvs } from '@forge/kvs';

// Key of the webtrigger declared in manifest.yml. webTrigger.getUrl() turns
// this key into the public HTTPS URL that Jira/Landfall calls.
export const WEBTRIGGER_KEY = 'landfall-bb-bridge';

// KVS key that stores the shared HMAC secret. The "lf:bb-bridge:" prefix
// namespaces it to this bridge so other Landfall data can live in the same app.
export const SECRET_KVS_KEY = 'lf:bb-bridge:secret';

// Legacy/CLI-configured secret. Existing dev installs set this environment
// variable, so the settings page still reports a working secret when KVS is
// empty. It is read here only to report *whether* a secret exists.
const SECRET_ENV_VAR = 'LANDFALL_BRIDGE_SECRET';

// Number of random bytes in a rotated secret. 32 bytes (256 bits) hex-encoded
// yields a 64-character secret, which is more than enough entropy for HMAC.
const SECRET_BYTES = 32;

// Returns true only for a non-empty string. Secrets are strings; anything
// else (undefined, null, '') means "not configured".
const isPresent = (value) => typeof value === 'string' && value.length > 0;

// Builds the three resolver actions with injectable dependencies. Production
// uses the real Forge clients; tests pass small fakes so no Forge runtime is
// needed. This keeps the security-sensitive logic (never returning a stored
// secret) easy to verify.
export const createBridgeSetupActions = ({
  webTriggerClient = webTrigger,
  kvsClient = kvs,
  env = process.env,
  randomBytes = crypto.randomBytes
} = {}) => {
  // get-bridge-setup: reports the webtrigger URL and whether a secret exists.
  // IMPORTANT: it never returns the secret itself. The UI only needs to know
  // whether the bridge is ready, not the value.
  const getBridgeSetup = async () => {
    const webTriggerUrl = await webTriggerClient.getUrl(WEBTRIGGER_KEY);

    // Prefer the secret managed by this settings page (KVS). Fall back to the
    // environment variable so CLI-configured dev installs keep working.
    const storedSecret = await kvsClient.getSecret(SECRET_KVS_KEY);
    let secretSource = 'none';
    if (isPresent(storedSecret)) {
      secretSource = 'kvs';
    } else if (isPresent(env[SECRET_ENV_VAR])) {
      secretSource = 'env';
    }

    return {
      webTriggerUrl,
      hasSecret: secretSource !== 'none',
      secretSource
    };
  };

  // rotate-bridge-secret: creates a fresh cryptographically random secret,
  // persists it as a KVS secret, and returns it ONCE so the admin can copy it
  // into Jira's Landfall Settings page. It is never returned by
  // get-bridge-setup, so a page refresh cannot reveal it again.
  const rotateBridgeSecret = async () => {
    const secret = randomBytes(SECRET_BYTES).toString('hex');
    await kvsClient.setSecret(SECRET_KVS_KEY, secret);
    return { secret, hasSecret: true, secretSource: 'kvs' };
  };

  // clear-bridge-secret: removes the KVS secret so an admin can disconnect
  // cleanly. If an environment variable is still configured, the bridge
  // remains usable via that fallback, and we report it honestly.
  const clearBridgeSecret = async () => {
    await kvsClient.deleteSecret(SECRET_KVS_KEY);
    const hasEnvSecret = isPresent(env[SECRET_ENV_VAR]);
    return {
      hasSecret: hasEnvSecret,
      secretSource: hasEnvSecret ? 'env' : 'none'
    };
  };

  return { getBridgeSetup, rotateBridgeSecret, clearBridgeSecret };
};

// Wire the actions into the Forge resolver. The manifest declares this module
// as `src/settings.handler`, so `handler` must be the exported definitions.
const actions = createBridgeSetupActions();

export const handler = makeResolver({
  'get-bridge-setup': actions.getBridgeSetup,
  'rotate-bridge-secret': actions.rotateBridgeSecret,
  'clear-bridge-secret': actions.clearBridgeSecret
});
