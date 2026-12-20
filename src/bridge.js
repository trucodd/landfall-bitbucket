import crypto from 'node:crypto';
import api, { assumeTrustedRoute } from '@forge/api';
import { kvs } from '@forge/kvs';

// The actions supported by the bridge webhook. The "landfall" app sends one
// of these in the signed JSON payload.
const SUPPORTED_ACTIONS = ['create-branch', 'delete-branch', 'create-pr-draft', 'decline-pr'];

// Header that carries the HMAC-SHA256 signature of the raw request body.
const SIGNATURE_HEADER = 'x-landfall-signature';

// Environment variable that holds the shared HMAC secret. Used by
// CLI-configured installs and as a fallback when KVS has no secret.
const SECRET_ENV_VAR = 'LANDFALL_BRIDGE_SECRET';

// KVS key where the Workspace Settings page stores the shared secret.
const SECRET_KVS_KEY = 'lf:bb-bridge:secret';

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

// Reads a header from the webtrigger request headers in a case-insensitive
// manner. Header values can be a single string or an array of strings.
const getHeader = (headers, name) => {
  if (!headers || typeof headers !== 'object') {
    return undefined;
  }
  const lowerCasedName = name.toLowerCase();
  for (const headerName of Object.keys(headers)) {
    if (headerName.toLowerCase() === lowerCasedName) {
      const value = headers[headerName];
      if (Array.isArray(value)) {
        return value.length > 0 ? value[0] : undefined;
      }
      return value;
    }
  }
  return undefined;
};

// Verifies the HMAC-SHA256 signature of a raw body string. The signature is
// expected to be a hex-encoded HMAC-SHA256 digest, computed with the secret
// over the raw body. crypto.timingSafeEqual is used, so the input buffers
// must have the same length (checked first to avoid throwing).
export const verifySignature = (secret, signature, body) => {
  if (typeof secret !== 'string' || secret.length === 0) {
    return false;
  }
  if (typeof signature !== 'string' || signature.length === 0) {
    return false;
  }
  if (typeof body !== 'string') {
    return false;
  }
  const expected = crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex');
  const expectedBuffer = Buffer.from(expected, 'utf8');
  const signatureBuffer = Buffer.from(signature, 'utf8');
  if (expectedBuffer.length !== signatureBuffer.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuffer, signatureBuffer);
};

// Joins path segments into a Bitbucket Cloud REST path.
const joinPath = (...segments) => segments.join('/');

// Wraps a path into a Forge route. Dynamic segments (branch, pull request
// id) are concatenated without escaping because they come from the signed
// webhook payload; the payload is trusted via the HMAC signature.
const toRoute = (path) => assumeTrustedRoute(path);

// Creates the standard Forge webtrigger response envelope. The body is
// always serialized to a JSON string.
const webtriggerResponse = (statusCode, body) => ({
  statusCode,
  headers: { 'Content-Type': ['application/json'] },
  body: JSON.stringify(body)
});

// 401 response used when the secret is missing or the signature is invalid.
const unauthorizedResponse = () => webtriggerResponse(401, { ok: false, error: 'Unauthorized' });

// 400 response used for malformed requests.
const badRequestResponse = (error) => webtriggerResponse(400, { ok: false, error });

// Sends a Bitbucket Cloud REST request using the given client. The client
// is normally the Forge API (api.asApp()), but tests can inject a mock with
// a requestBitbucket method. Non-2xx responses are logged (status + body,
// no secrets) so Bitbucket rejections are easy to diagnose from Forge logs.
const bitbucketRequest = async (client, path, init) => {
  const res = await client.requestBitbucket(toRoute(path), init);
  if (!res || res.ok) {
    return res;
  }
  // Read and cache the body so we can both log it and include it in the
  // returned error message. Bitbucket responses are JSON/text; never log
  // secrets (none are present in Bitbucket error responses).
  let bodyText = '';
  try {
    bodyText = typeof res.text === 'function' ? await res.text() : '';
  } catch {
    bodyText = '';
  }
  // Attach the cached body so readErrorDetail can use it without consuming
  // the stream a second time.
  res._bodyText = bodyText;
  console.error(
    `[landfall-bb-bridge] Bitbucket API ${init?.method || 'GET'} ${path} -> ${res.status}: ${bodyText}`
  );
  return res;
};

// Reads a short, human-readable error detail from a failed Bitbucket
// response. Bitbucket usually returns JSON like {"error":{"message":"..."}}
// or {"type":"error","error":{"message":"..."}}. We surface this in the
// bridge result so 401/403/4xx failures are diagnosable without digging
// through Forge logs.
const readErrorDetail = async (res) => {
  try {
    // Prefer the cached body attached by bitbucketRequest (it already read
    // the stream for logging). Fall back to reading the response directly.
    const text = typeof res?._bodyText === 'string'
      ? res._bodyText
      : (typeof res?.text === 'function' ? await res.text() : '');
    if (typeof text !== 'string' || text.length === 0) {
      return '';
    }
    try {
      const data = JSON.parse(text);
      const message =
        (data && data.error && typeof data.error.message === 'string' && data.error.message) ||
        (data && typeof data.error === 'string' && data.error) ||
        (data && typeof data.message === 'string' && data.message) ||
        '';
      if (message) {
        return message;
      }
    } catch {
      // Not JSON; fall back to the raw text below.
    }
    // Return a trimmed, bounded snippet of the raw body.
    return text.replace(/\s+/g, ' ').trim().slice(0, 300);
  } catch {
    return '';
  }
};

// Formats a failure message, including Bitbucket's own error detail when
// available, so callers (and logs) show *why* the request failed.
const failureMessage = async (action, res) => {
  const detail = await readErrorDetail(res);
  const base = `Failed to ${action} (status ${res.status})`;
  return detail ? `${base}: ${detail}` : base;
};

// Standard headers for Bitbucket JSON requests. JSON bodies must be
// serialized with JSON.stringify() once and sent with an explicit JSON
// Content-Type so Bitbucket parses them as a dictionary/object.
const jsonHeaders = () => ({
  'Content-Type': 'application/json',
  'Accept': 'application/json'
});

// Returns true when a create-branch 4xx means the branch already exists.
// Only 409 (conflict) or a 400 whose body indicates "already exists" are
// treated as an idempotent replay. Other 400s (bad payload, invalid name,
// missing fields, etc.) must fail loudly.
const isAlreadyExistsBranchError = (res) => {
  if (!res || res.ok) return false;
  if (res.status === 409) return true;
  if (res.status !== 400) return false;
  const detail = String(res._bodyText || '').toLowerCase();
  return detail.includes('already exists');
};

// ---------------------------------------------------------------------------
// Action implementations
// ---------------------------------------------------------------------------

// Sanitizes a branch name so it can be used as a single filename segment.
// Keeps alphanumerics, dot, underscore, and dash; collapses everything else
// to '-'. This prevents path surprises while keeping the name recognizable.
const sanitizeForFilename = (name) =>
  String(name)
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 120) || 'handoff';

// Commits a small markdown handoff file to the source branch so the branch
// is always at least 1 commit ahead of the destination. Bitbucket Cloud
// rejects draft PR creation when the source branch has no commits ahead.
// The file lives under .landfall/ and carries the PR title / run reference
// for traceability. Uses the Bitbucket Cloud REST API 2.0 src endpoint.
const commitHandoffFile = async (params, client) => {
  const branch = params.branch;
  const filePath = `.landfall/${sanitizeForFilename(branch)}.md`;
  const message = `Landfall handoff: ${params.title || branch}`;
  const contentLines = [
    '# Landfall handoff',
    '',
    `- Branch: ${branch}`,
    `- Title: ${typeof params.title === 'string' ? params.title : ''}`,
    `- Destination: ${params.toBranch || 'main'}`,
  ];
  // Include optional caller-provided references when present (no secrets).
  if (typeof params.runId === 'string' && params.runId.length > 0) {
    contentLines.push(`- Run: ${params.runId}`);
  }
  if (typeof params.issueKey === 'string' && params.issueKey.length > 0) {
    contentLines.push(`- Issue: ${params.issueKey}`);
  }
  contentLines.push('', `Generated at: ${new Date().toISOString()}`, '');
  const content = contentLines.join('\n');

  const form = new FormData();
  form.append('branch', branch);
  form.append('message', message);
  // Bitbucket src API: the form field name is the file path, value is the
  // file contents. Use a Blob so the filename is preserved in multipart.
  form.append(filePath, new Blob([content], { type: 'text/markdown' }), filePath);

  const path = joinPath('/2.0/repositories', params.workspace, params.repo, 'src');
  const res = await bitbucketRequest(client, path, { method: 'POST', body: form });
  if (res.ok) {
    return { ok: true, filePath };
  }
  return { ok: false, error: await failureMessage('commit handoff file', res) };
};

// create-branch: POST /2.0/repositories/{workspace}/{repo}/refs/branches
const createBranch = async (params, client) => {
  const branch = params.branch;
  if (typeof branch !== 'string' || branch.length === 0) {
    return { ok: false, error: 'Missing branch' };
  }
  const path = joinPath('/2.0/repositories', params.workspace, params.repo, 'refs', 'branches');
  const init = {
    method: 'POST',
    headers: jsonHeaders(),
    body: JSON.stringify({ name: branch, target: { hash: params.fromBranch || 'main' } })
  };
  const res = await bitbucketRequest(client, path, init);
  if (res.ok) {
    return { ok: true, branch };
  }
  // Treat only real "already exists" conflicts as an idempotent replay.
  // Other 400s (e.g. malformed body / missing fields) must fail loudly.
  if (isAlreadyExistsBranchError(res)) {
    return { ok: true, replayed: true, branch };
  }
  return { ok: false, error: await failureMessage('create branch', res) };
};

// delete-branch: DELETE /2.0/repositories/{workspace}/{repo}/refs/branches/{branch}
const deleteBranch = async (params, client) => {
  const branch = params.branch;
  if (typeof branch !== 'string' || branch.length === 0) {
    return { ok: false, error: 'Missing branch' };
  }
  const path = joinPath('/2.0/repositories', params.workspace, params.repo, 'refs', 'branches', branch);
  const res = await bitbucketRequest(client, path, { method: 'DELETE' });
  if (res.ok) {
    return { ok: true, branch };
  }
  // 404 means the branch does not exist; deletion is idempotent.
  if (res.status === 404) {
    return { ok: true, replayed: true, branch };
  }
  return { ok: false, error: await failureMessage('delete branch', res) };
};

// create-pr-draft: POST /2.0/repositories/{workspace}/{repo}/pullrequests
const createPrDraft = async (params, client) => {
  const title = params.title;
  const branch = params.branch;
  if (typeof title !== 'string' || title.length === 0) {
    return { ok: false, error: 'Missing title' };
  }
  if (typeof branch !== 'string' || branch.length === 0) {
    return { ok: false, error: 'Missing branch' };
  }

  // Bitbucket Cloud rejects draft PR creation when the source branch has no
  // commits ahead of the destination branch. Commit a small handoff file to
  // the source branch first so the PR always has at least one commit.
  const handoff = await commitHandoffFile(params, client);
  if (!handoff.ok) {
    return { ok: false, error: handoff.error };
  }

  const payload = {
    title,
    description: typeof params.description === 'string' ? params.description : '',
    source: { branch: { name: branch } },
    destination: { branch: { name: params.toBranch || 'main' } },
    draft: true
  };
  const path = joinPath('/2.0/repositories', params.workspace, params.repo, 'pullrequests');
  const init = { method: 'POST', headers: jsonHeaders(), body: JSON.stringify(payload) };
  const res = await bitbucketRequest(client, path, init);
  if (!res.ok) {
    return { ok: false, error: await failureMessage('create pull request', res) };
  }
  let pr = null;
  try {
    pr = await res.json();
  } catch {
    pr = null;
  }
  const prId = pr && pr.id !== undefined ? pr.id : null;
  let url = null;
  if (pr && pr.links && typeof pr.links.html === 'object' && typeof pr.links.html.href === 'string') {
    url = pr.links.html.href;
  } else if (pr && pr._links && typeof pr._links.html === 'object' && typeof pr._links.html.href === 'string') {
    // Backwards-compatible fallback for older response shapes used in tests/mocks.
    url = pr._links.html.href;
  } else if (prId !== null) {
    url = `https://bitbucket.org/${params.workspace}/${params.repo}/pull-requests/${prId}`;
  }
  return { ok: true, prId, url, title, handoffFile: handoff.filePath };
};

// decline-pr: POST /2.0/repositories/{workspace}/{repo}/pullrequests/{prId}/decline
const declinePr = async (params, client) => {
  const prId = params.prId;
  if (prId === undefined || prId === null) {
    return { ok: false, error: 'Missing pull request id' };
  }
  const path = joinPath('/2.0/repositories', params.workspace, params.repo, 'pullrequests', String(prId), 'decline');
  const res = await bitbucketRequest(client, path, { method: 'POST' });
  if (res.ok) {
    return { ok: true, prId };
  }
  // Bitbucket signals that the pull request is already declined (or does
  // not exist) with 404/400; declining is idempotent.
  if (res.status === 404 || res.status === 400) {
    return { ok: true, replayed: true, prId };
  }
  return { ok: false, error: await failureMessage('decline pull request', res) };
};

// Routes an action to its implementation using the provided client
// (defaults to the Forge API). Exported for unit testing.
export const routeAction = async (action, params, client = api.asApp()) => {
  switch (action) {
    case 'create-branch':
      return createBranch(params, client);
    case 'delete-branch':
      return deleteBranch(params, client);
    case 'create-pr-draft':
      return createPrDraft(params, client);
    case 'decline-pr':
      return declinePr(params, client);
    default:
      throw new Error(`Unknown action: ${action}`);
  }
};

// ---------------------------------------------------------------------------
// Webtrigger handler
// ---------------------------------------------------------------------------

// Resolves the shared HMAC secret. The Workspace Settings page manages a
// secret in KVS, which takes precedence; CLI-configured installs that only set
// the LANDFALL_BRIDGE_SECRET environment variable keep working via the
// fallback. If KVS is unavailable (e.g. outside the Forge runtime in unit
// tests) we fall back instead of failing the request. Dependencies are
// injectable for testing.
export const resolveBridgeSecret = async ({ kvsClient = kvs, env = process.env } = {}) => {
  try {
    const storedSecret = await kvsClient.getSecret(SECRET_KVS_KEY);
    if (typeof storedSecret === 'string' && storedSecret.length > 0) {
      return storedSecret;
    }
  } catch {
    // KVS unavailable: fall through to the environment variable.
  }
  const envSecret = env[SECRET_ENV_VAR];
  return typeof envSecret === 'string' && envSecret.length > 0 ? envSecret : undefined;
};

// Webtrigger entry point. Verifies the HMAC signature, parses the JSON
// payload, and routes the action to the Bitbucket API. The raw request
// body is the string in event.body; the signature header is looked up
// case-insensitively.
export const handler = async (event) => {
  const body = typeof event?.body === 'string' ? event.body : '';
  const secret = await resolveBridgeSecret();
  if (!secret) {
    return unauthorizedResponse();
  }
  const signature = getHeader(event?.headers, SIGNATURE_HEADER);
  if (typeof signature !== 'string' || signature.length === 0 || !verifySignature(secret, signature, body)) {
    return unauthorizedResponse();
  }
  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return badRequestResponse('Request body is not valid JSON');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return badRequestResponse('Request body must be a JSON object');
  }
  if (typeof payload.action !== 'string' || SUPPORTED_ACTIONS.indexOf(payload.action) === -1) {
    return badRequestResponse(`Unknown action: ${String(payload.action)}`);
  }
  if (typeof payload.workspace !== 'string' || typeof payload.repo !== 'string' ||
      payload.workspace.length === 0 || payload.repo.length === 0) {
    return badRequestResponse('Missing workspace or repo');
  }
  try {
    const result = await routeAction(payload.action, payload);
    return webtriggerResponse(200, result);
  } catch (err) {
    return webtriggerResponse(500, { ok: false, error: err?.message || 'Internal error' });
  }
};

