import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { handler, verifySignature, routeAction, resolveBridgeSecret } from './bridge.js';

const SECRET = 'test-bridge-secret';
process.env.LANDFALL_BRIDGE_SECRET = SECRET;

// Signs a raw body string with the test secret (hex-encoded HMAC-SHA256).
const signBody = (body) =>
  crypto.createHmac('sha256', SECRET).update(body, 'utf8').digest('hex');

// Creates a webtrigger-like event with a correctly signed JSON payload.
// The signature header name can be overridden to test case-insensitivity.
const makeEvent = (payload, headerName = 'x-landfall-signature') => {
  const body = JSON.stringify(payload);
  const event = {
    method: 'POST',
    path: '/landfall-bb-bridge',
    headers: {},
    queryParameters: {},
    body
  };
  event.headers[headerName] = signBody(body);
  return event;
};

// Fake Bitbucket API responses.
const okResponse = (json) => ({
  ok: true,
  status: 200,
  statusText: 'OK',
  json: async () => json,
  text: async () => JSON.stringify(json ?? {}),
  headers: {}
});

const errorResponse = (status) => ({
  ok: false,
  status,
  statusText: 'Error',
  json: async () => ({}),
  text: async () => '',
  headers: {}
});

// Creates a mock client that records requestBitbucket calls and returns
// the given responder's result.
const createRecordingClient = (responder) => {
  const calls = [];
  const client = {
    requestBitbucket: async (url, init) => {
      calls.push({
        path: url.value,
        method: init && init.method,
        headers: init && init.headers,
        body: init && init.body
      });
      return responder();
    }
  };
  return { client, calls };
};

// ---------------------------------------------------------------------------
// verifySignature
// ---------------------------------------------------------------------------

test('verifySignature accepts a valid HMAC', () => {
  const body = '{"action":"create-branch"}';
  assert.equal(verifySignature(SECRET, signBody(body), body), true);
});

test('verifySignature rejects an invalid signature', () => {
  const body = '{"action":"create-branch"}';
  assert.equal(verifySignature(SECRET, 'deadbeef', body), false);
});

test('verifySignature rejects a signature made with the wrong secret', () => {
  const body = '{"action":"create-branch"}';
  const wrongSig = crypto.createHmac('sha256', 'wrong-secret').update(body, 'utf8').digest('hex');
  assert.equal(verifySignature(SECRET, wrongSig, body), false);
});

test('verifySignature returns false for missing secret or signature', () => {
  assert.equal(verifySignature(undefined, 'x', 'y'), false);
  assert.equal(verifySignature(SECRET, undefined, 'y'), false);
  assert.equal(verifySignature(SECRET, 'abc', undefined), false);
});

// ---------------------------------------------------------------------------
// resolveBridgeSecret: KVS first, environment fallback
// ---------------------------------------------------------------------------

test('resolveBridgeSecret prefers the KVS secret over the environment', async () => {
  const readKeys = [];
  const kvsClient = {
    getSecret: async (key) => {
      readKeys.push(key);
      return 'kvs-secret';
    }
  };
  const secret = await resolveBridgeSecret({ kvsClient, env: { LANDFALL_BRIDGE_SECRET: 'env-secret' } });
  assert.equal(secret, 'kvs-secret');
  assert.deepEqual(readKeys, ['lf:bb-bridge:secret']);
});

test('resolveBridgeSecret falls back to the environment when KVS has no secret', async () => {
  const kvsClient = { getSecret: async () => undefined };
  const secret = await resolveBridgeSecret({ kvsClient, env: { LANDFALL_BRIDGE_SECRET: 'env-secret' } });
  assert.equal(secret, 'env-secret');
});

test('resolveBridgeSecret treats an empty KVS value as missing', async () => {
  const kvsClient = { getSecret: async () => '' };
  const secret = await resolveBridgeSecret({ kvsClient, env: { LANDFALL_BRIDGE_SECRET: 'env-secret' } });
  assert.equal(secret, 'env-secret');
});

test('resolveBridgeSecret returns undefined when nothing is configured', async () => {
  const kvsClient = { getSecret: async () => undefined };
  assert.equal(await resolveBridgeSecret({ kvsClient, env: {} }), undefined);
});

test('resolveBridgeSecret falls back to the environment when KVS throws', async () => {
  const kvsClient = {
    getSecret: async () => {
      throw new Error('KVS unavailable');
    }
  };
  const secret = await resolveBridgeSecret({ kvsClient, env: { LANDFALL_BRIDGE_SECRET: 'env-secret' } });
  assert.equal(secret, 'env-secret');
});

// ---------------------------------------------------------------------------
// handler: signature and payload validation
// ---------------------------------------------------------------------------

test('handler returns 401 when the secret is missing', async () => {
  const previous = process.env.LANDFALL_BRIDGE_SECRET;
  delete process.env.LANDFALL_BRIDGE_SECRET;
  try {
    const event = makeEvent({ action: 'create-branch', workspace: 'ws', repo: 'repo', branch: 'b' });
    const res = await handler(event);
    assert.equal(res.statusCode, 401);
    assert.deepEqual(JSON.parse(res.body), { ok: false, error: 'Unauthorized' });
  } finally {
    process.env.LANDFALL_BRIDGE_SECRET = previous;
  }
});

test('handler returns 401 for an invalid signature', async () => {
  const event = makeEvent({ action: 'create-branch', workspace: 'ws', repo: 'repo', branch: 'b' });
  event.headers['x-landfall-signature'] = 'not-a-real-signature';
  const res = await handler(event);
  assert.equal(res.statusCode, 401);
  assert.deepEqual(JSON.parse(res.body), { ok: false, error: 'Unauthorized' });
});

test('handler returns 400 for an unknown action', async () => {
  const event = makeEvent({ action: 'explode', workspace: 'ws', repo: 'repo' });
  const res = await handler(event);
  assert.equal(res.statusCode, 400);
  assert.equal(JSON.parse(res.body).ok, false);
  assert.match(JSON.parse(res.body).error, /Unknown action/);
});

test('handler accepts a case-insensitive signature header', async () => {
  // Use an unknown action so we do not hit the (unmocked) Bitbucket API.
  const event = makeEvent({ action: 'explode', workspace: 'ws', repo: 'repo' }, 'X-Landfall-Signature');
  const res = await handler(event);
  // If the signature had been rejected, this would be a 401.
  assert.equal(res.statusCode, 400);
});

// ---------------------------------------------------------------------------
// routeAction: create-branch
// ---------------------------------------------------------------------------

test('routeAction create-branch posts the branch payload', async () => {
  const { client, calls } = createRecordingClient(() => okResponse({}));
  const result = await routeAction('create-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.deepEqual(result, { ok: true, branch: 'feature-x' });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/2.0/repositories/ws/repo/refs/branches');
  assert.equal(calls[0].method, 'POST');
  // JSON body must be a single JSON.stringify() (a string), not double-encoded
  // and not a plain object. Bitbucket 400s when it receives a non-dictionary.
  assert.equal(typeof calls[0].body, 'string');
  const parsed = JSON.parse(calls[0].body);
  assert.equal(typeof parsed, 'object');
  assert.notEqual(parsed, null);
  assert.equal(Array.isArray(parsed), false);
  assert.equal(typeof parsed.name, 'string');
  assert.equal(typeof parsed.target?.hash, 'string');
  assert.deepEqual(parsed, { name: 'feature-x', target: { hash: 'main' } });
  // JSON calls must include explicit JSON headers.
  assert.equal(calls[0].headers['Content-Type'], 'application/json');
  assert.equal(calls[0].headers['Accept'], 'application/json');
});

test('routeAction create-branch honours fromBranch as the target hash', async () => {
  const { client, calls } = createRecordingClient(() => okResponse({}));
  await routeAction('create-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x', fromBranch: 'develop' }, client);
  assert.deepEqual(JSON.parse(calls[0].body), { name: 'feature-x', target: { hash: 'develop' } });
});

test('routeAction create-branch treats 409 conflict as an idempotent replay', async () => {
  const { client } = createRecordingClient(() => errorResponse(409));
  const result = await routeAction('create-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.deepEqual(result, { ok: true, replayed: true, branch: 'feature-x' });
});

test('routeAction create-branch treats 400 "already exists" as an idempotent replay', async () => {
  const { client } = createRecordingClient(() => ({
    ok: false,
    status: 400,
    statusText: 'Bad Request',
    json: async () => ({ error: { message: 'Branch "feature-x" already exists.' } }),
    text: async () => JSON.stringify({ error: { message: 'Branch "feature-x" already exists.' } }),
    headers: {}
  }));
  const result = await routeAction('create-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.deepEqual(result, { ok: true, replayed: true, branch: 'feature-x' });
});

test('routeAction create-branch fails loudly on non-duplicate 400 (bad payload)', async () => {
  const { client } = createRecordingClient(() => ({
    ok: false,
    status: 400,
    statusText: 'Bad Request',
    json: async () => ({ fields: { '': 'expected a dictionary' } }),
    text: async () => JSON.stringify({ fields: { '': 'expected a dictionary' } }),
    headers: {}
  }));
  const result = await routeAction('create-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.equal(result.ok, false);
  assert.match(result.error, /status 400/);
  assert.match(result.error, /expected a dictionary/);
});

// ---------------------------------------------------------------------------
// routeAction: delete-branch
// ---------------------------------------------------------------------------

test('routeAction delete-branch succeeds', async () => {
  const { client, calls } = createRecordingClient(() => okResponse({}));
  const result = await routeAction('delete-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.deepEqual(result, { ok: true, branch: 'feature-x' });
  assert.equal(calls[0].method, 'DELETE');
  assert.equal(calls[0].path, '/2.0/repositories/ws/repo/refs/branches/feature-x');
});

test('routeAction delete-branch treats 404 as an idempotent replay', async () => {
  const { client } = createRecordingClient(() => errorResponse(404));
  const result = await routeAction('delete-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.deepEqual(result, { ok: true, replayed: true, branch: 'feature-x' });
});

// ---------------------------------------------------------------------------
// routeAction: create-pr-draft
// ---------------------------------------------------------------------------

test('routeAction create-pr-draft commits a handoff file then posts the draft PR payload', async () => {
  const prJson = { id: 42, _links: { html: { href: 'https://bitbucket.org/ws/repo/pull-requests/42' } } };
  const calls = [];
  let callIndex = 0;
  const client = {
    requestBitbucket: async (url, init) => {
      calls.push({ path: url.value, method: init && init.method, headers: init && init.headers, body: init && init.body });
      callIndex += 1;
      // First call: src handoff commit. Second call: PR creation.
      if (callIndex === 1) {
        return okResponse({});
      }
      return okResponse(prJson);
    }
  };

  const result = await routeAction('create-pr-draft', {
    workspace: 'ws',
    repo: 'repo',
    title: 'My PR',
    branch: 'feature-x',
    runId: 'run-123'
  }, client);

  assert.deepEqual(result, {
    ok: true,
    prId: 42,
    url: 'https://bitbucket.org/ws/repo/pull-requests/42',
    title: 'My PR',
    handoffFile: '.landfall/feature-x.md'
  });

  // Call 1: commit handoff file to source branch via /src (FormData).
  assert.equal(calls.length, 2);
  assert.equal(calls[0].path, '/2.0/repositories/ws/repo/src');
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].body instanceof FormData, true);
  // Do NOT set Content-Type manually on FormData (boundary must be automatic).
  assert.equal(calls[0].headers?.['Content-Type'], undefined);
  assert.equal(calls[0].body.get('branch'), 'feature-x');
  assert.equal(calls[0].body.get('message'), 'Landfall handoff: My PR');
  const handoffFile = calls[0].body.get('.landfall/feature-x.md');
  assert.ok(handoffFile, 'handoff file should be present in FormData');
  const handoffText = typeof handoffFile === 'string' ? handoffFile : await handoffFile.text();
  assert.match(handoffText, /Branch: feature-x/);
  assert.match(handoffText, /Title: My PR/);
  assert.match(handoffText, /Run: run-123/);

  // Call 2: create the draft PR.
  assert.equal(calls[1].path, '/2.0/repositories/ws/repo/pullrequests');
  assert.equal(calls[1].method, 'POST');
  // JSON body must be a single JSON.stringify() (a string), not double-encoded
  // and not a plain object.
  assert.equal(typeof calls[1].body, 'string');
  const prBody = JSON.parse(calls[1].body);
  assert.equal(typeof prBody, 'object');
  assert.notEqual(prBody, null);
  assert.equal(Array.isArray(prBody), false);
  assert.equal(typeof prBody.title, 'string');
  assert.equal(prBody.title.length > 0, true);
  assert.equal(typeof prBody.source?.branch?.name, 'string');
  assert.equal(prBody.source.branch.name.length > 0, true);
  assert.deepEqual(prBody, {
    title: 'My PR',
    description: '',
    source: { branch: { name: 'feature-x' } },
    destination: { branch: { name: 'main' } },
    draft: true
  });
  assert.equal(calls[1].headers['Content-Type'], 'application/json');
  assert.equal(calls[1].headers['Accept'], 'application/json');
});

test('routeAction create-pr-draft honours toBranch and sanitizes the handoff filename', async () => {
  const prJson = { id: 7, _links: { html: { href: 'https://bitbucket.org/ws/repo/pull-requests/7' } } };
  const calls = [];
  let callIndex = 0;
  const client = {
    requestBitbucket: async (url, init) => {
      calls.push({ path: url.value, method: init && init.method, body: init && init.body });
      callIndex += 1;
      return callIndex === 1 ? okResponse({}) : okResponse(prJson);
    }
  };

  const result = await routeAction('create-pr-draft', {
    workspace: 'ws',
    repo: 'repo',
    title: 'T',
    branch: 'feature/my thing',
    toBranch: 'develop'
  }, client);

  assert.equal(result.ok, true);
  assert.equal(result.handoffFile, '.landfall/feature-my-thing.md');
  // Handoff commit targets the source branch.
  assert.equal(calls[0].body.get('branch'), 'feature/my thing');
  // PR destination honours toBranch.
  assert.deepEqual(JSON.parse(calls[1].body).destination, { branch: { name: 'develop' } });
});

test('routeAction create-pr-draft fails without creating PR when handoff commit fails', async () => {
  const calls = [];
  const client = {
    requestBitbucket: async (url, init) => {
      calls.push({ path: url.value, method: init && init.method, body: init && init.body });
      // Handoff commit fails.
      return errorResponse(403);
    }
  };

  const result = await routeAction('create-pr-draft', {
    workspace: 'ws',
    repo: 'repo',
    title: 'My PR',
    branch: 'feature-x'
  }, client);

  assert.equal(result.ok, false);
  assert.match(result.error, /commit handoff file/);
  assert.match(result.error, /403/);
  // Only the handoff commit was attempted; no PR was created.
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/2.0/repositories/ws/repo/src');
});

// ---------------------------------------------------------------------------
// routeAction: decline-pr
// ---------------------------------------------------------------------------

test('routeAction decline-pr posts to the decline endpoint', async () => {
  const { client, calls } = createRecordingClient(() => okResponse({}));
  const result = await routeAction('decline-pr', { workspace: 'ws', repo: 'repo', prId: 42 }, client);
  assert.deepEqual(result, { ok: true, prId: 42 });
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].path, '/2.0/repositories/ws/repo/pullrequests/42/decline');
});

test('routeAction decline-pr treats 404 as an idempotent replay', async () => {
  const { client } = createRecordingClient(() => errorResponse(404));
  const result = await routeAction('decline-pr', { workspace: 'ws', repo: 'repo', prId: 42 }, client);
  assert.deepEqual(result, { ok: true, replayed: true, prId: 42 });
});

test('routeAction create-branch surfaces Bitbucket error detail on failure', async () => {
  const { client } = createRecordingClient(() => ({
    ok: false,
    status: 403,
    statusText: 'Forbidden',
    json: async () => ({ error: { message: 'You do not have permission to create branches' } }),
    text: async () => JSON.stringify({ error: { message: 'You do not have permission to create branches' } }),
    headers: {}
  }));
  const result = await routeAction('create-branch', { workspace: 'ws', repo: 'repo', branch: 'feature-x' }, client);
  assert.equal(result.ok, false);
  assert.match(result.error, /status 403/);
  assert.match(result.error, /You do not have permission to create branches/);
});

// ---------------------------------------------------------------------------
// routeAction: get-context
// ---------------------------------------------------------------------------

// Builds a Bitbucket pull request object shaped like the REST 2.0 response.
const makePr = (id) => ({
  id,
  title: `PR ${id}`,
  state: 'OPEN',
  source: { branch: { name: `feature/${id}` } },
  destination: { branch: { name: 'main' } },
  links: { html: { href: `https://bitbucket.org/ws/repo/pull-requests/${id}` } },
  updated_on: '2026-12-01T10:00:00.000000+00:00'
});

test('routeAction get-context maps repository, branches and pull requests', async () => {
  const responses = [
    okResponse({ full_name: 'ws/repo', mainbranch: { name: 'main' }, language: 'javascript', is_private: true }),
    okResponse({ values: [{ name: 'main' }, { name: 'develop' }, { name: 'feature/x' }] }),
    okResponse({ values: [makePr(42)] })
  ];
  const { client, calls } = createRecordingClient(() => responses.shift());

  const result = await routeAction('get-context', { workspace: 'ws', repo: 'repo' }, client);

  assert.deepEqual(result, {
    ok: true,
    repo: 'ws/repo',
    defaultBranch: 'main',
    branches: ['main', 'develop', 'feature/x'],
    branchesTruncated: false,
    pullRequests: [
      {
        id: 42,
        title: 'PR 42',
        state: 'OPEN',
        sourceBranch: 'feature/42',
        destinationBranch: 'main',
        url: 'https://bitbucket.org/ws/repo/pull-requests/42',
        updatedOn: '2026-12-01T10:00:00.000000+00:00'
      }
    ],
    pullRequestsTruncated: false,
    warnings: []
  });

  // Strictly read-only: exactly three GETs, no writes.
  assert.equal(calls.length, 3);
  assert.deepEqual(calls.map((call) => call.method), ['GET', 'GET', 'GET']);
  assert.equal(calls[0].path, '/2.0/repositories/ws/repo');
  assert.equal(calls[1].path, '/2.0/repositories/ws/repo/refs/branches?pagelen=100&sort=name');
  assert.equal(calls[2].path, '/2.0/repositories/ws/repo/pullrequests?state=OPEN&pagelen=50&sort=-updated_on');
});

test('routeAction get-context caps branches at 100 and pull requests at 25', async () => {
  const branchPage = (start, count, next) => ({
    values: Array.from({ length: count }, (_, i) => ({ name: `branch-${start + i}` })),
    ...(next ? { next } : {})
  });
  const prPage = (start, count, next) => ({
    values: Array.from({ length: count }, (_, i) => makePr(start + i)),
    ...(next ? { next } : {})
  });
  const branchNext = 'https://api.bitbucket.org/2.0/repositories/ws/repo/refs/branches?page=2&pagelen=100&sort=name';
  const prNext = 'https://api.bitbucket.org/2.0/repositories/ws/repo/pullrequests?page=2&pagelen=50&sort=-updated_on&state=OPEN';
  const responses = [
    okResponse({ full_name: 'ws/repo', mainbranch: { name: 'main' } }),
    // 60 + 60 branches: the second page fills the 100-item cap.
    okResponse(branchPage(0, 60, branchNext)),
    okResponse(branchPage(60, 60, 'https://api.bitbucket.org/2.0/repositories/ws/repo/refs/branches?page=3')),
    // 20 + 20 pull requests: the second page overflows the 25-item cap.
    okResponse(prPage(0, 20, prNext)),
    okResponse(prPage(20, 20))
  ];
  const { client, calls } = createRecordingClient(() => responses.shift());

  const result = await routeAction('get-context', { workspace: 'ws', repo: 'repo' }, client);

  assert.equal(result.ok, true);
  assert.equal(result.branches.length, 100);
  assert.equal(result.branches[0], 'branch-0');
  assert.equal(result.branches[99], 'branch-99');
  assert.equal(result.branchesTruncated, true);
  assert.equal(result.pullRequests.length, 25);
  assert.equal(result.pullRequests[24].id, 24);
  assert.equal(result.pullRequestsTruncated, true);
  // Metadata plus one followed next page for each listing, and no more.
  assert.equal(calls.length, 5);
  assert.equal(calls[2].path, '/2.0/repositories/ws/repo/refs/branches?page=2&pagelen=100&sort=name');
  assert.equal(calls[4].path, '/2.0/repositories/ws/repo/pullrequests?page=2&pagelen=50&sort=-updated_on&state=OPEN');
});

test('routeAction get-context keeps going when the branch listing fails', async () => {
  const responses = [
    okResponse({ full_name: 'ws/repo', mainbranch: { name: 'main' } }),
    errorResponse(403),
    okResponse({ values: [makePr(7)] })
  ];
  const { client } = createRecordingClient(() => responses.shift());

  const result = await routeAction('get-context', { workspace: 'ws', repo: 'repo' }, client);

  assert.equal(result.ok, true);
  assert.equal(result.repo, 'ws/repo');
  assert.equal(result.defaultBranch, 'main');
  assert.deepEqual(result.branches, []);
  assert.equal(result.branchesTruncated, false);
  assert.equal(result.pullRequests.length, 1);
  assert.equal(result.pullRequestsTruncated, false);
  assert.deepEqual(result.warnings, ['branches unavailable: status 403']);
});

test('routeAction get-context fails when the repository cannot be read', async () => {
  const responses = [{
    ok: false,
    status: 404,
    statusText: 'Not Found',
    json: async () => ({ error: { message: 'Repository not found' } }),
    text: async () => JSON.stringify({ error: { message: 'Repository not found' } }),
    headers: {}
  }];
  const { client, calls } = createRecordingClient(() => responses.shift());

  const result = await routeAction('get-context', { workspace: 'ws', repo: 'missing' }, client);

  assert.deepEqual(result, {
    ok: false,
    error: 'Failed to read repository context (status 404): Repository not found'
  });
  // No branch or pull request request is made after the metadata failure.
  assert.equal(calls.length, 1);
});

test('handler returns 401 for an unsigned get-context request', async () => {
  const body = JSON.stringify({ action: 'get-context', workspace: 'ws', repo: 'repo' });
  const res = await handler({
    method: 'POST',
    path: '/landfall-bb-bridge',
    headers: {},
    queryParameters: {},
    body
  });
  assert.equal(res.statusCode, 401);
  assert.deepEqual(JSON.parse(res.body), { ok: false, error: 'Unauthorized' });
});
