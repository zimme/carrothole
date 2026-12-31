import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';

const rawSource = await readFile(new URL('../../src/deploy/deployer.js', import.meta.url), 'utf8');
const testableSource = rawSource.replace(
  'import * as BunnySDK from "@bunny.net/edgescript-sdk";',
  'const BunnySDK = undefined;',
);
const {
  handleRequest,
  validateManifest,
  verifySignature,
  isVersionTag,
  SeenDeliveries,
  fetchManifest,
  resolveCommitSha,
  SubrequestBudget,
  SubrequestBudgetExhaustedError,
  PayloadTooLargeError,
  redactSecrets,
} = await import(
  'data:text/javascript;base64,' + Buffer.from(testableSource).toString('base64')
);

const SECRET = 'test-webhook-secret-1234567890';
const DIGEST = 'sha256:' + 'a'.repeat(64);
const OWNER_KEY = 'b'.repeat(64);
const COMMIT_SHA = 'c'.repeat(40);
let deliveryCounter = 0;

function nextDeliveryId() {
  deliveryCounter += 1;
  return `11111111-2222-4333-8444-${String(deliveryCounter).padStart(12, '0')}`;
}

function sign(body, secret = SECRET) {
  return 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
}

function baseEnv(overrides = {}) {
  return {
    CARROTHOLE_REPO: 'zimme/example-deploy',
    CARROTHOLE_APP_ID: 'app-1',
    CARROTHOLE_MGMT_PZ_ID: '10',
    CARROTHOLE_APP_PZ_ID: '11',
    CARROTHOLE_DNS_ZONE_ID: '20',
    BUNNY_API_KEY: 'bnyscpd' + '_test_key_never_leaked',
    GITHUB_WEBHOOK_SECRET: SECRET,
    GITHUB_READ_TOKEN: 'github_pat' + '_test_never_leaked',
    ...overrides,
  };
}

function validManifest(overrides = {}) {
  return {
    domain: 'example.com',
    region: 'SE',
    channel: 'rc',
    version: '1.0.0-rc.33',
    image_digest: DIGEST,
    owner_public_key: OWNER_KEY,
    application_hostnames: ['api.example.com'],
    manage_dns: true,
    ...overrides,
  };
}

test('healthz returns ok without auth', async () => {
  const res = await handleRequest(new Request('https://deployer.b-cdn.net/healthz'), baseEnv());
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
});

test('webhook rejects missing or invalid HMAC signature', async () => {
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': 'sha256=deadbeef',
      },
      body,
    }),
    baseEnv(),
  );
  assert.equal(res.status, 401);
});

test('webhook ignores non-matching tags and rejects wrong repo', async () => {
  const wrongRepo = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'evil/repo' },
  });
  const res1 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(wrongRepo),
      },
      body: wrongRepo,
    }),
    baseEnv(),
  );
  assert.equal(res1.status, 403);

  for (const payload of [
    { ref: 'refs/heads/main', after: COMMIT_SHA, repository: { full_name: 'zimme/example-deploy' } },
    { ref: 'refs/tags/wip', after: COMMIT_SHA, repository: { full_name: 'zimme/example-deploy' } },
    { ref: 'refs/tags/backup-old', after: COMMIT_SHA, repository: { full_name: 'zimme/example-deploy' } },
    { ref: 'refs/tags/2026.12.26', deleted: true, repository: { full_name: 'zimme/example-deploy' } },
  ]) {
    const body = JSON.stringify(payload);
    const res = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', {
        method: 'POST',
        headers: {
          'x-github-event': 'push',
          'x-github-delivery': nextDeliveryId(),
          'x-hub-signature-256': sign(body),
        },
        body,
      }),
      baseEnv(),
    );
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true, ignored: true });
  }

  // Optional custom prefix still filters strictly when configured.
  for (const ref of ['refs/tags/2026.12.1', 'refs/tags/prod-1.0.0', 'refs/tags/prod-2026.12.31.1']) {
    const customIgnored = JSON.stringify({
      ref,
      after: COMMIT_SHA,
      repository: { full_name: 'zimme/example-deploy' },
    });
    const res3 = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', {
        method: 'POST',
        headers: {
          'x-github-event': 'push',
          'x-github-delivery': nextDeliveryId(),
          'x-hub-signature-256': sign(customIgnored),
        },
        body: customIgnored,
      }),
      baseEnv({ CARROTHOLE_TAG_PREFIX: 'prod-' }),
    );
    assert.equal(res3.status, 200);
    assert.deepEqual(await res3.json(), { ok: true, ignored: true });
  }

  for (const tag of ['2026.01.1', '2026.12.1', '2026.12.26', '2026.12.42']) {
    assert.equal(isVersionTag(tag), true, tag);
  }
  for (const tag of ['wip', 'backup-old', 'deploy-2026-12-26', '1.0.0', 'v1.2.3-rc.1', '1.0.0+1', 'v2026.12.1', '2026.1.1', '2026.12.0', '2026.12.27.1', '2026-12-26.1', '2026.13.1']) {
    assert.equal(isVersionTag(tag), false, tag);
  }
});

test('webhook fetches manifest at exact commit SHA and reconciles Bunny without leaking secrets', async () => {
  const calls = [];
  const manifest = validManifest();
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json')) {
      assert.ok(url.endsWith(`ref=${COMMIT_SHA}`));
      assert.equal(init.headers.Authorization, 'Bearer ' + 'github_pat' + '_test_never_leaked');
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.ok(!text.includes('bnyscpd_'));
  assert.ok(!text.includes('github_pat_'));
  assert.ok(!text.includes(SECRET));
  const json = JSON.parse(text);
  assert.equal(json.ok, true);
  assert.equal(json.tag, '2026.12.26');
  assert.equal(json.commitSha, COMMIT_SHA);
  assert.equal(json.version, '1.0.0-rc.33');
  const mgmtPolicy = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/10' && c.method === 'POST');
  const appPolicy = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/11' && c.method === 'POST');
  assert.equal(mgmtPolicy.body.EnableWebSockets, true);
  assert.equal(appPolicy.body.EnableWebSockets, false);
  assert.equal(mgmtPolicy.body.EnableTLS1, false);
  assert.equal(mgmtPolicy.body.EnableSmartCache, false);
  const mgmtCert = calls.find((c) => c.url.includes('/pullzone/loadFreeCertificate?hostname=carrothole.example.com'));
  const mgmtForceSsl = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/10/setForceSSL' && c.method === 'POST');
  assert.ok(mgmtCert);
  assert.deepEqual(mgmtForceSsl?.body, { Hostname: 'carrothole.example.com', ForceSSL: true });
  assert.ok(json.actions.includes('issued tls and enabled ForceSSL for carrothole.example.com'));
});

test('webhook does not enable ForceSSL when loadFreeCertificate fails', async () => {
  const calls = [];
  const manifest = validManifest();
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET' });
    if (url.startsWith('https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    if (url.startsWith('https://api.bunny.net/pullzone/loadFreeCertificate')) {
      return new Response('pending', { status: 400 });
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.ok, true);
  assert.ok(json.actions.includes('tls pending carrothole.example.com (HTTP 400)'));
  assert.ok(!calls.some((c) => c.url.endsWith('/setForceSSL')));
});

test('validateManifest enforces invariants including websocket_hosts', () => {
  assert.equal(validateManifest(validManifest()).management_hostname, 'carrothole.example.com');
  assert.deepEqual(
    validateManifest(validManifest({ websocket_hosts: ['api.example.com'] })).websocket_hosts,
    ['api.example.com'],
  );
  assert.throws(() => validateManifest(validManifest({ channel: 'stable', version: '1.0.0-rc.1' })));
  assert.throws(() => validateManifest(validManifest({ application_hostnames: ['carrothole.example.com'] })));
  assert.throws(() => validateManifest(validManifest({ websocket_hosts: ['ws.example.com'] })));
  assert.throws(() => validateManifest(validManifest({ websocket_hosts: ['carrothole.example.com'] })));
  assert.throws(() =>
    validateManifest(validManifest({ websocket_hosts: ['api.example.com', 'api.example.com'] })),
  );
  const tooMany = Array.from({ length: 129 }, (_, i) => `h${i}.example.com`);
  assert.throws(() =>
    validateManifest(validManifest({ application_hostnames: tooMany, websocket_hosts: tooMany })),
  );
  assert.throws(() => validateManifest(validManifest({ unknown: true })));
  assert.equal(validateManifest(validManifest()).forward_client_ip, true);
  assert.equal(validateManifest(validManifest({ forward_client_ip: false })).forward_client_ip, false);
  assert.throws(() => validateManifest(validManifest({ forward_client_ip: 'yes' })));
});

test('reconcile configures CARROTHOLE_WEBSOCKET_HOSTS and EnableWebSockets on application Pull Zone', async () => {
  const calls = [];
  const manifest = validManifest({ websocket_hosts: ['api.example.com'] });
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);
  const mcPut = calls.find((c) => c.url === 'https://api.bunny.net/mc/apps/app-1' && c.method === 'PUT');
  const envVars = mcPut.body.containerTemplates[0].environmentVariables;
  assert.deepEqual(
    envVars.find((e) => e.name === 'CARROTHOLE_WEBSOCKET_HOSTS'),
    { name: 'CARROTHOLE_WEBSOCKET_HOSTS', value: 'api.example.com' },
  );
  assert.deepEqual(
    envVars.find((e) => e.name === 'CARROTHOLE_FORWARD_CLIENT_IP'),
    { name: 'CARROTHOLE_FORWARD_CLIENT_IP', value: 'true' },
  );
  assert.deepEqual(
    envVars.find((e) => e.name === 'CARROTHOLE_TRUSTED_HTTP_ZONE'),
    { name: 'CARROTHOLE_TRUSTED_HTTP_ZONE', value: 'example.com' },
  );
  const appPolicy = calls.find((c) => c.url === 'https://api.bunny.net/pullzone/11' && c.method === 'POST');
  assert.equal(appPolicy.body.EnableWebSockets, true);
});

test('immutable SHA validation and release tag commit resolution work', async () => {
  await assert.rejects(() => fetchManifest(fetch, 'zimme/example-deploy', '2026.12.26', ''));
  await assert.rejects(() => fetchManifest(fetch, 'zimme/example-deploy', '0'.repeat(40), ''));
  await assert.rejects(() => fetchManifest(fetch, 'invalid-repo', COMMIT_SHA, ''));

  for (const badAfter of [undefined, '2026.12.26', '0'.repeat(40), 'not-hex']) {
    const body = JSON.stringify({
      ref: 'refs/tags/2026.12.26',
      after: badAfter,
      repository: { full_name: 'zimme/example-deploy' },
    });
    let fetched = false;
    const res = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', {
        method: 'POST',
        headers: {
          'x-github-event': 'push',
          'x-github-delivery': nextDeliveryId(),
          'x-hub-signature-256': sign(body),
        },
        body,
      }),
      baseEnv(),
      async () => {
        fetched = true;
        return new Response('{}', { status: 200 });
      },
    );
    assert.equal(res.status, 400);
    assert.equal(fetched, false);
  }

  // Release event with annotated tag resolves git/ref/tags -> git/tags -> commit SHA.
  const tagObjectSha = 'd'.repeat(40);
  const resolvedCommitSha = 'e'.repeat(40);
  const manifest = validManifest();
  const seenUrls = [];
  const fakeFetch = async (url, init = {}) => {
    seenUrls.push(url);
    if (url === 'https://api.github.com/repos/zimme/example-deploy/git/ref/tags/2026.12.1') {
      return new Response(JSON.stringify({ object: { type: 'tag', sha: tagObjectSha } }), { status: 200 });
    }
    if (url === `https://api.github.com/repos/zimme/example-deploy/git/tags/${tagObjectSha}`) {
      return new Response(JSON.stringify({ object: { type: 'commit', sha: resolvedCommitSha } }), { status: 200 });
    }
    if (url === `https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json?ref=${resolvedCommitSha}`) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };
  const relBody = JSON.stringify({
    action: 'published',
    release: { tag_name: '2026.12.1', target_commitish: 'main' },
    repository: { full_name: 'zimme/example-deploy' },
  });
  const relRes = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'release',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(relBody),
      },
      body: relBody,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(relRes.status, 200);
  const relJson = await relRes.json();
  assert.equal(relJson.commitSha, resolvedCommitSha);
  assert.ok(seenUrls.some((u) => u.endsWith(`contents/carrothole.json?ref=${resolvedCommitSha}`)));
});

test('webhook anti-replay validates UUID, checks HMAC before recording, and returns 409 on replay', async () => {
  let now = 1_000_000;
  const seen = new SeenDeliveries({ maxEntries: 2, ttlMs: 1000, now: () => now });
  const manifest = validManifest();
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const fakeFetch = async (url, init = {}) => {
    if (url.startsWith('https://api.github.com/')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  for (const badId of [null, 'not-a-uuid', '11111111-2222-4333-8444-zzzzzzzzzzzz']) {
    const headers = { 'x-github-event': 'push', 'x-hub-signature-256': sign(body) };
    if (badId !== null) headers['x-github-delivery'] = badId;
    const res = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', { method: 'POST', headers, body }),
      baseEnv(),
      fakeFetch,
      seen,
    );
    assert.equal(res.status, 400);
  }

  // Unauthenticated traffic must not pollute or evict SeenDeliveries.
  const deliveryA = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  const badSigRes = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': deliveryA,
        'x-hub-signature-256': 'sha256=deadbeef',
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
    seen,
  );
  assert.equal(badSigRes.status, 401);
  assert.equal(seen.entries.size, 0);

  // First authenticated delivery succeeds.
  const okRes = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': deliveryA,
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
    seen,
  );
  assert.equal(okRes.status, 200);

  // Duplicate authenticated delivery returns 409 without fetching GitHub/Bunny.
  let calledOnReplay = false;
  const replayRes = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': deliveryA.toUpperCase(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async () => {
      calledOnReplay = true;
      return new Response('{}', { status: 200 });
    },
    seen,
  );
  assert.equal(replayRes.status, 409);
  assert.equal(calledOnReplay, false);

  // Bounded capacity + TTL expiry.
  const deliveryB = 'bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  const deliveryC = 'cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  assert.equal(seen.record(deliveryB), true);
  assert.equal(seen.record(deliveryC), true);
  assert.equal(seen.entries.size, 2);
  assert.equal(seen.entries.has(deliveryA), false);
  now += 1500;
  assert.equal(seen.record(deliveryB), true);
});

test('reconcile prunes removed application_hostnames and orphaned managed CNAMEs safely', async () => {
  const calls = [];
  const manifest = validManifest({ application_hostnames: ['api.example.com'] });
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({
          Id: 10,
          Hostnames: [
            { Value: 'mgmt.b-cdn.net', IsSystemHostname: true },
            { Value: 'carrothole.example.com', IsSystemHostname: false, HasCertificate: true, ForceSSL: true },
          ],
        }),
        { status: 200 },
      );
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({
          Id: 11,
          Hostnames: [
            { Value: 'app.b-cdn.net', IsSystemHostname: true },
            { Value: 'managed.b-cdn.net', IsManagedHostname: true },
            { Value: 'api.example.com', HasCertificate: true, ForceSSL: true },
            { Value: 'old.example.com', HasCertificate: true, ForceSSL: true },
            { Value: 'dyn.example.com', HasCertificate: true, ForceSSL: true },
          ],
        }),
        { status: 200 },
      );
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(
        JSON.stringify({
          Id: 20,
          Records: [
            { Id: 1, Name: 'carrothole', Type: 2, Value: 'mgmt.b-cdn.net', Comment: 'carrothole-managed' },
            { Id: 2, Name: 'api', Type: 2, Value: 'app.b-cdn.net', Comment: 'carrothole-managed' },
            { Id: 3, Name: 'old', Type: 2, Value: 'app.b-cdn.net', Comment: 'carrothole-managed' },
            { Id: 4, Name: 'dyn', Type: 2, Value: 'app.b-cdn.net', Comment: 'carrothole:v1:route123' },
            { Id: 5, Name: 'manual', Type: 2, Value: 'other.example.net' },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);

  const remCertIdx = calls.findIndex(
    (c) => c.method === 'DELETE' && c.url === 'https://api.bunny.net/pullzone/11/removeCertificate',
  );
  const remHostIdx = calls.findIndex(
    (c) => c.method === 'DELETE' && c.url === 'https://api.bunny.net/pullzone/11/removeHostname',
  );
  assert.ok(remCertIdx >= 0 && remHostIdx > remCertIdx);
  assert.deepEqual(calls[remCertIdx].body, { Hostname: 'old.example.com' });
  assert.deepEqual(calls[remHostIdx].body, { Hostname: 'old.example.com' });
  assert.ok(!calls.some((c) => c.method === 'DELETE' && c.body?.Hostname === 'dyn.example.com'));
  assert.ok(!calls.some((c) => c.method === 'DELETE' && c.body?.Hostname === 'managed.b-cdn.net'));
  assert.ok(!calls.some((c) => c.method === 'DELETE' && c.body?.Hostname === 'app.b-cdn.net'));

  const dnsDeletes = calls.filter((c) => c.method === 'DELETE' && c.url.includes('/dnszone/20/records/'));
  assert.deepEqual(
    dnsDeletes.map((c) => c.url).sort(),
    [
      'https://api.bunny.net/dnszone/20/records/1',
      'https://api.bunny.net/dnszone/20/records/2',
      'https://api.bunny.net/dnszone/20/records/3',
    ],
  );
  const dnsCreates = calls.filter((c) => c.method === 'PUT' && c.url === 'https://api.bunny.net/dnszone/20/records');
  assert.equal(dnsCreates.length, 2);
  assert.equal(dnsCreates[0].body.Type, 7);
  assert.equal(dnsCreates[0].body.PullZoneId, 10);
  assert.equal(dnsCreates[0].body.LinkName, '10');
  assert.equal(dnsCreates[1].body.Type, 7);
  assert.equal(dnsCreates[1].body.PullZoneId, 11);
  assert.equal(dnsCreates[1].body.LinkName, '11');
});

test('reconcile creates apex PZ records and is idempotent via LinkName', async () => {
  const calls = [];
  const manifest = validManifest({ application_hostnames: ['example.com', 'api.example.com'] });
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json?ref=')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({
          Id: 10,
          Name: 'mgmt-pz',
          Hostnames: [
            { Value: 'mgmt.b-cdn.net', IsSystemHostname: true },
            { Value: 'carrothole.example.com', HasCertificate: true, ForceSSL: true },
          ],
        }),
        { status: 200 },
      );
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({
          Id: 11,
          Name: 'app-pz',
          Hostnames: [
            { Value: 'app.b-cdn.net', IsSystemHostname: true },
            { Value: 'example.com', HasCertificate: true, ForceSSL: true },
            { Value: 'api.example.com', HasCertificate: true, ForceSSL: true },
          ],
        }),
        { status: 200 },
      );
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(
        JSON.stringify({
          Id: 20,
          Records: [
            { Id: 1, Name: 'carrothole', Type: 7, Value: 'mgmt-pz', LinkName: '10', PullZoneId: null, Comment: 'carrothole-managed' },
            { Id: 2, Name: '', Type: 7, Value: 'app-pz', LinkName: '11', PullZoneId: null, Comment: 'carrothole-managed' },
            { Id: 3, Name: 'old-pz', Type: 7, Value: 'app-pz', LinkName: '11', PullZoneId: null, Comment: 'carrothole-managed' },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response('{}', { status: 200 });
  };

  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.30',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res.status, 200);
  const created = calls.filter((c) => c.method === 'PUT' && c.url === 'https://api.bunny.net/dnszone/20/records');
  assert.deepEqual(created.map((c) => ({ Name: c.body.Name, Type: c.body.Type, PullZoneId: c.body.PullZoneId, LinkName: c.body.LinkName, Value: c.body.Value })), [
    { Name: 'api', Type: 7, PullZoneId: 11, LinkName: '11', Value: 'app-pz' },
  ]);
  const deleted = calls.filter((c) => c.method === 'DELETE' && c.url.includes('/dnszone/20/records/'));
  assert.deepEqual(deleted.map((c) => c.url), ['https://api.bunny.net/dnszone/20/records/3']);
});

test('reconcile skips Pull Zone pruning in integrated mode without DNS zone and protects worker zone', async () => {
  const integratedCalls = [];
  const integratedManifest = validManifest({ provisioning: { mode: 'integrated' } });
  const integratedFetch = async (url, init = {}) => {
    integratedCalls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/')) {
      return new Response(JSON.stringify(integratedManifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }),
        { status: 200 },
      );
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({
          Id: 11,
          Hostnames: [
            { Value: 'app.b-cdn.net', IsSystemHostname: true },
            { Value: 'dyn.example.com', HasCertificate: true },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response('{}', { status: 200 });
  };
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res1 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv({ CARROTHOLE_DNS_ZONE_ID: '' }),
    integratedFetch,
  );
  assert.equal(res1.status, 200);
  assert.ok(!integratedCalls.some((c) => c.method === 'DELETE'));

  const workerCalls = [];
  const workerManifest = validManifest({
    manage_dns: false,
    provisioning: {
      mode: 'worker',
      worker_dns_zone_domain: 'apps.example.com',
      provision_public_key: 'f'.repeat(64),
    },
  });
  const workerFetch = async (url, init = {}) => {
    workerCalls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith('https://api.github.com/')) {
      return new Response(JSON.stringify(workerManifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }),
        { status: 200 },
      );
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(
        JSON.stringify({
          Id: 11,
          Hostnames: [
            { Value: 'app.b-cdn.net', IsSystemHostname: true },
            { Value: 'r1.apps.example.com', HasCertificate: true },
            { Value: 'stale.example.com', HasCertificate: false },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response('{}', { status: 200 });
  };
  const res2 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv({ CARROTHOLE_DNS_ZONE_ID: '' }),
    workerFetch,
  );
  assert.equal(res2.status, 200);
  const removed = workerCalls.filter((c) => c.method === 'DELETE');
  assert.equal(removed.length, 1);
  assert.deepEqual(removed[0].body, { Hostname: 'stale.example.com' });
});

test('SeenDeliveries is isolate-local and tag-based rollback reconciles idempotently', async () => {
  const shaNew = '1'.repeat(40);
  const shaOld = '2'.repeat(40);
  const digestNew = 'sha256:' + '1'.repeat(64);
  const digestOld = 'sha256:' + '2'.repeat(64);
  const manifestNew = validManifest({ version: '1.0.0-rc.33', image_digest: digestNew });
  const manifestOld = validManifest({ version: '1.0.0-rc.32', image_digest: digestOld });
  const deployedImages = [];

  const fakeFetch = async (url, init = {}) => {
    if (url.endsWith(`ref=${shaNew}`)) {
      return new Response(JSON.stringify(manifestNew), { status: 200 });
    }
    if (url.endsWith(`ref=${shaOld}`)) {
      return new Response(JSON.stringify(manifestOld), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && init.method === 'PUT') {
      const body = JSON.parse(init.body);
      const img = body.containerTemplates[0];
      deployedImages.push(`${img.imageName}:${img.imageTag}@${img.imageDigest}`);
      return new Response('{}', { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  const isolateA = new SeenDeliveries();
  const isolateB = new SeenDeliveries();
  const sharedDeliveryId = nextDeliveryId();

  const newBody = JSON.stringify({
    ref: 'refs/tags/2026.12.27',
    after: shaNew,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const resNew = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': sharedDeliveryId,
        'x-hub-signature-256': sign(newBody),
      },
      body: newBody,
    }),
    baseEnv(),
    fakeFetch,
    isolateA,
  );
  assert.equal(resNew.status, 200);
  assert.equal((await resNew.json()).version, '1.0.0-rc.33');

  // Same isolate rejects replay of sharedDeliveryId with 409.
  const replaySameIsolate = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': sharedDeliveryId,
        'x-hub-signature-256': sign(newBody),
      },
      body: newBody,
    }),
    baseEnv(),
    fakeFetch,
    isolateA,
  );
  assert.equal(replaySameIsolate.status, 409);

  // Separate isolate has independent isolate-local SeenDeliveries and reconciles idempotently.
  const separateIsolate = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': sharedDeliveryId,
        'x-hub-signature-256': sign(newBody),
      },
      body: newBody,
    }),
    baseEnv(),
    fakeFetch,
    isolateB,
  );
  assert.equal(separateIsolate.status, 200);

  // Older rollback tag with a fresh delivery ID is accepted and converges back to 1.0.0-rc.32.
  const rollbackBody = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: shaOld,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const resRollback = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(rollbackBody),
      },
      body: rollbackBody,
    }),
    baseEnv(),
    fakeFetch,
    isolateA,
  );
  assert.equal(resRollback.status, 200);
  const rollbackJson = await resRollback.json();
  assert.equal(rollbackJson.version, '1.0.0-rc.32');
  assert.equal(rollbackJson.commitSha, shaOld);
  assert.deepEqual(deployedImages, [
    `carrothole-host:1.0.0-rc.33@${digestNew}`,
    `carrothole-host:1.0.0-rc.33@${digestNew}`,
    `carrothole-host:1.0.0-rc.32@${digestOld}`,
  ]);
});

test('outbound fetch calls set redirect: error and loadFreeCertificate uses 4s timeout', async () => {
  const manifest = validManifest();
  const calls = [];
  const timeoutArgs = [];
  const origTimeout = AbortSignal.timeout;
  AbortSignal.timeout = (ms) => {
    timeoutArgs.push(ms);
    return origTimeout.call(AbortSignal, ms);
  };

  try {
    const tagObjectSha = 'd'.repeat(40);
    const resolvedCommitSha = 'e'.repeat(40);
    const fakeFetch = async (url, init = {}) => {
      calls.push({ url, method: init.method ?? 'GET', redirect: init.redirect, signal: init.signal });
      if (url === 'https://api.github.com/repos/zimme/example-deploy/git/ref/tags/2026.12.1') {
        return new Response(JSON.stringify({ object: { type: 'tag', sha: tagObjectSha } }), { status: 200 });
      }
      if (url === `https://api.github.com/repos/zimme/example-deploy/git/tags/${tagObjectSha}`) {
        return new Response(JSON.stringify({ object: { type: 'commit', sha: resolvedCommitSha } }), { status: 200 });
      }
      if (url === `https://api.github.com/repos/zimme/example-deploy/contents/carrothole.json?ref=${resolvedCommitSha}`) {
        return new Response(JSON.stringify(manifest), { status: 200 });
      }
      if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/dnszone/20') {
        return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
      }
      return new Response('{}', { status: 200 });
    };

    const body = JSON.stringify({
      action: 'published',
      release: { tag_name: '2026.12.1', target_commitish: 'main' },
      repository: { full_name: 'zimme/example-deploy' },
    });
    const res = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', {
        method: 'POST',
        headers: {
          'x-github-event': 'release',
          'x-github-delivery': nextDeliveryId(),
          'x-hub-signature-256': sign(body),
        },
        body,
      }),
      baseEnv(),
      fakeFetch,
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.match(res.headers.get('content-type') ?? '', /^application\/json/i);
    assert.ok(calls.length >= 10);
    for (const call of calls) {
      assert.equal(call.redirect, 'error', `expected redirect: error for ${call.url}`);
      assert.ok(call.signal instanceof AbortSignal, `expected AbortSignal for ${call.url}`);
    }
    assert.ok(timeoutArgs.includes(4000), 'expected 4000ms AbortSignal.timeout for loadFreeCertificate');
  } finally {
    AbortSignal.timeout = origTimeout;
  }
});

test('bounded webhook reader rejects oversized Content-Length and chunked streams with 413 and cancels early', async () => {
  let contentLengthCanceled = false;
  let outboundCalled = false;
  const fakeFetch = async () => {
    outboundCalled = true;
    return new Response('{}', { status: 200 });
  };

  const oversizedHeaderReq = {
    url: 'https://deployer.b-cdn.net/webhook',
    method: 'POST',
    headers: new Headers({
      'x-github-event': 'push',
      'x-github-delivery': nextDeliveryId(),
      'x-hub-signature-256': 'sha256=' + '0'.repeat(64),
      'content-length': String(1024 * 1024 + 1),
    }),
    body: new ReadableStream({
      cancel() {
        contentLengthCanceled = true;
      },
    }),
  };
  const res1 = await handleRequest(oversizedHeaderReq, baseEnv(), fakeFetch);
  assert.equal(res1.status, 413);
  assert.deepEqual(await res1.json(), { ok: false, error: 'payload too large' });
  assert.equal(contentLengthCanceled, true);
  assert.equal(outboundCalled, false);

  let streamCanceled = false;
  let chunksDelivered = 0;
  const oversizedStream = new ReadableStream({
    pull(controller) {
      chunksDelivered += 1;
      controller.enqueue(new Uint8Array(256 * 1024));
    },
    cancel() {
      streamCanceled = true;
    },
  });
  const res2 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': 'sha256=' + '0'.repeat(64),
      },
      body: oversizedStream,
      duplex: 'half',
    }),
    baseEnv(),
    fakeFetch,
  );
  assert.equal(res2.status, 413);
  assert.deepEqual(await res2.json(), { ok: false, error: 'payload too large' });
  assert.equal(streamCanceled, true);
  assert.equal(chunksDelivered, 5);
  assert.equal(outboundCalled, false);
});

test('early 404 and 400 invalid deliveryId cancel request.body and non-object JSON returns 400', async () => {
  let canceled404 = false;
  const res404 = await handleRequest(
    new Request('https://deployer.b-cdn.net/other', {
      method: 'POST',
      body: new ReadableStream({
        cancel() {
          canceled404 = true;
        },
      }),
      duplex: 'half',
    }),
    baseEnv(),
  );
  assert.equal(res404.status, 404);
  assert.equal(canceled404, true);

  let canceled400 = false;
  const res400 = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: { 'x-github-delivery': 'not-a-uuid' },
      body: new ReadableStream({
        cancel() {
          canceled400 = true;
        },
      }),
      duplex: 'half',
    }),
    baseEnv(),
  );
  assert.equal(res400.status, 400);
  assert.equal(canceled400, true);

  for (const rawJson of ['[]', 'null', '"string"', '123']) {
    const res = await handleRequest(
      new Request('https://deployer.b-cdn.net/webhook', {
        method: 'POST',
        headers: {
          'x-github-event': 'push',
          'x-github-delivery': nextDeliveryId(),
          'x-hub-signature-256': sign(rawJson),
        },
        body: rawJson,
      }),
      baseEnv(),
    );
    assert.equal(res.status, 400);
    assert.deepEqual(await res.json(), { ok: false, error: 'invalid json' });
  }
});

test('outbound responses enforce byte bounds and cancel streams on errors, 204, and loadFreeCertificate', async () => {
  // Oversized GitHub manifest cancels stream and fails.
  let manifestCanceled = false;
  const oversizedManifestFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    body: new ReadableStream({
      pull(controller) {
        controller.enqueue(new Uint8Array(64 * 1024));
      },
      cancel() {
        manifestCanceled = true;
      },
    }),
  });
  await assert.rejects(
    () => fetchManifest(oversizedManifestFetch, 'zimme/example-deploy', COMMIT_SHA, ''),
    (err) => err instanceof PayloadTooLargeError,
  );
  assert.equal(manifestCanceled, true);

  // Non-2xx GitHub response cancels body.
  let ghErrCanceled = false;
  const ghErrFetch = async () => ({
    ok: false,
    status: 404,
    headers: new Headers(),
    body: {
      cancel: async () => {
        ghErrCanceled = true;
      },
    },
  });
  await assert.rejects(() => fetchManifest(ghErrFetch, 'zimme/example-deploy', COMMIT_SHA, ''));
  assert.equal(ghErrCanceled, true);

  // Oversized Bunny API response cancels stream and returns 500.
  let bunnyOversizedCanceled = false;
  const manifest = validManifest();
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const resOversizedBunny = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async (url) => {
      if (url.startsWith('https://api.github.com/')) {
        return new Response(JSON.stringify(manifest), { status: 200 });
      }
      if (url === 'https://api.bunny.net/mc/apps/app-1') {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-length': String(1024 * 1024 + 10) }),
          body: {
            cancel: async () => {
              bunnyOversizedCanceled = true;
            },
          },
        };
      }
      return new Response('{}', { status: 200 });
    },
  );
  assert.equal(resOversizedBunny.status, 500);
  assert.equal(bunnyOversizedCanceled, true);

  // Non-2xx Bunny API, 204 Bunny API, and both 200 and 400 loadFreeCertificate cancel response bodies.
  const canceledUrls = [];
  const trackCancel = (url, status) => ({
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(),
    body: new ReadableStream({
      cancel() {
        canceledUrls.push(`${status}:${url}`);
      },
    }),
  });

  const resCertCancel = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async (url, init = {}) => {
      if (url.startsWith('https://api.github.com/')) {
        return new Response(JSON.stringify(manifest), { status: 200 });
      }
      if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/mc/apps/app-1' && init.method === 'PUT') {
        return trackCancel(url, 204);
      }
      if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/dnszone/20') {
        return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
      }
      if (url.includes('loadFreeCertificate?hostname=carrothole.example.com')) {
        return trackCancel(url, 200);
      }
      if (url.includes('loadFreeCertificate?hostname=api.example.com')) {
        return trackCancel(url, 400);
      }
      return new Response('{}', { status: 200 });
    },
  );
  assert.equal(resCertCancel.status, 200);
  assert.ok(canceledUrls.includes('204:https://api.bunny.net/mc/apps/app-1'));
  assert.ok(canceledUrls.some((entry) => entry.startsWith('200:') && entry.includes('carrothole.example.com')));
  assert.ok(canceledUrls.some((entry) => entry.startsWith('400:') && entry.includes('api.example.com')));

  let bunnyErrCanceled = false;
  const resBunnyErr = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async (url) => {
      if (url.startsWith('https://api.github.com/')) {
        return new Response(JSON.stringify(manifest), { status: 200 });
      }
      return {
        ok: false,
        status: 502,
        headers: new Headers(),
        body: {
          cancel: async () => {
            bunnyErrCanceled = true;
          },
        },
      };
    },
  );
  assert.equal(resBunnyErr.status, 500);
  assert.equal(bunnyErrCanceled, true);
});

test('SubrequestBudget tracks calls, returns 503 on exhaustion, and propagates past loadFreeCertificate', async () => {
  const unitBudget = new SubrequestBudget(2);
  assert.equal(unitBudget.used, 0);
  assert.equal(unitBudget.remaining, 2);
  unitBudget.consume();
  unitBudget.consume();
  assert.equal(unitBudget.used, 2);
  assert.equal(unitBudget.remaining, 0);
  assert.throws(() => unitBudget.consume(), (err) => err instanceof SubrequestBudgetExhaustedError);
  assert.throws(() => new SubrequestBudget(0));

  const manifest = validManifest();
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const happyFetch = async (url, init = {}) => {
    if (url.startsWith('https://api.github.com/')) {
      return new Response(JSON.stringify(manifest), { status: 200 });
    }
    if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
    }
    if (url === 'https://api.bunny.net/dnszone/20') {
      return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  // Full reconcile uses 16 subrequests here; budget of 10 exhausts right on the 11th call
  // (loadFreeCertificate) and must return 503 instead of being swallowed as tls pending.
  const tightBudget = new SubrequestBudget(10);
  let loadCertReached = false;
  const resExhausted = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async (url, init = {}) => {
      if (url.includes('loadFreeCertificate')) {
        loadCertReached = true;
      }
      return happyFetch(url, init);
    },
    new SeenDeliveries(),
    tightBudget,
  );
  assert.equal(resExhausted.status, 503);
  assert.equal(loadCertReached, false);

  // Full default 50-subrequest budget succeeds and records exact subrequest count.
  const fullBudget = new SubrequestBudget();
  const resOk = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    happyFetch,
    new SeenDeliveries(),
    fullBudget,
  );
  assert.equal(resOk.status, 200);
  assert.equal(fullBudget.used, 16);
  assert.equal(fullBudget.remaining, 34);
});

test('setForceSSL errors propagate after loadFreeCertificate succeeds', async () => {
  const manifest = validManifest();
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async (url, init = {}) => {
      if (url.startsWith('https://api.github.com/')) {
        return new Response(JSON.stringify(manifest), { status: 200 });
      }
      if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/dnszone/20') {
        return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
      }
      if (url.endsWith('/setForceSSL')) {
        return new Response('boom', { status: 500 });
      }
      return new Response('{}', { status: 200 });
    },
  );
  assert.equal(res.status, 500);
  const json = await res.json();
  assert.match(json.error, /setForceSSL failed \(HTTP 500\)/);
});

test('redactSecrets scrubs token prefixes and env secrets from error responses', async () => {
  const sampleBny = 'bnyscpd' + '_AbCdEfGh123456';
  const samplePat = 'github_pat' + '_12345678_secret';
  const sampleGhp = 'ghp' + '_1234567890abcdef';
  const sampleGho = 'gho' + '_1234567890abcdef';
  const sampleGhs = 'ghs' + '_1234567890abcdef';
  const sampleGhu = 'ghu' + '_1234567890abcdef';
  const sampleGhr = 'ghr' + '_1234567890abcdef';
  const rawSecret = 'custom-secret-value-xyz';

  const redacted = redactSecrets(
    `tokens ${sampleBny} ${samplePat} ${sampleGhp} ${sampleGho} ${sampleGhs} ${sampleGhu} ${sampleGhr} ${rawSecret}`,
    [rawSecret],
  );
  for (const tok of [sampleBny, samplePat, sampleGhp, sampleGho, sampleGhs, sampleGhu, sampleGhr, rawSecret]) {
    assert.ok(!redacted.includes(tok), `expected ${tok} to be redacted`);
  }
  assert.ok(redactSecrets('x'.repeat(350)).endsWith('...'));
  assert.equal(redactSecrets('x'.repeat(350)).length, 303);

  const env = baseEnv({
    BUNNY_API_KEY: 'custom-bunny-secret-key',
    GITHUB_WEBHOOK_SECRET: 'custom-webhook-secret-value',
    GITHUB_READ_TOKEN: 'custom-github-read-token',
  });
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body, env.GITHUB_WEBHOOK_SECRET),
      },
      body,
    }),
    env,
    async () => {
      throw new Error(
        `boom ${env.BUNNY_API_KEY} ${env.GITHUB_WEBHOOK_SECRET} ${env.GITHUB_READ_TOKEN} ${sampleGhp}`,
      );
    },
  );
  assert.equal(res.status, 500);
  const text = await res.text();
  for (const secret of [env.BUNNY_API_KEY, env.GITHUB_WEBHOOK_SECRET, env.GITHUB_READ_TOKEN, sampleGhp]) {
    assert.ok(!text.includes(secret), 'response leaked secret');
  }
  assert.ok(text.includes('[REDACTED]'));
});

test('reconcile enforces single-region, single-replica, and full Pull Zone policy, and resolveCommitSha validates inputs', async () => {
  const calls = [];
  const manifest = validManifest();
  const body = JSON.stringify({
    ref: 'refs/tags/2026.12.26',
    after: COMMIT_SHA,
    repository: { full_name: 'zimme/example-deploy' },
  });
  const res = await handleRequest(
    new Request('https://deployer.b-cdn.net/webhook', {
      method: 'POST',
      headers: {
        'x-github-event': 'push',
        'x-github-delivery': nextDeliveryId(),
        'x-hub-signature-256': sign(body),
      },
      body,
    }),
    baseEnv(),
    async (url, init = {}) => {
      calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null });
      if (url.startsWith('https://api.github.com/')) {
        return new Response(JSON.stringify(manifest), { status: 200 });
      }
      if (url === 'https://api.bunny.net/mc/apps/app-1' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ containerTemplates: [{ imageRegistryId: '1156' }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/10' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 10, Hostnames: [{ Value: 'mgmt.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/pullzone/11' && (!init.method || init.method === 'GET')) {
        return new Response(JSON.stringify({ Id: 11, Hostnames: [{ Value: 'app.b-cdn.net', IsSystemHostname: true }] }), { status: 200 });
      }
      if (url === 'https://api.bunny.net/dnszone/20') {
        return new Response(JSON.stringify({ Id: 20, Records: [] }), { status: 200 });
      }
      return new Response('{}', { status: 200 });
    },
  );
  assert.equal(res.status, 200);
  const mcPut = calls.find((c) => c.url === 'https://api.bunny.net/mc/apps/app-1' && c.method === 'PUT');
  assert.deepEqual(mcPut.body.autoScaling, { min: 1, max: 1 });
  assert.deepEqual(mcPut.body.regionSettings, {
    allowedRegionIds: ['SE'],
    requiredRegionIds: ['SE'],
    maxAllowedRegions: 1,
  });
  for (const pzUrl of ['https://api.bunny.net/pullzone/10', 'https://api.bunny.net/pullzone/11']) {
    const policyCall = calls.find((c) => c.url === pzUrl && c.method === 'POST');
    assert.equal(policyCall.body.AddHostHeader, true);
    assert.equal(policyCall.body.EnableTLS1, false);
    assert.equal(policyCall.body.EnableTLS1_1, false);
    assert.equal(policyCall.body.OriginRetries, 0);
    assert.equal(policyCall.body.OriginRetryConnectionTimeout, false);
    assert.equal(policyCall.body.OriginRetry5XXResponses, false);
    assert.equal(policyCall.body.OriginRetryResponseTimeout, false);
    assert.equal(policyCall.body.CacheControlMaxAgeOverride, 0);
    assert.equal(policyCall.body.CacheControlPublicMaxAgeOverride, 0);
    assert.equal(policyCall.body.EnableSmartCache, false);
    assert.equal(policyCall.body.CacheErrorResponses, false);
    assert.equal(policyCall.body.EnableCacheSlice, false);
    assert.equal(policyCall.body.IgnoreQueryStrings, false);
  }

  await assert.rejects(() =>
    resolveCommitSha('push', { after: COMMIT_SHA }, '1.0.0', 'invalid-repo', fetch, ''),
  );
  await assert.rejects(() =>
    resolveCommitSha('push', { after: '0'.repeat(40) }, '1.0.0', 'zimme/example-deploy', fetch, ''),
  );
  assert.equal(
    await resolveCommitSha('push', { after: COMMIT_SHA }, '1.0.0', 'zimme/example-deploy', fetch, ''),
    COMMIT_SHA,
  );
  assert.equal(await verifySignature('hello', 'sha256=' + 'a'.repeat(63), SECRET), false);
  assert.equal(await verifySignature('hello', 'sha256=' + 'z'.repeat(64), SECRET), false);
});
