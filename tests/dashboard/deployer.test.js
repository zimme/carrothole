import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';

const rawSource = await readFile(new URL('../../src/deploy/deployer.js', import.meta.url), 'utf8');
const testableSource = rawSource.replace(
  'import * as BunnySDK from "@bunny.net/edgescript-sdk";',
  'const BunnySDK = undefined;',
);
const { handleRequest, validateManifest, isVersionTag, SeenDeliveries, fetchManifest } = await import(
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
  const customIgnored = JSON.stringify({
    ref: 'refs/tags/1.0.0',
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

  for (const tag of ['1.0.0', 'v1.2.3-rc.1', '1.0.0+1', '2026.12.26', '2026.12.27.1', '2026-12-26.1']) {
    assert.equal(isVersionTag(tag), true, tag);
  }
  for (const tag of ['wip', 'backup-old', 'deploy-2026-12-26', '2026.13.01']) {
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
    if (url === 'https://api.github.com/repos/zimme/example-deploy/git/ref/tags/1.0.0') {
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
    release: { tag_name: '1.0.0', target_commitish: 'main' },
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
  assert.deepEqual(dnsDeletes.map((c) => c.url), ['https://api.bunny.net/dnszone/20/records/3']);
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
