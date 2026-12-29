import { parseDocument } from 'yaml';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';

const source = await readFile(new URL('../../docs/rfcs/control.openapi.yaml', import.meta.url), 'utf8');

test('management contract declares key owner operations and explicit status', () => {
  assert.match(source, /x-status: implemented/);
  for (const operation of ['approveEnrollment', 'ownerOverview', 'createEnrollmentGrant', 'revokeGrant', 'confirmRouteRequest', 'denyRouteRequest', 'stopRouteRequest', 'streamOwnerEvents', 'getOwnerMetrics', 'listOwnerActivity', 'getBootstrapStatus', 'labelOwnerPasskey']) {
    assert.match(source, new RegExp(`operationId: ${operation}\\b`));
  }
});

const document = parseDocument(source);
assert.deepEqual(document.errors, []);
const contract = document.toJS();

test('owner operations require the appropriate cookies and write protections', () => {
  assert.deepEqual(contract.paths['/api/v1/owner/sign-in/resume'].post.security,
    [{ OwnerCookie: [], ResumeCookie: [] }]);
  assert.deepEqual(contract.paths['/api/v1/owner/bootstrap-status'].get.security, []);
  for (const [path, methods] of Object.entries(contract.paths)) {
    if (!path.startsWith('/api/v1/owner/')) continue;
    const signIn = path.startsWith('/api/v1/owner/sign-in/');
    const bootstrap = ['/api/v1/owner/bootstrap-status', '/api/v1/owner/passkeys/challenges', '/api/v1/owner/passkeys/options', '/api/v1/owner/passkeys/finish'].includes(path);
    for (const [method, operation] of Object.entries(methods)) {
      if (!signIn && !bootstrap) assert.deepEqual(operation.security, [{ OwnerCookie: [] }], path);
      if (method === 'get') continue;
      const parameters = operation.parameters.map((p) => p.$ref);
      assert.ok(parameters.includes('#/components/parameters/Origin'), path);
      if (!signIn && !bootstrap) assert.ok(parameters.includes('#/components/parameters/CsrfToken'), path);
    }
  }
});

test('contract references are local and operation IDs are unique', () => {
  const ids = new Set();
  JSON.stringify(contract, (key, value) => {
    if (key === '$ref') {
      assert.ok(value.startsWith('#/'), value);
      let target = contract;
      for (const part of value.slice(2).split('/')) {
        const name = part.replaceAll('~1', '/').replaceAll('~0', '~');
        assert.ok(Object.hasOwn(target, name), value);
        target = target[name];
      }
    }
    if (key === 'operationId') {
      assert.ok(!ids.has(value), value);
      ids.add(value);
    }
    return value;
  });
  assert.ok(ids.has('approveEnrollment'));
});

test('synthetic enrollment verifies against its host and derives the agreed phrase', async () => {
  const examples = contract.components.examples;
  const enrollment = examples.EnrollmentRequest;
  const pending = examples.PendingEnrollment.value;
  const field = (text) => {
    const bytes = new TextEncoder().encode(text);
    return Buffer.concat([Buffer.from([bytes.length >> 8, bytes.length & 255]), Buffer.from(bytes)]);
  };
  const hostHex = enrollment['x-host-public-key'];
  const { devicePublicKey, label, issuedAt, signature: signatureHex } = enrollment.value;
  assert.ok(hostHex && devicePublicKey && label && signatureHex && Number.isSafeInteger(issuedAt));
  const message = Buffer.concat([
    field('carrothole/enrollment-request/v1'), Buffer.from(hostHex, 'hex'),
    Buffer.from(devicePublicKey, 'hex'), field(label),
    Buffer.from(BigInt(issuedAt).toString(16).padStart(16, '0'), 'hex'),
  ]);
  const publicKey = await crypto.subtle.importKey('raw', Buffer.from(devicePublicKey, 'hex'), 'Ed25519', false, ['verify']);
  const signature = Buffer.from(signatureHex, 'hex');
  assert.equal(await crypto.subtle.verify('Ed25519', publicKey, signature, message), true);
  message[message.length - 1] ^= 1;
  assert.equal(await crypto.subtle.verify('Ed25519', publicKey, signature, message), false);
  const phraseInput = Buffer.concat([
    field('carrothole/verification-phrase/v1'), Buffer.from(hostHex, 'hex'),
    Buffer.from(devicePublicKey, 'hex'),
  ]);
  const phraseDigest = Buffer.from(await crypto.subtle.digest('SHA-256', phraseInput));
  const { verificationPhrase: phrase, devicePublicKey: pendingDeviceKey } = pending;
  assert.equal(pendingDeviceKey, devicePublicKey);
  assert.equal(phrase, phraseDigest.subarray(0, 8).toString('hex').match(/.{4}/g).join('-'));
  assert.equal(pending.expiresAt - pending.createdAt, 900);
});

test('all dashboard API routes match control.openapi.yaml', async () => {
  const dashboardDir = new URL('../../dashboard/', import.meta.url);
  const files = (await readdir(dashboardDir)).filter((name) => name.endsWith('.js')).sort();
  assert.ok(files.length > 0, 'expected dashboard JS files');

  const routeRe = /"(\/owner\/[^"]*)"|'(\/owner\/[^']*)'|`(\/owner\/[^`]*)`/g;
  const extracted = new Set();

  for (const file of files) {
    const content = await readFile(new URL(file, dashboardDir), 'utf8');
    for (const match of content.matchAll(routeRe)) {
      const raw = match[1] ?? match[2] ?? match[3];
      const withoutQuery = raw.split('?')[0];
      const normalized = withoutQuery.replace(/\$\{[^}]+\}/g, '{param}');
      extracted.add(`/api/v1${normalized}`);
    }
  }

  assert.ok(
    extracted.size >= 26,
    `expected at least 26 extracted dashboard routes, got ${extracted.size}`,
  );

  const openApiNormalized = new Set(
    Object.keys(contract.paths).map((p) => p.replace(/\{[^}]+\}/g, '{param}')),
  );

  let checkedConfirmDeny = false;
  for (const route of extracted) {
    if (route === '/api/v1/owner/route-requests/{param}/{param}') {
      checkedConfirmDeny = true;
      assert.ok(
        openApiNormalized.has('/api/v1/owner/route-requests/{param}/confirm'),
        'missing confirm route in control.openapi.yaml',
      );
      assert.ok(
        openApiNormalized.has('/api/v1/owner/route-requests/{param}/deny'),
        'missing deny route in control.openapi.yaml',
      );
      continue;
    }
    assert.ok(
      openApiNormalized.has(route),
      `Dashboard route ${route} is not declared in docs/rfcs/control.openapi.yaml`,
    );
  }
  assert.ok(
    checkedConfirmDeny,
    'expected /api/v1/owner/route-requests/{param}/{param} dynamic route to be extracted',
  );
});
