import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { digest, enrollmentApprovalDigest } from '../../dashboard/digest.js';

const sampleRoute = {
  id: `req_${'01'.repeat(16)}`,
  enrollmentId: 'enr_00112233445566778899aabbccddeeff',
  grantId: `grt_${'03'.repeat(16)}`,
  public: { protocol: 'tcp', port: 3100 },
  destination: { scheme: 'tcp', address: '127.0.0.1', port: 22 },
  privateNetwork: false, persistent: false, lifetimeSeconds: 60,
  expiresAt: 1700000060, policyRevision: 2, status: 'awaiting', confirmBy: 1700000020,
};

const pending = {
  id: 'enr_112233445566778899aabbccddeeff00', status: 'pending',
  label: 'Server', revision: 3, createdAt: 100, verificationPhrase: '41c9-1be2-2393-71a8',
  devicePublicKey: 'ffe215ec22161521602b0ce8c332b9ae2430c7a7f3da665fef78516706682adc' + '00'.repeat(1952),
  presence: { online: false, transport: null, connectedAt: null, lastSeenAt: null },
};

function createDomHarness() {
  class MockElement {}
  const elements = new Map();
  const docListeners = new Map();
  const winListeners = new Map();

  function makeElement(tagName = 'div', namespaceURI = 'http://www.w3.org/1999/xhtml') {
    const listeners = new Map();
    const attrs = new Map();
    let elId = '';
    const el = Object.create(MockElement.prototype);
    Object.defineProperties(el, Object.getOwnPropertyDescriptors({
      value: '',
      disabled: false,
      textContent: '',
      hidden: false,
      checked: false,
      type: '',
      name: '',
      className: '',
      href: '',
      rel: '',
      target: '',
      tagName,
      namespaceURI,
      isConnected: true,
      inert: false,
      ariaBusy: 'false',
      ariaPressed: 'false',
      dataset: {},
      parentElement: null,
      open: false,
      childNodes: [],
      onsubmit: async () => {},
      get id() { return elId; },
      set id(v) {
        elId = String(v);
        if (elId) elements.set(elId, el);
      },
      get children() { return this.childNodes; },
      get lastElementChild() { return this.childNodes.at(-1) ?? null; },
      get nextElementSibling() {
        if (!this.parentElement) return null;
        const siblings = this.parentElement.childNodes;
        const idx = siblings.indexOf(this);
        return idx >= 0 && idx + 1 < siblings.length ? siblings[idx + 1] : null;
      },
      insertBefore(node, anchor) {
        node.parentElement = this;
        const idx = this.childNodes.indexOf(anchor);
        if (idx >= 0) this.childNodes.splice(idx, 0, node);
        else this.childNodes.push(node);
      },
      async toggle(open) {
        this.open = open;
        for (const cb of listeners.get('toggle') || []) await cb({ target: this });
      },
      append(...nodes) {
        for (const node of nodes) {
          if (node && typeof node === 'object') node.parentElement = this;
          this.childNodes.push(node);
        }
      },
      replaceChildren(...nodes) {
        this.childNodes = [];
        this.append(...nodes);
      },
      setAttribute(name, value) {
        const str = String(value);
        attrs.set(name, str);
        if (name === 'class') this.className = str;
        if (name === 'id') this.id = str;
      },
      getAttribute(name) {
        if (name === 'class') return this.className || attrs.get('class') || null;
        return attrs.has(name) ? attrs.get(name) : null;
      },
      removeAttribute(name) {
        attrs.delete(name);
      },
      hasAttribute(name) {
        return attrs.has(name);
      },
      matches(selector) {
        if (selector === 'input, textarea') return this.tagName === 'input' || this.tagName === 'textarea';
        if (selector === 'button[command="--copy"]') {
          return this.tagName === 'button' && this.getAttribute('command') === '--copy';
        }
        return false;
      },
      closest(selector) {
        return this.matches(selector) ? this : this.parentElement?.closest?.(selector) ?? null;
      },
      addEventListener(name, callback) {
        if (!listeners.has(name)) listeners.set(name, []);
        listeners.get(name).push(callback);
      },
      async click() {
        const ev = { defaultPrevented: false, target: this, preventDefault() { this.defaultPrevented = true; } };
        for (const cb of listeners.get('click') || []) await cb(ev);
        if (!ev.defaultPrevented) {
          for (const cb of docListeners.get('click') || []) await cb(ev);
        }
      },
      async input() {
        for (const cb of listeners.get('input') || []) await cb({ target: this });
      },
      async change() {
        for (const cb of listeners.get('change') || []) await cb({ target: this });
      },
      focus() {},
      showModal() { this.open = true; },
      close() { this.open = false; },
      reset() {
        getElementById('approval-verified').checked = false;
        getElementById('approval-identity-only').checked = false;
        getElementById('approval-host').value = '';
      },
      querySelector() { return submit; },
      reportValidity() { return true; },
      async submit() {
        const event = { preventDefault() {} };
        await this.onsubmit(event);
        for (const cb of listeners.get('submit') || []) await cb(event);
      },
    }));
    return el;
  }

  const submit = makeElement('button');
  submit.type = 'submit';
  submit.disabled = true;

  const colorSchemeMeta = makeElement('meta');
  colorSchemeMeta.content = 'light dark';
  colorSchemeMeta.setAttribute('name', 'color-scheme');
  colorSchemeMeta.setAttribute('content', 'light dark');

  const getElementById = (id) => {
    if (!elements.has(id)) {
      const el = makeElement(id === 'registration-challenge' ? 'textarea' : id.includes('form') ? 'form' : 'div');
      el.id = id;
      elements.set(id, el);
    }
    return elements.get(id);
  };

  const document = {
    hidden: false,
    readyState: 'complete',
    getElementById,
    createElement: (tag) => makeElement(tag),
    createElementNS: (ns, tag) => makeElement(tag, ns),
    querySelector(selector) {
      if (selector === 'meta[name="color-scheme"]') return colorSchemeMeta;
      return null;
    },
    addEventListener(name, callback) {
      if (!docListeners.has(name)) docListeners.set(name, []);
      docListeners.get(name).push(callback);
    },
    async dispatchEvent(name, event) {
      for (const cb of docListeners.get(name) || []) await cb(event);
    },
  };

  const storageMap = new Map();
  const localStorage = {
    getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
    setItem: (k, v) => { storageMap.set(k, String(v)); },
    removeItem: (k) => { storageMap.delete(k); },
    clear: () => { storageMap.clear(); },
  };

  const addWindowListener = (name, callback) => {
    if (!winListeners.has(name)) winListeners.set(name, []);
    winListeners.get(name).push(callback);
  };
  const dispatchWindowEvent = async (name, event) => {
    for (const cb of winListeners.get(name) || []) await cb(event);
  };

  return {
    MockElement,
    elements,
    submit,
    colorSchemeMeta,
    makeElement,
    getElementById,
    document,
    localStorage,
    addWindowListener,
    dispatchWindowEvent,
  };
}

function sampleMetrics(overrides = {}) {
  return {
    hostStartedAt: 1700000000,
    uptimeSeconds: 3725,
    generatedAt: 1700003725,
    requests: { total: 42, perMinute: 1.5, status: { s2xx: 39, s4xx: 2, s5xx: 1, other: 0 } },
    latencyMs: { avg: 12.4, p50: 10.0, p95: 50.0 },
    traffic: { bytesIn: 2048, bytesOut: 8192, tcpBytes: 1024, udpBytes: 512 },
    connections: { httpActive: 2, tcpActive: 1, udpAssociations: 1, sessionsActive: 1, sessionsPending: 0 },
    series: [
      { minute: 28333394, requests: 18, errors4xx: 1, errors5xx: 0, bytesIn: 1024, bytesOut: 4096 },
      { minute: 28333395, requests: 24, errors4xx: 1, errors5xx: 1, bytesIn: 1024, bytesOut: 4096 },
    ],
    tunnels: [
      {
        requestId: `req_${'02'.repeat(16)}`,
        enrollmentId: 'enr_00112233445566778899aabbccddeeff',
        protocol: 'http',
        requests: 42,
        bytesIn: 2048,
        bytesOut: 8192,
        status2xx: 39,
        status4xx: 2,
        status5xx: 1,
        activeConnections: 2,
        avgLatencyMs: 12.4,
        lastActivityAt: 1700003720,
      },
    ],
    devices: [
      {
        enrollmentId: 'enr_00112233445566778899aabbccddeeff',
        requests: 42,
        bytesIn: 2048,
        bytesOut: 8192,
        activeConnections: 3,
        status2xx: 39,
        status4xx: 2,
        status5xx: 1,
        lastActivityAt: 1700003720,
      },
    ],
    ...overrides,
  };
}

test('dashboard runs passkey registration, sign-in, SSE, telemetry, tunnel stop/copy, passkey rename/Signal, activity and sign-out flows', async () => {
  const harness = createDomHarness();
  const { getElementById, document, localStorage } = harness;
  getElementById('grant-protocol').value = 'http';
  getElementById('activity-actor').value = '';
  const hostname = 'carrothole.example.com';
  const calls = [];
  const bodies = [];
  const clipboardWrites = [];
  const signalCalls = [];
  const sseInstances = [];
  let signalShouldFail = false;
  let needsFirstPasskey = true;
  let assertions = 0;
  let holdAssertion, holdOverview, holdRequests;

  const stopDigest = 'e'.repeat(64);
  let reservationStoppable = true;
  let passkeyItems = [
    {
      id: 'pk_1111111111111111',
      digest: 'a'.repeat(64),
      createdAt: 100,
      lastUsedAt: 200,
      label: 'Primary Mac',
      aaguid: 'fbfc3007-154e-4ecc-8c0b-6e02055707bd',
    },
    {
      id: 'pk_2222222222222222',
      digest: 'b'.repeat(64),
      createdAt: 150,
      lastUsedAt: null,
      label: null,
      aaguid: '00000000-0000-0000-0000-000000000000',
    },
  ];
  const activityRows = [
    { at: 1700000300, event: 'route-approved', actor: 'passkey', enrollmentId: 'enr_00112233445566778899aabbccddeeff', subject: 'a'.repeat(64), revision: 2 },
    { at: 1700000200, event: 'grant-created', actor: 'passkey', enrollmentId: 'enr_00112233445566778899aabbccddeeff', subject: 'b'.repeat(64), revision: 1 },
    { at: 1700000100, event: 'route-requested', actor: 'device', enrollmentId: 'enr_00112233445566778899aabbccddeeff', subject: 'c'.repeat(64), revision: 1 },
    { at: 1700000050, event: 'owner-bootstrap', actor: 'owner-key', enrollmentId: 'enr_00112233445566778899aabbccddeeff', subject: null, revision: 0 },
  ];
  let addPasskeyRpId = hostname;
  const replies = [
    { ceremony: 'offline' },
    { ceremony: 'webauthn', rpId: hostname, userId: 'AQ', challenge: 'Ag', excludeCredentials: [] },
  ];

  class MockEventSource {
    constructor(url) {
      this.url = url;
      this.closed = false;
      this.listeners = new Map();
      sseInstances.push(this);
    }
    addEventListener(name, cb) {
      if (!this.listeners.has(name)) this.listeners.set(name, []);
      this.listeners.get(name).push(cb);
    }
    emit(name, data) {
      const event = typeof data === 'string' ? { data } : data || {};
      for (const cb of this.listeners.get(name) || []) cb(event);
    }
    close() {
      this.closed = true;
    }
  }

  class MockPublicKeyCredential {
    static async signalAllAcceptedCredentials(opts) {
      signalCalls.push(opts);
      if (signalShouldFail) throw Error('Signal unsupported by authenticator');
    }
  }

  const replacements = {
    Element: harness.MockElement,
    document,
    localStorage,
    EventSource: MockEventSource,
    Option: class { constructor(label, value) { this.label = label; this.value = value; } },
    location: { hostname },
    PublicKeyCredential: MockPublicKeyCredential,
    confirm: () => true,
    navigator: {
      clipboard: {
        async writeText(text) {
          clipboardWrites.push(text);
        },
      },
      credentials: {
        async get({ signal }) {
          assertions++;
          await holdAssertion?.(signal);
          const data = new Uint8Array([6]);
          return { rawId: data, response: { clientDataJSON: data, authenticatorData: data, signature: data, userHandle: null } };
        },
        create({ publicKey }) {
          assert.deepEqual(publicKey.challenge, new Uint8Array([2]));
          return { rawId: new Uint8Array([3]), response: { clientDataJSON: new Uint8Array([4]), attestationObject: new Uint8Array([5]) } };
        },
      },
    },
    fetch(path, options = {}) {
      calls.push(path);
      if (path.endsWith('/overview') && holdOverview) return holdOverview;
      if (path.includes('/route-requests?') && holdRequests) return holdRequests;
      if (path.endsWith('/bootstrap-status')) {
        return Response.json({ needsFirstPasskey });
      }
      if (path.endsWith('/sign-in/resume')) {
        assert.equal(options.method, 'POST');
        assert.equal(options.credentials, 'same-origin');
        return Response.json({ error: { code: 'unauthorized' } }, { status: 401 });
      }
      if (options.body) bodies.push(JSON.parse(String(options.body)));
      const authOptions = { ceremony: 'signin', challenge: 'AQ', rpId: hostname, allowCredentials: ['Aw'], verifier: 'passkey' };
      if (path.endsWith('/sign-in/challenges')) return Response.json(authOptions);
      if (path.endsWith('/sign-in/finish')) return new Response(null, { status: 204, headers: { 'X-Carrothole-CSRF': 'test-csrf' } });
      if (path.endsWith('/overview')) {
        return Response.json({
          reservations: [
            { requestId: `req_${'10'.repeat(16)}`, digest: stopDigest, revision: 1, status: 'approved', stoppable: false, protocol: 'http', hostname: 'app.example.com', port: null, persistent: true, state: 'offline', serving: false, device: 'Laptop' },
            { requestId: `req_${'11'.repeat(16)}`, digest: stopDigest, revision: 1, status: 'approved', stoppable: reservationStoppable, protocol: 'http', hostname: 'api.example.com', port: null, persistent: false, state: 'ready', serving: true },
            { requestId: `req_${'12'.repeat(16)}`, digest: stopDigest, revision: 1, status: 'approved', stoppable: false, protocol: 'http', hostname: 'stale.example.com', port: null, persistent: false, state: 'ready', serving: false },
            { requestId: `req_${'13'.repeat(16)}`, digest: stopDigest, revision: 1, status: 'approved', stoppable: false, protocol: 'http', hostname: 'new.example.com', port: null, persistent: false, state: 'provisioning', serving: false },
            { requestId: `req_${'14'.repeat(16)}`, digest: stopDigest, revision: 1, status: 'approved', stoppable: false, protocol: 'http', hostname: 'conflict.example.com', port: null, persistent: false, state: 'failed', serving: false },
          ],
          truncated: false,
          events: [{ event: 'approved', at: 100 }],
        });
      }
      if (path.endsWith('/metrics')) return Response.json(sampleMetrics());
      if (path.startsWith('/api/v1/owner/activity?')) {
        const url = new URL(path, 'https://carrothole.example.com');
        const limit = Number(url.searchParams.get('limit') || '25');
        const offset = Number(url.searchParams.get('offset') || '0');
        const actor = url.searchParams.get('actor') || '';
        const q = url.searchParams.get('q') || '';
        const filtered = activityRows.filter((r) =>
          (!actor || r.actor === actor) && (!q || r.event.includes(q) || r.enrollmentId.includes(q))
        );
        return Response.json({
          items: filtered.slice(offset, offset + limit),
          total: filtered.length,
          limit,
          offset,
        });
      }
      if (path.includes('/enrollments?')) {
        return Response.json({
          items: [
            {
              id: 'enr_00112233445566778899aabbccddeeff',
              status: 'active',
              activeGrants: 1,
              pendingRequests: 2,
              presence: { online: true, transport: 'quic', connectedAt: 1700000000, lastSeenAt: 1700000050 },
              devicePublicKey: pending.devicePublicKey,
              label: 'Laptop',
              revision: 1,
              createdAt: 100,
              verificationPhrase: 'code',
            },
            pending,
          ],
          suggestions: { trustedHttpZone: 'dev.example.com', http: ['app.example.com', '*.example.com', 'app.example.com'], tcp: [2222, 0, '2223'], udp: [5353, 65536] },
        });
      }
      if (path.endsWith('/commands/challenges')) return Response.json({ options: authOptions, scope: { purpose: 'command', ...JSON.parse(String(options.body)) } });
      if (path.includes('/route-requests?')) return Response.json({ snapshot: 'page', items: [sampleRoute], nextPageToken: null });
      if (path.endsWith('/stop')) {
        reservationStoppable = false;
        return Response.json({ ...sampleRoute, status: 'released' });
      }
      if (path.endsWith('/grants') || path.includes('/grants?')) return Response.json(options.method === 'POST' ? { id: 'synthetic' } : []);
      if (path === '/api/v1/owner/passkeys') {
        return Response.json({ revision: 7, digest: 'c'.repeat(64), rpId: hostname, userId: 'AQ', items: passkeyItems });
      }
      if (path.endsWith('/owner/passkeys/add/options')) return Response.json({ ceremony: 'add-pk', rpId: addPasskeyRpId, userId: 'AQ', challenge: 'Ag', timeoutMs: 60000, excludeCredentials: [] });
      if (path.endsWith('/owner/passkeys/add/finish')) {
        const parsed = JSON.parse(String(options.body));
        passkeyItems = [...passkeyItems, { id: 'pk_3333333333333333', digest: 'd'.repeat(64), createdAt: 300, lastUsedAt: null, label: parsed.label ?? null, aaguid: null }];
        return new Response(null, { status: 204 });
      }
      if (path.includes('/owner/passkeys/') && path.endsWith('/label')) {
        const target = decodeURIComponent(path.split('/').at(-2));
        const parsed = JSON.parse(String(options.body));
        passkeyItems = passkeyItems.map((item) => item.id === target ? { ...item, label: parsed.label } : item);
        return new Response(null, { status: 204 });
      }
      if (path.includes('/owner/passkeys/') && path.endsWith('/remove')) {
        const target = decodeURIComponent(path.split('/').at(-2));
        passkeyItems = passkeyItems.filter((item) => item.id !== target);
        return new Response(null, { status: 204 });
      }
      return replies.length ? Response.json(replies.shift()) : new Response(null, { status: 204 });
    },
  };

  const saved = new Map();
  try {
    for (const [key, value] of Object.entries(replacements)) {
      saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, { configurable: true, value });
    }
    await import(`../../dashboard/app.js?node-test=${Date.now()}`);
    for (let i = 0; i < 10; i++) await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls.splice(0), ['/api/v1/owner/sign-in/resume', '/api/v1/owner/bootstrap-status']);
    assert.equal(getElementById('registration').open, true, 'needsFirstPasskey=true must expand onboarding');

    await getElementById('challenge-button').click();
    assert.equal(harness.submit.disabled, false);
    const signature = getElementById('owner-signature');
    signature.value = 'synthetic';
    getElementById('first-passkey-label').value = 'Laptop Passkey';
    await getElementById('registration-form').submit();
    assert.equal(signature.value, '');
    assert.equal(getElementById('first-passkey-label').value, '');
    assert.equal(harness.submit.disabled, true);
    assert.deepEqual(calls, ['challenges', 'options', 'finish'].map((part) => `/api/v1/owner/passkeys/${part}`));
    assert.deepEqual(bodies, [
      { ceremony: 'offline', signature: 'synthetic' },
      { ceremony: 'webauthn', credentialId: 'Aw', clientDataJSON: 'BA', attestationObject: 'BQ', label: 'Laptop Passkey' },
    ]);
    assert.match(getElementById('notice').textContent, /^Passkey registered/);

    const field = getElementById;
    const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve)); };
    field('sse-status').hidden = true;
    assert.equal(field('sse-status').hidden, true);
    for (const [name, value] of Object.entries({ protocol: 'http', host: 'app.example.com', consent: 'confirm', expiry: '86400', 'route-lifetime': '3600', quota: '1' })) field(`grant-${name}`).value = value;
    await field('sign-in-button').click();
    assert.equal(field('workspace').hidden, false);
    assert.equal(sseInstances.length, 1);
    assert.equal(sseInstances[0].url, '/api/v1/owner/events');
    assert.equal(sseInstances[0].closed, false);
    assert.equal(field('sse-status').hidden, false);
    assert.equal(field('sse-status').textContent, 'Reconnecting');
    assert.match(field('sse-status').className, /\bpending\b/);
    sseInstances[0].emit('open');
    assert.equal(field('sse-status').hidden, false);
    assert.equal(field('sse-status').textContent, 'Live');
    assert.match(field('sse-status').className, /\bactive\b/);

    // Telemetry KPIs and CSP-safe SVG charts
    assert.equal(field('kpi-uptime').textContent, '1h 2m');
    assert.equal(field('kpi-requests').textContent, '42 (1.5/min)');
    assert.equal(field('kpi-status').textContent, '2xx 39 · 4xx 2 · 5xx 1');
    assert.equal(field('kpi-traffic').textContent, 'In 2.0 KB · Out 8.0 KB');
    const reqSvg = field('chart-requests').childNodes[0];
    assert.equal(reqSvg.namespaceURI, 'http://www.w3.org/2000/svg');
    assert.equal(reqSvg.tagName, 'svg');
    assert.equal(reqSvg.getAttribute('role'), 'img');
    assert.match(reqSvg.getAttribute('aria-label'), /Requests over the last 2 recorded minutes/);
    assert.equal(reqSvg.hasAttribute('style'), false);
    assert.equal(field('telemetry-tunnels').childNodes[0].childNodes.length, 1);
    assert.equal(field('telemetry-devices').childNodes[0].childNodes.length, 1);

    // Devices + live presence badges
    assert.equal(field('devices').childNodes.length, 2);
    assert.equal(field('persistent-count').textContent, '1');
    assert.equal(field('serving-count').textContent, '1');
    assert.equal(field('reservations').childNodes[0].childNodes[0].tagName, 'a');
    assert.equal(field('reservations').childNodes[0].childNodes[0].href, 'https://app.example.com');
    assert.equal(field('reservations').childNodes[0].childNodes[0].rel, 'noopener noreferrer');
    assert.equal(field('reservations').childNodes[0].childNodes[1].textContent, 'Laptop · Persistent');
    assert.equal(field('reservations').childNodes[3].childNodes[2].textContent, 'Setting up DNS and HTTPS');
    assert.equal(field('reservations').childNodes[4].childNodes[2].textContent, 'Publication blocked');
    assert.equal(field('activity').childNodes.length, 1);

    // Tunnel Copy & Stoppable Stop buttons
    const copyWrap0 = field('reservations').childNodes[0].childNodes[3].childNodes[0];
    const copyBtn0 = copyWrap0.childNodes[1];
    assert.equal(copyBtn0.getAttribute('command'), '--copy');
    assert.equal(copyBtn0.getAttribute('aria-label'), 'Copy https://app.example.com');
    await copyBtn0.click();
    assert.deepEqual(clipboardWrites, ['https://app.example.com']);
    assert.equal(copyBtn0.hasAttribute('data-copied'), true);

    assert.equal(field('reservations').childNodes[0].childNodes[3].childNodes.length, 1, 'non-stoppable reservation has no Stop button');
    const stoppableActions = field('reservations').childNodes[1].childNodes[3];
    assert.equal(stoppableActions.childNodes.length, 2);
    const stopBtn = stoppableActions.childNodes[1];
    assert.equal(stopBtn.textContent, 'Stop');
    await stopBtn.click();
    assert.ok(calls.includes(`/api/v1/owner/route-requests/req_${'11'.repeat(16)}/stop`));
    assert.equal(bodies.at(-1).action, 'route.stop');
    assert.equal(bodies.at(-1).subject, stopDigest);
    assert.equal(bodies.at(-1).expectedRevision, 1);
    assert.equal(field('reservations').childNodes[1].childNodes[3].childNodes.length, 1, 'stopped tunnel no longer stoppable');

    const [waiting, laptop] = field('devices').childNodes;
    assert.equal(laptop.tagName, 'details');
    assert.equal(laptop.childNodes[0].tagName, 'summary');
    assert.equal(waiting.childNodes[1].textContent, 'Review');
    assert.equal(waiting.childNodes[2].textContent, 'Deny');
    assert.equal(field('device-access').hidden, true);
    assert.ok(!calls.some(path => path.endsWith('/grants')));
    await field('filter-pending').click();
    assert.equal(field('pending-count').textContent, '2');
    assert.equal(laptop.childNodes[0].childNodes[1].textContent, '2 to review');
    assert.equal(laptop.childNodes[0].childNodes[0].childNodes[1].textContent, '1 active grant');
    assert.equal(laptop.childNodes[0].childNodes[0].childNodes[2].textContent, 'Online · QUIC');
    assert.equal(laptop.hidden, false);
    assert.equal(waiting.hidden, false);

    // SSE partial update refreshes telemetry & presence badge
    sseInstances[0].emit('update', JSON.stringify({
      metrics: sampleMetrics({ uptimeSeconds: 4000, requests: { total: 99, perMinute: 3.0, status: { s2xx: 96, s4xx: 2, s5xx: 1, other: 0 } } }),
      presence: {
        enr_00112233445566778899aabbccddeeff: { online: true, transport: 'wss', connectedAt: 1700001000, lastSeenAt: 1700001100 },
      },
    }));
    assert.equal(field('kpi-uptime').textContent, '1h 6m');
    assert.equal(field('kpi-requests').textContent, '99 (3.0/min)');
    assert.equal(laptop.childNodes[0].childNodes[0].childNodes[2].textContent, 'Online · WSS');

    // SSE error transitions status pill to Reconnecting, then back to Live on update
    sseInstances[0].emit('error');
    assert.equal(field('sse-status').hidden, false);
    assert.equal(field('sse-status').textContent, 'Reconnecting');
    assert.match(field('sse-status').className, /\bpending\b/);
    // Reconnect via visibility resume or new snapshot/update on active stream:
    document.hidden = true;
    await document.dispatchEvent('visibilitychange', {});
    document.hidden = false;
    await document.dispatchEvent('visibilitychange', {});
    await flush();
    assert.equal(sseInstances.length, 2);
    sseInstances[1].emit('open');
    assert.equal(field('sse-status').textContent, 'Live');

    // SSE full devices + pendingReviewCount update refreshes #devices without clicking #refresh
    const activeLaptopPayload = {
      id: 'enr_00112233445566778899aabbccddeeff',
      status: 'active',
      activeGrants: 1,
      pendingRequests: 2,
      presence: { online: true, transport: 'wss', connectedAt: 1700001000, lastSeenAt: 1700001100 },
      devicePublicKey: pending.devicePublicKey,
      label: 'Laptop',
      revision: 1,
      createdAt: 100,
      verificationPhrase: 'code',
    };
    const sseEnrolledPending = {
      ...pending,
      id: 'enr_2233445566778899aabbccddeeff0011',
      label: 'SSE Newly Enrolled',
      revision: 1,
    };
    await laptop.toggle(true);
    field('grant-host').value = 'draft.example.com';
    const grantFetchesBeforeSse = calls.filter((path) => path.endsWith('/grants')).length;
    sseInstances[1].emit('update', JSON.stringify({
      devices: [activeLaptopPayload, pending, sseEnrolledPending],
      pendingReviewCount: 3,
      activeDeviceCount: 1,
    }));
    await flush();
    assert.equal(field('devices').childNodes.length, 3);
    assert.equal(field('pending-count').textContent, '3');
    assert.equal(field('active-count').textContent, '1');
    assert.equal(field('grant-host').value, 'draft.example.com');
    assert.equal(field('device-access').inert, false);
    assert.equal(
      calls.filter((path) => path.endsWith('/grants')).length,
      grantFetchesBeforeSse,
      'idle/unchanged selected device SSE update must not re-fetch /grants',
    );
    // Restore original 2-device list via SSE before continuing remaining flow assertions
    sseInstances[1].emit('update', JSON.stringify({
      devices: [
        { ...activeLaptopPayload, presence: { online: true, transport: 'wss', connectedAt: 1700001000, lastSeenAt: 1700001100 } },
        pending,
      ],
      pendingReviewCount: 2,
      activeDeviceCount: 1,
    }));
    await flush();
    const restoredLaptop = field('devices').childNodes[1];
    await restoredLaptop.toggle(false);

    await field('filter-active').click();
    assert.equal(field('devices').childNodes[1].hidden, false);
    assert.equal(field('devices').childNodes[0].hidden, true);
    await field('clear-devices').click();
    assert.equal(field('devices').childNodes[0].hidden, false);
    await field('filter-serving').click();
    assert.deepEqual(field('reservations').childNodes.map(row => row.hidden), [true, false, true, true, true]);
    await field('filter-persistent').click();
    assert.deepEqual(field('reservations').childNodes.map(row => row.hidden), [false, true, true, true, true]);
    await field('filter-persistent').click();
    assert.ok(field('reservations').childNodes.every(row => !row.hidden));
    await field('devices').childNodes[1].toggle(true);
    assert.equal(field('devices').childNodes[1].childNodes[1], field('device-access'));
    assert.equal(field('device-access').hidden, false);
    assert.equal(field('device-requests').hidden, false);
    assert.equal(field('request-list').childNodes.length, 1);
    field('advanced-grant').open = true;
    await field('devices').childNodes[1].toggle(false);
    assert.equal(field('device-access').hidden, true);
    assert.equal(field('request-list').childNodes.length, 0);
    assert.equal(field('advanced-grant').open, false);

    const delayed = Promise.withResolvers();
    holdRequests = delayed.promise;
    const opening = field('devices').childNodes[1].toggle(true);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(field('device-access').inert, true);
    assert.equal(field('extend-access').hidden, true);
    assert.equal(field('device-requests').hidden, true);
    delayed.resolve(Response.json({ snapshot: 'page', items: [] }));
    await opening;
    holdRequests = null;
    assert.equal(field('device-access').inert, false);
    assert.equal(field('device-requests').hidden, true);

    field('grant-host').value = 'app.example.com';
    field('advanced-grant').open = true;
    await field('filter-active').click();
    const refresh = Promise.withResolvers();
    holdOverview = refresh.promise;
    const refreshing = field('refresh').click();
    assert.equal(field('refresh').disabled, true);
    assert.equal(field('devices').childNodes[1].tagName, 'details');
    assert.equal(field('reservations').childNodes.length, 5);
    assert.equal(field('serving-count').textContent, '1');
    assert.equal(field('device-access').hidden, false);
    refresh.resolve(new Response(null, { status: 503 }));
    await refreshing;
    assert.equal(field('refresh').disabled, false);
    assert.match(field('notice').textContent, /previous snapshot/);
    assert.equal(field('devices').childNodes[1].tagName, 'details');
    holdOverview = null;
    await field('refresh').click();
    assert.equal(field('notice').hidden, true);
    assert.equal(field('filter-active').ariaPressed, 'true');
    assert.equal(field('devices').childNodes[1].open, true);
    assert.equal(field('advanced-grant').open, true);
    assert.equal(field('grant-host').value, 'app.example.com');
    await field('clear-devices').click();
    await field('grant-form').submit();
    assert.match(field('notice').textContent, /Grant created/);
    assert.ok(calls.includes('/api/v1/owner/enrollments/enr_00112233445566778899aabbccddeeff/grants'));
    assert.equal(field('request-list').childNodes.length, 1);
    const grantIndex = calls.findIndex((path) => path.endsWith('/grants?includeEnded=true'));
    const requestIndex = calls.findIndex((path) => path.includes('/route-requests?'));
    assert.ok(grantIndex >= 0 && requestIndex > grantIndex);

    // Approval flows
    const openApproval = () => field('devices').childNodes[0].childNodes[1].click();
    const dialog = field('approval-dialog');
    const form = field('approval-form');
    for (const [name, value, label] of [['expiry', '86400', '1 day'], ['lifetime', '3600', '1 hour']]) {
      field(`approval-${name}`).value = value;
      field(`approval-${name}`).selectedOptions = [{ textContent: label }];
    }
    field('approval-quota').value = '1';
    await openApproval();
    assert.equal(dialog.open, true);
    assert.equal(field('approval-phrase').textContent, pending.verificationPhrase);
    assert.equal(field('approval-submit').textContent, 'Approve without route access');
    const initialRequestCount = calls.length;
    await form.submit();
    await field('approval-cancel').click();
    assert.equal(dialog.open, false);
    assert.equal(calls.length, initialRequestCount);

    await openApproval();
    field('approval-verified').checked = true;
    const initialAssertionCount = assertions;
    await form.submit();
    assert.equal(assertions, initialAssertionCount);
    field('approval-identity-only').checked = true;
    await form.submit();
    assert.equal(assertions, initialAssertionCount + 1);
    assert.equal(dialog.open, false);
    assert.equal(bodies.at(-1).subject, await digest(pending));
    assert.equal(Object.hasOwn(bodies.at(-1), 'initialGrants'), false);

    await openApproval();
    field('approval-verified').checked = true;
    const choices = field('approval-scopes').childNodes;
    assert.deepEqual(choices.map((label) => label.childNodes[1].textContent), [
      'HTTP · app.example.com', 'TCP · 2222', 'UDP · 5353',
    ]);
    for (const label of choices) label.childNodes[0].checked = true;
    field('approval-host').value = '*.example.com';
    await field('approval-add-host').click();
    assert.match(field('approval-scope-message').textContent, /without a scheme, port or wildcard/);
    field('approval-host').value = 'Manual.example.com';
    await field('approval-add-host').click();
    field('approval-persistent').checked = true;
    form.input();
    assert.match(field('approval-review').textContent, /allowed automatically.*Persistent routes allowed/);
    await form.submit();
    const [challenge, approval] = bodies.slice(-2);
    assert.equal(assertions, initialAssertionCount + 2);
    assert.equal(challenge.expectedRevision, pending.revision);
    assert.equal(Object.hasOwn(challenge, 'initialGrants'), false);
    assert.deepEqual(approval.initialGrants.map((grant) => grant.scope), [
      { protocol: 'http', hostname: 'app.example.com' },
      { protocol: 'tcp', ports: { first: 2222, last: 2222 } },
      { protocol: 'udp', ports: { first: 5353, last: 5353 } },
      { protocol: 'http', hostname: 'manual.example.com' },
    ]);
    assert.equal(challenge.subject, await enrollmentApprovalDigest(pending, approval.initialGrants));
    assert.equal(challenge.subject, approval.subject);

    await openApproval();
    field('approval-verified').checked = true;
    field('approval-identity-only').checked = true;
    const approvalWrites = () => calls.filter((path) => path.endsWith('/approve')).length;
    const writesBeforeCancel = approvalWrites();
    const { promise: passkeyStarted, resolve: startPasskey } = Promise.withResolvers();
    const { promise: passkeyFinished, resolve: finishPasskey } = Promise.withResolvers();
    holdAssertion = (signal) => { startPasskey(signal); return passkeyFinished; };
    const cancelled = form.submit();
    const signal = await passkeyStarted;
    await form.submit();
    await field('approval-cancel').click();
    assert.equal(signal.aborted, true);
    finishPasskey();
    await cancelled;
    assert.equal(dialog.open, false);
    assert.equal(assertions, initialAssertionCount + 3);
    assert.equal(approvalWrites(), writesBeforeCancel);
    holdAssertion = undefined;

    const extend = field('extend-access');
    assert.equal(extend.hidden, false);
    extend.onclick();
    assert.equal(field('approval-verified').disabled, true);
    assert.equal(field('approval-submit').disabled, true);
    await form.submit();
    assert.equal(approvalWrites(), writesBeforeCancel);
    await field('approval-trusted').click();
    assert.equal(field('approval-dynamic').checked, true);
    assert.equal(field('approval-persistent').disabled, false);
    field('approval-persistent').checked = true;
    await form.submit();
    assert.equal(approvalWrites(), writesBeforeCancel + 1);
    assert.equal(bodies.at(-1).trustedHttp.persistent, true);

    // Activity search, filter, and pagination
    await field('activity-section').toggle(true);
    await flush();
    assert.equal(field('activity-range').textContent, 'Showing 1-4 of 4');
    assert.equal(field('activity-prev').disabled, true);
    assert.equal(field('activity-next').disabled, true);
    field('activity-actor').value = 'owner-key';
    await field('activity-actor').change();
    await flush();
    assert.equal(field('activity-range').textContent, 'Showing 1-1 of 1');
    assert.equal(field('activity').childNodes[0].childNodes[0].childNodes[0].textContent, 'owner-bootstrap');
    field('activity-actor').value = '';
    field('activity-search').value = 'grant';
    await field('activity-search').input();
    await new Promise(resolve => setTimeout(resolve, 280));
    await flush();
    assert.equal(field('activity-range').textContent, 'Showing 1-1 of 1');
    assert.equal(field('activity').childNodes[0].childNodes[0].childNodes[0].textContent, 'grant-created');

    // Passkeys: labels, AAGUID badge, inline rename, Signal API (+ console.warn resilience)
    await field('passkeys-section').toggle(true);
    await flush();
    assert.equal(field('passkey-list').childNodes.length, 2);
    assert.equal(field('passkeys-message').textContent, '2 active passkeys.');
    const firstRowDetails = field('passkey-list').childNodes[0].childNodes[0];
    assert.equal(firstRowDetails.childNodes[0].childNodes[0].textContent, 'Primary Mac');
    assert.equal(firstRowDetails.childNodes[0].childNodes[1].textContent, 'AAGUID fbfc3007-154e-4ecc-8c0b-6e02055707bd');
    const secondRowDetails = field('passkey-list').childNodes[1].childNodes[0];
    assert.equal(secondRowDetails.childNodes[0].childNodes[0].textContent, 'Passkey pk_222222222…');
    assert.equal(secondRowDetails.childNodes[0].childNodes.length, 1, 'zero AAGUID should not render badge');
    assert.equal(signalCalls.at(-1).rpId, hostname);
    assert.equal(signalCalls.at(-1).userId, 'AQ');
    assert.deepEqual(signalCalls.at(-1).allAcceptedCredentialIds, ['pk_1111111111111111', 'pk_2222222222222222']);

    // Inline rename
    const renameBtn = field('passkey-list').childNodes[1].childNodes[2];
    const renameForm = field('passkey-list').childNodes[1].childNodes[3];
    await renameBtn.click();
    assert.equal(renameForm.hidden, false);
    renameForm.childNodes[0].value = 'Backup Key';
    await renameForm.submit();
    await flush();
    assert.equal(field('notice').textContent, 'Passkey renamed.');
    assert.equal(field('passkey-list').childNodes[1].childNodes[0].childNodes[0].childNodes[0].textContent, 'Backup Key');

    // Add passkey with label and bad-rpId guard
    addPasskeyRpId = 'evil.example.com';
    await field('add-passkey-button').click();
    await flush();
    assert.match(field('notice').textContent, /Mismatched registration ceremony/);
    assert.equal(passkeyItems.length, 2);

    addPasskeyRpId = hostname;
    field('add-passkey-label').value = 'YubiKey 5C';
    signalShouldFail = true;
    const warnings = [];
    const origWarn = console.warn;
    console.warn = (...args) => warnings.push(args.join(' '));
    try {
      await field('add-passkey-button').click();
      await flush();
    } finally {
      console.warn = origWarn;
      signalShouldFail = false;
    }
    assert.equal(field('notice').textContent, 'Additional passkey registered.');
    assert.equal(field('add-passkey-label').value, '');
    assert.equal(field('passkey-list').childNodes.length, 3);
    assert.equal(field('passkey-list').childNodes[2].childNodes[0].childNodes[0].childNodes[0].textContent, 'YubiKey 5C');
    assert.ok(warnings.some((w) => w.includes('SignalAllAcceptedCredentials')));

    await field('passkey-list').childNodes[1].childNodes[1].click();
    await flush();
    assert.equal(field('notice').textContent, 'Passkey removed.');
    assert.equal(field('passkey-list').childNodes.length, 2);

    // Visibility pause / resume
    document.hidden = true;
    await document.dispatchEvent('visibilitychange', {});
    assert.equal(sseInstances[1].closed, true);
    document.hidden = false;
    await document.dispatchEvent('visibilitychange', {});
    await flush();
    assert.equal(sseInstances.length, 3);
    assert.equal(sseInstances[2].closed, false);

    // SSE expired event transitions cleanly back to sign-in
    sseInstances[2].emit('expired', '{}');
    assert.equal(sseInstances[2].closed, true);
    assert.equal(field('workspace').hidden, true);
    assert.equal(field('sign-in').hidden, false);
    assert.equal(field('sse-status').hidden, true);
    assert.match(field('notice').textContent, /Session expired/);

    // Re-sign in and test sign-out closes SSE cleanly and resets placeholders to '-'
    await field('sign-in-button').click();
    assert.equal(sseInstances.length, 4);
    assert.equal(sseInstances[3].closed, false);
    assert.equal(field('sse-status').hidden, false);
    assert.equal(field('sse-status').textContent, 'Reconnecting');
    await field('sign-out').click();
    assert.equal(sseInstances[3].closed, true);
    assert.equal(field('sse-status').hidden, true);
    assert.equal(field('sse-status').textContent, 'Reconnecting');
    assert.equal(field('request-list').childNodes.length, 0);
    assert.equal(field('passkey-list').childNodes.length, 0);
    assert.equal(field('passkeys-section').open, false);
    assert.equal(field('activity-section').open, false);
    assert.equal(field('workspace').hidden, true);
    assert.equal(field('devices').childNodes.length, 0);
    for (const id of [
      'pending-count',
      'active-count',
      'serving-count',
      'persistent-count',
      'kpi-uptime',
      'kpi-requests',
      'kpi-connections',
      'kpi-latency',
      'kpi-status',
      'kpi-traffic',
    ]) {
      assert.equal(field(id).textContent, '-', `${id} must reset to '-'`);
      assert.ok(!field(id).textContent.includes('\u2014'));
    }
  } finally {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});

test('theme.js sets color-scheme meta before paint, cycles system/dark/light, and syncs across tabs', async () => {
  const harness = createDomHarness();
  const { document, localStorage, getElementById, colorSchemeMeta } = harness;
  const themeBtn = getElementById('theme-toggle');
  const source = await readFile(new URL('../../dashboard/theme.js', import.meta.url), 'utf8');

  localStorage.setItem('carrothole-theme', 'dark');
  const context = {
    document,
    localStorage,
    addEventListener: harness.addWindowListener,
  };
  context.globalThis = context;
  vm.runInNewContext(source, context);

  assert.equal(colorSchemeMeta.content, 'dark');
  assert.equal(themeBtn.textContent, 'Theme: Dark');
  assert.equal(themeBtn.getAttribute('aria-pressed'), 'true');

  // Cycle dark -> light -> system (null) -> dark
  await themeBtn.click();
  assert.equal(localStorage.getItem('carrothole-theme'), 'light');
  assert.equal(colorSchemeMeta.content, 'light');
  assert.equal(themeBtn.textContent, 'Theme: Light');
  assert.equal(themeBtn.getAttribute('aria-pressed'), 'true');

  await themeBtn.click();
  assert.equal(localStorage.getItem('carrothole-theme'), null);
  assert.equal(colorSchemeMeta.content, 'light dark');
  assert.equal(themeBtn.textContent, 'Theme: System');
  assert.equal(themeBtn.getAttribute('aria-pressed'), 'false');

  // Cross-tab storage event sync
  localStorage.setItem('carrothole-theme', 'dark');
  await harness.dispatchWindowEvent('storage', { key: 'carrothole-theme' });
  assert.equal(colorSchemeMeta.content, 'dark');
  assert.equal(themeBtn.textContent, 'Theme: Dark');
});

test('renderMetrics resolves per-tunnel breakdown labels from overview.reservations and falls back cleanly', async () => {
  const harness = createDomHarness();
  const savedDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  Object.defineProperty(globalThis, 'document', { configurable: true, value: harness.document });
  try {
    const { renderMetrics } = await import('../../dashboard/telemetry.js');
    const httpId = `req_${'11'.repeat(16)}`;
    const tcpId = `req_${'22'.repeat(16)}`;
    const unknownId = `req_${'33'.repeat(16)}`;
    const reservationsById = new Map([
      [httpId, { requestId: httpId, protocol: 'http', hostname: 'api.example.com', port: null }],
      [tcpId, { requestId: tcpId, protocol: 'tcp', hostname: null, port: 3100 }],
    ]);
    const enrollmentLabels = new Map([
      ['enr_00112233445566778899aabbccddeeff', 'Edge Laptop'],
    ]);
    renderMetrics(
      sampleMetrics({
        tunnels: [
          { requestId: httpId, enrollmentId: 'enr_00112233445566778899aabbccddeeff', protocol: 'http', requests: 10, bytesIn: 512, bytesOut: 1024, status2xx: 10, status4xx: 0, status5xx: 0, activeConnections: 1, avgLatencyMs: 5.0, lastActivityAt: 1700003720 },
          { requestId: tcpId, enrollmentId: 'enr_00112233445566778899aabbccddeeff', protocol: 'tcp', requests: 5, bytesIn: 256, bytesOut: 512, status2xx: 5, status4xx: 0, status5xx: 0, activeConnections: 1, avgLatencyMs: 2.0, lastActivityAt: 1700003720 },
          { requestId: unknownId, enrollmentId: 'enr_00112233445566778899aabbccddeeff', protocol: 'udp', requests: 1, bytesIn: 64, bytesOut: 64, status2xx: 1, status4xx: 0, status5xx: 0, activeConnections: 0, avgLatencyMs: 1.0, lastActivityAt: 1700003720 },
        ],
      }),
      { enrollmentLabels, reservationsById },
    );
    const tunnelList = harness.getElementById('telemetry-tunnels').childNodes[0];
    assert.equal(tunnelList.childNodes.length, 3);
    assert.equal(tunnelList.childNodes[0].childNodes[0].childNodes[0].textContent, 'HTTP · api.example.com');
    assert.equal(tunnelList.childNodes[1].childNodes[0].childNodes[0].textContent, 'TCP · 3100');
    assert.equal(tunnelList.childNodes[2].childNodes[0].childNodes[0].textContent, `UDP · ${unknownId.slice(0, 12)}…`);
    const deviceList = harness.getElementById('telemetry-devices').childNodes[0];
    assert.equal(deviceList.childNodes[0].childNodes[0].childNodes[0].textContent, 'Edge Laptop');
  } finally {
    if (savedDoc) Object.defineProperty(globalThis, 'document', savedDoc);
    else Reflect.deleteProperty(globalThis, 'document');
  }
});

test('sse-status stays hidden when EventSource is unavailable', async () => {
  const harness = createDomHarness();
  const { getElementById, document, localStorage } = harness;
  getElementById('grant-protocol').value = 'http';
  getElementById('activity-actor').value = '';
  getElementById('sse-status').hidden = true;
  const hostname = 'carrothole.example.com';

  const replacements = {
    Element: harness.MockElement,
    document,
    localStorage,
    EventSource: undefined,
    location: { hostname },
    PublicKeyCredential: class {},
    navigator: {
      credentials: {
        async get() {
          const data = new Uint8Array([6]);
          return { rawId: data, response: { clientDataJSON: data, authenticatorData: data, signature: data, userHandle: null } };
        },
      },
    },
    fetch(path) {
      if (path.endsWith('/bootstrap-status')) return Response.json({ needsFirstPasskey: false });
      if (path.endsWith('/sign-in/resume')) return Response.json({ error: { code: 'unauthorized' } }, { status: 401 });
      if (path.endsWith('/sign-in/challenges')) return Response.json({ ceremony: 'signin', challenge: 'AQ', rpId: hostname, allowCredentials: ['Aw'], verifier: 'passkey' });
      if (path.endsWith('/sign-in/finish')) return new Response(null, { status: 204, headers: { 'X-Carrothole-CSRF': 'csrf-no-es' } });
      if (path.endsWith('/overview')) return Response.json({ reservations: [], truncated: false, events: [] });
      if (path.endsWith('/metrics')) return Response.json(sampleMetrics());
      if (path.includes('/enrollments?')) return Response.json({ items: [], suggestions: { http: [], tcp: [], udp: [] } });
      return new Response(null, { status: 204 });
    },
  };

  const saved = new Map();
  try {
    for (const [key, value] of Object.entries(replacements)) {
      saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, { configurable: true, value });
    }
    await import(`../../dashboard/app.js?node-test-no-es=${Date.now()}`);
    for (let i = 0; i < 10; i++) await new Promise(resolve => setImmediate(resolve));
    await getElementById('sign-in-button').click();
    assert.equal(getElementById('workspace').hidden, false);
    assert.equal(getElementById('sse-status').hidden, true);
  } finally {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  }
});
