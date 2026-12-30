import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const html = await readFile(new URL('../../dashboard/index.html', import.meta.url), 'utf8');
const css = await readFile(new URL('../../dashboard/style.css', import.meta.url), 'utf8');
const theme = await readFile(new URL('../../dashboard/theme.js', import.meta.url), 'utf8');
const app = await readFile(new URL('../../dashboard/app.js', import.meta.url), 'utf8');
const dom = await readFile(new URL('../../dashboard/dom.js', import.meta.url), 'utf8');
const telemetry = await readFile(new URL('../../dashboard/telemetry.js', import.meta.url), 'utf8');
const activity = await readFile(new URL('../../dashboard/activity.js', import.meta.url), 'utf8');
const events = await readFile(new URL('../../dashboard/events.js', import.meta.url), 'utf8');
const grants = await readFile(new URL('../../dashboard/grants.js', import.meta.url), 'utf8');
const digest = await readFile(new URL('../../dashboard/digest.js', import.meta.url), 'utf8');

const jsModules = [
  ['app.js', app],
  ['dom.js', dom],
  ['telemetry.js', telemetry],
  ['activity.js', activity],
  ['events.js', events],
  ['grants.js', grants],
  ['digest.js', digest],
  ['theme.js', theme],
];

test('dashboard serves external assets and renders untrusted values as text', () => {
  assert.match(html, /<meta name="color-scheme" content="light dark">/);
  assert.match(html, /<script src="\/dashboard\/theme\.js"><\/script>/);
  assert.ok(
    html.indexOf('/dashboard/theme.js') < html.indexOf('/dashboard/style.css'),
    'theme.js must load synchronously before style.css',
  );
  assert.match(html, /src="\/dashboard\/app\.js" type="module"/);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i);
  assert.doesNotMatch(html, /\bstyle\s*=/i);
  for (const [name, content] of jsModules) {
    assert.doesNotMatch(content, /\.innerHTML\s*=/, `${name} must not assign innerHTML`);
    assert.doesNotMatch(
      content,
      /\.style\.|setAttribute\([^)]*["']style["']/,
      `${name} must not set inline styles`,
    );
  }
  assert.match(dom, /n\.textContent = value/);
  assert.match(dom, /SVG_NS\s*=\s*"http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(dom, /document\.createElementNS\(SVG_NS/);
});

test('dark and light theme uses color-scheme meta reflection and light-dark tokens', () => {
  assert.match(css, /color-scheme:\s*light dark;/);
  assert.match(css, /:root:has\(>\s*head\s*>\s*meta\[name="color-scheme"\]\[content="dark"\]\)/);
  assert.match(css, /:root:has\(>\s*head\s*>\s*meta\[name="color-scheme"\]\[content="light"\]\)/);
  assert.match(css, /light-dark\(/);
  assert.match(html, /<button type="button" id="theme-toggle"/);
  assert.match(theme, /carrothole-theme/);
  assert.match(theme, /addEventListener\?\.\("storage"/);
});

test('grant form defaults to exact, temporary, loopback-only confirmed access', () => {
  assert.match(
    html,
    /id="grant-protocol">\s*<option value="http">HTTP hostname<\/option>\s*<option value="tcp">TCP port range<\/option>\s*<option value="udp">UDP port range<\/option>/,
  );
  assert.match(html, /<option value="confirm" selected>Confirm each route request<\/option>/);
  assert.match(html, /<option value="86400" selected>1 day<\/option>/);
  assert.match(html, /<option value="3600" selected>1 hour<\/option>/);
  assert.match(html, /id="grant-expiry">[\s\S]*?<option value="31536000">1 year<\/option>/);
  assert.match(html, /id="grant-route-lifetime">[\s\S]*?<option value="2592000">30 days<\/option>/);
  assert.match(html, /id="approval-lifetime">[\s\S]*?<option value="2592000">30 days<\/option>/);
  assert.match(html, /Approvals vs Lifetimes/);
  assert.match(app, /\$\("approval-persistent"\)\.addEventListener\("change"/);
  assert.match(html, /id="grant-quota" type="number" min="1" max="64" value="1"/);
  assert.doesNotMatch(html, /id="grant-(?:private|persistent)"[^>]*checked/);
  assert.match(html, /id="grant-review" aria-live="polite"/);
});

test('reservation copy reflects connected route state without claiming dispatch is absent', () => {
  assert.match(html, /Route reservations/);
  assert.doesNotMatch(html, /Connector dispatch is not enabled yet/);
  assert.match(html, /Saved bindings and their status do not confirm a live tunnel/);
  assert.match(app, /item\.state/);
  assert.match(app, /item\.stoppable === true/);
  assert.match(grants, /action:\s*"route\.stop"/);
});

test('typed dashboard controls match the actual HTML elements', async () => {
  const declarations = await readFile(new URL('../../dashboard/types.d.ts', import.meta.url), 'utf8');
  const controls = [...declarations.matchAll(/"([^"]+)": HTMLElementTagNameMap\["(\w+)"\]/g)];
  assert.ok(controls.length > 0);
  for (const [, id, tag] of controls) {
    assert.match(html, new RegExp('<' + tag + '\\b[^>]*\\bid="' + id + '"'), id);
  }
});

test('onboarding, telemetry, activity filtering, and passkey labels are present', () => {
  assert.match(html, /command="--copy"\s+commandfor="registration-challenge"/);
  assert.match(html, /command="--copy"\s+commandfor="owner-cmd"/);
  assert.match(html, /id="concepts-guide"/);
  assert.match(html, /id="signature-status"[^>]*aria-live="polite"/);
  assert.match(html, /aria-describedby="signature-status"/);
  assert.match(html, /id="first-passkey-label"/);
  assert.match(html, /id="add-passkey-label"/);
  assert.match(html, /id="telemetry-panel"/);
  assert.match(html, /id="activity-search"/);
  assert.match(html, /id="activity-actor"/);
  assert.match(html, /id="activity-prev"/);
  assert.match(html, /id="activity-next"/);
  assert.match(html, /id="sse-status"/);
  assert.match(html, /since host start \/ last 60m/);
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
    assert.match(html, new RegExp(`id="${id}">-</strong`), `${id} placeholder must be '-'`);
  }
  assert.match(app, /signatureInput\.value\.replace\(\/\\s\+\/g,\s*""\)/);
  assert.match(app, /PublicKeyCredential\.signalAllAcceptedCredentials/);
});

test('dashboard assets avoid prohibited runtime names and new em dashes', () => {
  const forbiddenWord = new RegExp(`\\bd${'e'}no\\b`, 'i');
  for (const [name, content] of [...jsModules, ['css', css], ['index.html', html]]) {
    assert.doesNotMatch(content, /\u2014/, `${name} must not contain em dashes`);
    assert.doesNotMatch(content, forbiddenWord, `${name} must not contain prohibited runtime name`);
  }
});
