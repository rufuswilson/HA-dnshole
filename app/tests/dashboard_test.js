const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor() { this.dataset = {}; this.listeners = {}; this.textContent = ''; this.disabled = false; this.children = []; this.attributes = {}; }
  addEventListener(type, callback) { this.listeners[type] = callback; }
  querySelectorAll() { return []; }
  replaceChildren() { this.children = []; }
  append(...children) { this.children.push(...children); }
  setAttribute(name, value) { this.attributes[name] = value; }
  remove() {}
  removeAttribute(name) { delete this.attributes[name]; }
}
const elements = new Map();
const document = {
  documentElement: {dataset: {}},
  getElementById(id) { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); },
  createElement() { return new Element(); },
  createTextNode(text) { return {textContent: text}; },
};
const data = {manifest: null, refreshing: false, sources: [], nodes: []};
const requests = [];
const settingsData = {catalog:{groups:{multi:['pro']}, lists:{pro:'https://example.com', fake:'https://example.com/fake'}, display:{multi:'Multi',pro:'Pro',fake:'Fake'}}, easylist_catalog:{lists:{ads:'https://example.com/ads',privacy:'https://example.com/privacy'},display:{ads:'EasyList',privacy:'EasyPrivacy'}}, settings:{hagezi:{multi:'Pro',fake:true},easylist:{ads:true},sources:[],allowlist:['example.com'],blocklist:['ads.example.com']}};
let fail = false;
const context = {
  document, location: {pathname: '/ingress/token/'}, localStorage: {getItem() {}, setItem() {}},
  fetch: async (url, options) => { requests.push({url, options}); return {ok: !fail, json: async () => url.endsWith('/test-domain') ? {domain:'example.com', rcode:3, answers:0, truncated:false, list_explanation:{status:'matched', matched_domain:'example.com', device_list:'different', sources:['source A','source B'], allowlisted:true}} : url.endsWith('/settings') ? settingsData : options.method === 'POST' ? {requested: 1, unsupported: 1, failed: 0} : data}; },
  setTimeout() { return 1; }, clearTimeout() {}, console,
};
const html = fs.readFileSync(path.join(__dirname, '..', 'dashboard.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
vm.runInNewContext(script, context);
(async () => {
  await new Promise(setImmediate); // Let the initial status request complete.
  assert.equal(requests.length, 2);
  elements.get('nav-test').listeners.click();
  assert.equal(elements.get('view-test').hidden, false);
  assert.equal(elements.get('view-overview').hidden, true);
  assert.equal(elements.get('nav-test').attributes['aria-current'], 'page');
  elements.get('nav-lists').listeners.click();
  assert.equal(elements.get('view-test').hidden, true);
  assert.equal(elements.get('view-lists').hidden, false);
  elements.get('nav-overview').listeners.click();
  assert.equal(elements.get('view-overview').hidden, false);
  data.advertised_address = {mode:'automatic', url:'http://192.168.1.9:9123', error:null};
  const button = elements.get('refresh-devices');
  await button.listeners.click();
  assert.equal(requests.length, 4);
  assert.equal(requests[2].url, '/ingress/token/refresh-devices');
  assert.equal(requests[2].options.method, 'POST');
  assert.equal(requests[3].url, '/ingress/token/status');
  assert.doesNotMatch(elements.get('status-description').textContent, /Distribution address:/);
  assert.equal(elements.get('device-refresh-status').textContent, 'Requested a report from 1 device(s); 1 do not support this request.');
  assert.equal(button.disabled, false);
  await elements.get('update-devices').listeners.click();
  assert.equal(requests[4].url, '/ingress/token/update-devices');
  assert.equal(elements.get('device-refresh-status').textContent, 'Requested a list check from 1 device(s); 1 do not support this request.');
  data.manifest = {count: 0, size: 16, version: 'empty', sha256: 'a'.repeat(64), url: 'http://example/list'};
  await button.listeners.click();
  assert.equal(elements.get('status-title').textContent, 'List is empty');
  assert.equal(elements.get('count').textContent, '0');
  assert.equal(elements.get('size').textContent, '16 bytes');
  assert.equal(elements.get('artifact-size').textContent, '16 bytes');
  data.manifest = {count: 1, size: 100, version: 'abc', sha256: 'a'.repeat(64), url: 'http://example/list'};
  data.nodes = [
    {node: 'up-to-date', partitions: [{name: 'ota_0', type: 0, size: 4096, offset: 65536}, {name: 'dnshole_a', type: 1, size: 1024, offset: 4096}], firmware: {offset: 65536, size: 2048}, list_storage: {offset: 4096, size: 669}, fits: true, capacity: 512, list_version: 'a'.repeat(24), list_status: 'current', component_version:'0.1.0', component_upgrade_available:false, list_installed_at:1767225600, can_update: true, last_seen: '2026-01-01T00:00:00Z'},
    {node: 'old', partitions: [], list_version: 'b'.repeat(24), list_status: 'obsolete', component_version:'0.0.9', component_upgrade_available:true, latest_component_version:'0.1.0', can_update: true, last_seen: '2026-01-01T00:00:00Z'},
    {node: 'unknown', partitions: [], list_version: null, list_status: 'unknown', last_seen: '2026-01-01T00:00:00Z'},
  ];
  await button.listeners.click();
  const rows = elements.get('nodes').children;
  const indicators = row => row.children[0].children[1].children;
  const versionBadge = row => indicators(row)[0];
  assert.equal(rows[0].className, 'card device-card');
  assert.equal(rows[0].children[0].children[0].textContent, 'up-to-date');
  assert.equal(rows[0].children[1].textContent, 'List current');
  assert.equal(rows[1].children[1].textContent, 'List out of date');
  assert.equal(rows[2].children[1].textContent, 'List status unknown');
  const details = rows[0].children[2];
  assert.equal(details.children[0].textContent, 'Details');
  const partitions = details.children[4].children;
  assert.equal(partitions[0].textContent, 'ota_0: 4,096 bytes at 0x10000 (running firmware: 2,048 bytes, 50% used)');
  assert.equal(partitions[1].textContent, 'dnshole_a: 1,024 bytes at 0x1000 (65.3% used)');
  assert.match(details.children[5].textContent, /^List last updated: (?!Unknown).+/);
  assert.equal(details.children[6].textContent, 'Version: 0.1.0');
  assert.match(rows[0].children[3].children[0].textContent, /^Last seen: /);
  assert.equal(indicators(rows[0]).length, 1);
  assert.match(details.children[3].title, /^Storage:/);
  assert.equal(details.children[3].children[0].textContent, '✓');
  assert.equal(rows[2].children[2].children[3].children[0].textContent, '?');
  assert.equal(versionBadge(rows[0]).dataset.state, 'fit');
  assert.match(versionBadge(rows[0]).title, /up to date/);
  assert.match(versionBadge(rows[0]).title, /Click to check for the published list and download it if different/);
  assert.equal(versionBadge(rows[1]).dataset.state, 'too-large');
  assert.match(versionBadge(rows[1]).children[0].innerHTML, /M6 6l12 12M18 6 6 18/);
  assert.match(versionBadge(rows[1]).title, /obsolete/);
  assert.equal(versionBadge(rows[2]).dataset.state, 'unknown');
  assert.equal(versionBadge(rows[2]).disabled, true);
  elements.get('test-device').value = 'old';
  document.getElementById('test-domain').value = 'example.com';
  document.getElementById('test-type').value = 'AAAA';
  document.getElementById('test-detailed').checked = true;
  await elements.get('test-form').listeners.submit({preventDefault() {}});
  const testRequest = requests.find(request => request.url.endsWith('/test-domain'));
  assert.equal(JSON.parse(testRequest.options.body).node, 'old');
  assert.equal(JSON.parse(testRequest.options.body).type, 'AAAA');
  assert.equal(JSON.parse(testRequest.options.body).detailed, true);
  assert.match(elements.get('test-result').textContent, /NXDOMAIN for example.com \(AAAA\)/);
  assert.match(elements.get('test-result').textContent, /Published list matches example.com exactly/);
  assert.match(elements.get('test-result').textContent, /device last reported a different list/);
  assert.match(elements.get('test-result').textContent, /source A, source B/);
  assert.match(elements.get('test-result').textContent, /was allowlisted/);
  elements.get('test-detailed').checked = false;
  await elements.get('test-form').listeners.submit({preventDefault() {}});
  assert.equal(JSON.parse(requests.filter(request => request.url.endsWith('/test-domain')).at(-1).options.body).detailed, false);
  assert.doesNotMatch(elements.get('test-result').textContent, /Published list matches/);
  await versionBadge(rows[1]).listeners.click();
  const targeted = requests.find(request => request.url.endsWith('/update-device'));
  assert.equal(targeted.options.method, 'POST');
  assert.equal(JSON.parse(targeted.options.body).node, 'old');
  assert.match(elements.get('device-refresh-status').textContent, /List check requested from old/);
  data.nodes[1].update_state = 'updating';
  data.nodes[1].last_seen = '2026-01-01T00:01:00Z';
  await button.listeners.click();
  assert.equal(elements.get('device-refresh-status').textContent, 'old is checking the list.');
  const busyIcon = versionBadge(elements.get('nodes').children[1]);
  assert.equal(busyIcon.dataset.state, 'updating');
  assert.equal(busyIcon.disabled, true);
  data.nodes[1].update_state = 'idle';
  data.nodes[1].list_status = 'current';
  data.nodes[1].last_seen = '2026-01-01T00:02:00Z';
  await button.listeners.click();
  assert.equal(elements.get('device-refresh-status').textContent, 'old reported: the list is up to date.');
  context.fetch = async (url, options = {}) => {
    requests.push({url, options});
    if (url.endsWith('/settings') && options.method !== 'POST') return {ok:true, json:async () => settingsData};
    return {ok:true, json:async () => url.endsWith('/settings') ? {saved:true} : data};
  };
  await new Promise(setImmediate);
  assert.equal(elements.get('settings-groups').children.length, 1);
  assert.equal(elements.get('settings-checks').children.length, 1);
  assert.equal(elements.get('settings-groups').children[0].children[0].value, 'Pro');
  assert.equal(elements.get('settings-checks').children[0].children[0].checked, true);
  assert.equal(elements.get('easylist-checks').children.length, 2);
  assert.equal(elements.get('easylist-checks').children[0].children[0].checked, true);
  elements.get('easylist-checks').children[1].children[0].checked = true;
  assert.equal(elements.get('allowlist').value, 'example.com');
  assert.equal(elements.get('blocklist').value, 'ads.example.com');
  elements.get('blocklist').value += '\ntracker.example.com';
  await elements.get('settings-form').listeners.submit({preventDefault(){}});
  const saved = requests.findLast(request => request.url.endsWith('/settings') && request.options.method === 'POST');
  assert.deepEqual(JSON.parse(saved.options.body), {hagezi:{multi:'Pro',fake:true},easylist:{ads:true,privacy:true},sources:[],allowlist:['example.com'],blocklist:['ads.example.com','tracker.example.com']});
  assert.match(elements.get('settings-message').textContent, /Settings saved/);
  context.fetch = async (url, options = {}) => { requests.push({url, options}); return {ok: !fail, json: async () => data}; };
  fail = true;
  await button.listeners.click();
  assert.equal(elements.get('device-refresh-status').textContent, 'Could not send device requests.');
  assert.equal(button.disabled, false);
  console.log('Dashboard device refresh checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
