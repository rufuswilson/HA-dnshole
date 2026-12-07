const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor() { this.dataset = {}; this.listeners = {}; this.textContent = ''; this.disabled = false; this.children = []; this.attributes = {}; }
  addEventListener(type, callback) { this.listeners[type] = callback; }
  querySelectorAll() { return []; }
  replaceChildren(...children) { this.children = children; }
  append(...children) { this.children.push(...children); }
  setAttribute(name, value) { this.attributes[name] = value; }
  remove() {}
  removeAttribute(name) { delete this.attributes[name]; }
  showModal() { this.open = true; }
  close() { this.open = false; }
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
  assert.equal(elements.get('hash-warning').hidden, true);
  for (const format of ['fnv40', 'fnv64']) {
    elements.get('package-type').value = format;
    elements.get('package-type').listeners.change();
    assert.equal(elements.get('hash-warning').hidden, false);
  }
  elements.get('package-type').value = 'names';
  elements.get('package-type').listeners.change();
  assert.equal(elements.get('hash-warning').hidden, true);
  assert.equal(requests.length, 2);
  assert.equal(elements.get('refresh-label').textContent, 'Create list');
  assert.equal(elements.get('status-description').textContent, '');
  data.sources = [{name:'First', state:'ok', count:1234}, {name:'Second', state:'processing'}, {name:'Third', state:'pending'}];
  await elements.get('refresh-devices').listeners.click();
  const sourceRows = elements.get('sources').children;
  assert.deepEqual(sourceRows.map(row => row.dataset.state), ['ok', 'processing', 'pending']);
  assert.deepEqual(sourceRows.map(row => row.children[2].textContent), ['1,234 new domains', 'Processing…', 'Waiting']);
  data.sources = [];
  requests.length = 2;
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
  assert.equal(elements.get('refresh-label').textContent, 'Refresh blocklist');
  data.manifest = {count: 1, size: 100, version: 'abc', sha256: 'a'.repeat(64), url: 'http://example/list'};
  data.nodes = [
    {node: 'up-to-date', partitions: [{name: 'ota_0', type: 0, size: 4096, offset: 65536, encrypted:true}, {name: 'dnshole_a', type: 1, size: 1024, offset: 4096}], firmware: {offset: 65536, size: 2048}, list_storage: {offset: 4096, size: 669}, fits: true, capacity: 512, list_version: 'a'.repeat(24), list_status: 'current', component_version:'0.1.0', component_upgrade_available:false, list_installed_at:1767225600, can_update: true, last_seen: '2026-01-01T00:00:00Z'},
    {node: 'old', partitions: [], capacity: 100, fits: true, list_version: 'b'.repeat(24), list_status: 'obsolete', component_version:'0.0.9', component_upgrade_available:true, latest_component_version:'0.1.0', can_update: true, last_seen: '2026-01-01T00:00:00Z'},
    {node: 'unknown', partitions: [], list_version: null, list_status: 'unknown', last_seen: '2026-01-01T00:00:00Z'},
  ];
  await button.listeners.click();
  const rows = elements.get('nodes').children;
  const indicators = row => row.children[1].children;
  const versionBadge = row => indicators(row)[0];
  assert.equal(rows[0].className, 'card device-card');
  assert.equal(rows[0].children[0].children[0].textContent, 'up-to-date');
  assert.deepEqual(rows[0].children[2].children.map(item => item.textContent), ['List: up-to-date', 'Firmware: up-to-date']);
  assert.equal(rows[0].children[2].children[0].dataset.state, 'fit');
  assert.equal(rows[0].children[2].children[1].dataset.state, 'fit');
  assert.deepEqual(rows[1].children[2].children.map(item => item.textContent), ['List: out of date', 'Firmware: obsolete']);
  assert.equal(rows[2].children[2].children[0].textContent, 'List: unknown');
  assert.equal(rows[2].children[2].children[1].textContent, 'Firmware: unknown');
  assert.equal(rows[2].children[2].children[1].dataset.state, 'unknown');
  data.nodes[2].list_status = 'absent';
  await button.listeners.click();
  assert.equal(elements.get('nodes').children[2].children[2].children[0].textContent, 'List: absent');
  assert.equal(elements.get('nodes').children[2].children[4].children[1].children[1].textContent, 'absent');
  assert.equal(elements.get('nodes').children[2].children[4].children[2].textContent, 'List partition usage: absent');
  assert.equal(elements.get('nodes').children[2].children[4].children[4].textContent, 'List last updated: absent');
  data.nodes[2].update_state = 'updating';
  await button.listeners.click();
  assert.equal(elements.get('nodes').children[2].children[2].children[0].textContent, 'List: updating');
  assert.equal(elements.get('nodes').children[2].children[4].children[1].children[1].textContent, 'absent');
  data.nodes[2].update_state = 'idle'; data.nodes[2].list_status = 'unknown';
  assert.equal(rows[2].children[4].children.at(-2).children[0].textContent, 'Unavailable');
  assert.equal(rows[2].children[5].children[1].textContent, 'Last IP: Unknown');
  data.nodes[0].component_upgrade_available = true;
  await button.listeners.click();
  assert.deepEqual(elements.get('nodes').children[0].children[2].children.map(item => item.textContent), ['List: up-to-date', 'Firmware: obsolete']);
  assert.equal(elements.get('nodes').children[0].children[2].children[0].dataset.state, 'fit');
  assert.equal(elements.get('nodes').children[0].children[2].children[1].dataset.state, 'too-large');
  data.nodes[0].component_upgrade_available = false;
  const details = rows[0].children[4];
  assert.equal(details.children[0].textContent, 'Details');
  const partitions = details.children.at(-2).children;
  assert.deepEqual(partitions[0].children.map(item => item.textContent), ['ota_0', '4,096 bytes']);
  assert.equal(partitions[0].children[0].children[0].attributes['aria-label'], 'Encrypted');
  assert.deepEqual(partitions[1].children.map(item => item.textContent), ['dnshole_a', '1,024 bytes']);
  assert.equal(partitions[1].children[0].children.length, 0);
  assert.equal(details.children[1].children[0].textContent, 'List version: ');
  assert.equal(details.children[1].children[1].textContent, 'a'.repeat(24));
  assert.equal(details.children[1].children[1].dataset.state, 'current');
  assert.equal(rows[1].children[4].children[2].children[1].dataset.state, 'obsolete');
  assert.equal(rows[2].children[4].children[1].children[1].dataset.state, 'unavailable');
  assert.equal(rows[2].children[4].children[5].children[1].textContent, 'unavailable');
  assert.equal(rows[2].children[4].children[5].children[1].dataset.state, 'unavailable');
  assert.match(details.children[4].textContent, /^List last updated: (?!Unknown).+/);
  assert.equal(details.children[5].children[0].textContent, 'DNShole version: ');
  assert.equal(details.children[5].children[1].textContent, '0.1.0');
  assert.equal(details.children[5].children[1].dataset.state, 'current');
  assert.equal(rows[1].children[4].children[6].children[1].textContent, '0.0.9');
  assert.equal(rows[1].children[4].children[6].children[1].dataset.state, 'obsolete');
  assert.equal(rows[0].children[5].children[0].children[0].textContent, 'Last report: ');
  assert.equal(rows[0].children[5].children[0].children[1].dataset.stale, undefined);
  assert.equal(indicators(rows[0]).length, 2);
  assert.equal(indicators(rows[0])[1].dataset.state, 'fit');
  assert.equal(indicators(rows[1])[1].dataset.state, 'too-large');
  assert.equal(indicators(rows[2])[1].dataset.state, 'unknown');
  assert.equal(rows[0].children[3].hidden, true);
  indicators(rows[0])[1].listeners.click();
  assert.equal(rows[0].children[3].hidden, false);
  assert.match(rows[0].children[3].textContent, /reinstall the device from ESPHome/);
  assert.equal(indicators(rows[0])[1].attributes['aria-expanded'], 'true');
  indicators(rows[0])[1].listeners.click();
  assert.equal(rows[0].children[3].hidden, true);
  assert.match(indicators(rows[1])[1].attributes['aria-label'], /DNShole version: 0.0.9/);
  assert.equal(details.children[7].textContent, 'Partitions');
  assert.equal(details.children[2].textContent, 'List partition usage: unavailable');
  assert.equal(details.children[3].textContent, 'PSRAM usage: unavailable');
  assert.equal(details.children[6].textContent, 'Firmware size: 0.00 MiB (0.00 MiB free)');
  assert.equal(rows[2].children[4].children[2].textContent, 'List partition usage: unavailable');
  assert.equal(rows[2].children[4].children[6].textContent, 'Firmware size: unavailable');
  assert.equal(rows[1].children[4].children[1].className, 'new-list-size');
  assert.equal(rows[1].children[4].children[2].className, 'list-version');
  assert.equal(rows[1].children[4].children[3].className, 'list-slot-usage');
  assert.equal(rows[1].children[4].children[1].children[1].textContent, '100% of update slot');
  assert.equal(rows[1].children[4].children[1].children[1].dataset.state, 'warning');
  assert.equal(rows[0].children[4].children.some(child => child.className === 'new-list-size'), false);
  assert.equal(rows[2].children[4].children.some(child => child.className === 'new-list-size'), false);
  for (const [size, expected] of [[90, 'fit'], [91, 'warning'], [100, 'warning'], [101, 'error']]) {
    data.manifest.size = size;
    await button.listeners.click();
    const estimate = elements.get('nodes').children[1].children[4].children.find(child => child.className === 'new-list-size');
    assert.equal(estimate.children[1].dataset.state, expected);
    const state = elements.get('nodes').children[1].children[2];
    assert.equal(state.children.some(child => child.textContent === 'List: new list too large'), size > 100);
    if (size > 100) {
      assert.match(versionBadge(elements.get('nodes').children[1]).children[0].innerHTML, /M6 6l12 12/);
      assert.equal(state.children[0].textContent, 'List: new list too large');
      assert.equal(state.children[0].dataset.state, 'too-large');
      assert.equal(state.children.some(child => child.textContent === 'List: out of date'), false);
      assert.equal(state.children[1].textContent, 'Firmware: obsolete');
    }
  }
  data.nodes[1].dns_capacity_error = 'dns_buffers';
  await button.listeners.click();
  let capacityNode = elements.get('nodes').children[1];
  assert.equal(capacityNode.children[2].children.at(-1).textContent, 'DNS capacity error');
  assert.match(capacityNode.children[4].children.find(child => child.className === 'dns-capacity-note').textContent, /DNS buffers could not be allocated/);
  data.nodes[1].dns_capacity_error = 'udp_sockets';
  await button.listeners.click();
  capacityNode = elements.get('nodes').children[1];
  assert.match(capacityNode.children[4].children.find(child => child.className === 'dns-capacity-note').textContent, /lwIP socket limit/);
  data.nodes[1].dns_capacity_error = 'tcp_sockets';
  await button.listeners.click();
  capacityNode = elements.get('nodes').children[1];
  assert.match(capacityNode.children[4].children.find(child => child.className === 'dns-capacity-note').textContent, /TCP socket capacity/);
  data.nodes[1].stale = true;
  await button.listeners.click();
  capacityNode = elements.get('nodes').children[1];
  assert.equal(capacityNode.children[4].children.some(child => child.className === 'dns-capacity-note'), false);
  data.nodes[1].stale = false; delete data.nodes[1].dns_capacity_error;
  data.nodes[1].update_prerequisites = ['list_partition_encrypted'];
  data.nodes[1].can_refresh = true; data.nodes[1].can_update = false;
  await button.listeners.click();
  let blocked = elements.get('nodes').children[1];
  assert.deepEqual(blocked.children[2].children.map(child => child.textContent), ['Encrypted partition detected']);
  assert.equal(blocked.children[2].children[0].dataset.state, 'too-large');
  assert.equal(blocked.children[4].children.find(child => child.className === 'prerequisite-note').textContent, 'List updates unavailable: DNShole data partition is encrypted.');
  assert.equal(versionBadge(blocked).disabled, true);
  assert.equal(versionBadge(blocked).dataset.state, 'too-large');
  assert.equal(versionBadge(blocked).dataset.encrypted, 'true');
  assert.match(versionBadge(blocked).title, /partition is encrypted/);
  data.nodes[1].update_prerequisites = []; data.nodes[1].partitions = [{name:'dnshole', type:1, size:200, offset:4096, encrypted:true}];
  await button.listeners.click();
  assert.equal(elements.get('nodes').children[1].children[2].children[0].textContent, 'Encrypted partition detected');
  assert.equal(versionBadge(elements.get('nodes').children[1]).dataset.state, 'too-large');
  assert.equal(versionBadge(elements.get('nodes').children[1]).disabled, true);
  data.nodes[1].partitions = [];
  data.nodes[1].update_prerequisites = []; data.nodes[1].can_refresh = false;
  await button.listeners.click();
  blocked = elements.get('nodes').children[1];
  assert.match(blocked.children[4].children.find(child => child.className === 'prerequisite-note').textContent, /On-demand requests unavailable/);
  assert.equal(blocked.children[2].children.some(child => child.textContent.includes('updates unavailable')), false);
  data.nodes[1].update_prerequisites = null; data.nodes[1].can_refresh = true; data.nodes[1].can_update = true;
  data.nodes[1].update_state = 'error'; data.nodes[1].update_error = 'manifest_fetch';
  await button.listeners.click();
  let failedNode = elements.get('nodes').children[1];
  assert.equal(failedNode.children[4].children.find(child => child.className === 'prerequisite-note').textContent, 'Last update failed: Could not fetch the manifest.');
  assert.match(versionBadge(failedNode).title, /Could not fetch the manifest/);
  for (const [code, message] of Object.entries({
    publisher_key_invalid: 'The configured publisher public key is invalid',
    manifest_signature: 'Manifest signature verification failed; check the publisher key and manifest',
    manifest_replay: 'Manifest rejected by replay protection; check the publication sequence',
    replay_state_read: 'Could not open or read replay protection state from device storage',
    replay_state_write: 'Could not save replay protection state to device storage',
    manifest_crypto: 'A manifest cryptographic operation failed',
  })) {
    data.nodes[1].update_error = code;
    await button.listeners.click();
    failedNode = elements.get('nodes').children[1];
    assert.equal(failedNode.children[4].children.find(child => child.className === 'prerequisite-note').textContent, 'Last update failed: ' + message + '.');
    assert.match(versionBadge(failedNode).title, new RegExp(message));
  }
  data.nodes[1].update_error = 'future_reason';
  await button.listeners.click();
  assert.match(elements.get('nodes').children[1].children[4].children.find(child => child.className === 'prerequisite-note').textContent, /Unrecognized failure: future_reason/);
  data.nodes[1].update_state = 'idle'; data.nodes[1].update_error = null;
  data.nodes[1].capacity = null; data.nodes[1].fits = null;
  await button.listeners.click();
  assert.equal(elements.get('nodes').children[1].children[4].children.find(child => child.className === 'new-list-size').children[1].textContent, 'update slot capacity unavailable');
  assert.equal(elements.get('nodes').children[1].children[4].children.some(child => child.textContent === 'New list too large'), false);
  data.nodes[1].stale = true;
  await button.listeners.click();
  assert.deepEqual(elements.get('nodes').children[1].children[2].children.map(item => item.textContent), ['Stale report']);
  assert.equal(elements.get('nodes').children[1].children[2].children[0].dataset.state, 'unknown');
  assert.match(versionBadge(elements.get('nodes').children[1]).title, /stale report/);
  assert.match(indicators(elements.get('nodes').children[1])[1].title, /stale report/);
  assert.equal(elements.get('nodes').children[1].children[5].children[0].children[1].dataset.stale, 'true');
  data.nodes[1].likely_offline = true;
  await button.listeners.click();
  assert.deepEqual(elements.get('nodes').children[1].children[2].children.map(item => item.textContent), ['Offline']);
  assert.equal(elements.get('nodes').children[1].children[2].children[0].dataset.state, 'offline');
  assert.equal(indicators(elements.get('nodes').children[1])[0].dataset.state, 'offline');
  assert.equal(indicators(elements.get('nodes').children[1])[1].dataset.state, 'offline');
  assert.equal(indicators(elements.get('nodes').children[1])[0].children.length, 0);
  assert.equal(indicators(elements.get('nodes').children[1])[1].children.length, 0);
  assert.equal(elements.get('nodes').children[1].children[5].children[0].children[1].dataset.stale, undefined);
  assert.doesNotMatch(elements.get('nodes').children[1].children[4].children.at(-2).children.map(item => item.textContent).join(' '), /last reported|running firmware/);
  assert.equal(elements.get('nodes').children[1].children[4].children.some(child => child.className === 'new-list-size'), false);
  data.nodes[1].stale = false; data.nodes[1].likely_offline = false; data.nodes[1].capacity = 100; data.nodes[1].fits = true; data.manifest.size = 100;
  assert.match(versionBadge(rows[0]).innerHTML, /M9 6h11/);
  assert.equal(versionBadge(rows[0]).dataset.state, 'fit');
  assert.match(versionBadge(rows[0]).title, /up to date/);
  assert.match(versionBadge(rows[0]).title, /up to date\nClick to check for the published list and download it if different/);
  assert.equal(versionBadge(rows[1]).dataset.state, 'too-large');
  assert.match(versionBadge(rows[1]).children[0].innerHTML, /M20 7v5h-5/);
  assert.match(indicators(rows[1])[1].children[0].innerHTML, /M20 7v5h-5/);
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
  const detailedResults = elements.get('test-result').children[0].children.map(item => item.textContent);
  assert.equal(detailedResults.length, 5);
  assert.match(detailedResults[0], /NXDOMAIN for example.com \(AAAA\)/);
  assert.match(detailedResults[1], /Published list matches example.com exactly/);
  assert.match(detailedResults[2], /device last reported a different list/);
  assert.match(detailedResults[3], /source A, source B/);
  assert.match(detailedResults[4], /was allowlisted/);
  elements.get('test-detailed').checked = false;
  await elements.get('test-form').listeners.submit({preventDefault() {}});
  assert.equal(JSON.parse(requests.filter(request => request.url.endsWith('/test-domain')).at(-1).options.body).detailed, false);
  assert.equal(elements.get('test-result').children[0].children.length, 1);
  assert.match(elements.get('test-result').children[0].children[0].textContent, /NXDOMAIN/);
  await versionBadge(rows[1]).listeners.click();
  const targeted = requests.find(request => request.url.endsWith('/update-device'));
  assert.equal(targeted.options.method, 'POST');
  assert.equal(JSON.parse(targeted.options.body).node, 'old');
  assert.match(elements.get('device-refresh-status').textContent, /List check requested from old/);
  data.nodes[1].update_state = 'updating';
  data.nodes[1].update_progress = {stage:'downloading', percent:42};
  data.nodes[1].last_seen = '2026-01-01T00:01:00Z';
  await button.listeners.click();
  assert.equal(elements.get('device-refresh-status').textContent, 'old is checking the list.');
  const busyIcon = versionBadge(elements.get('nodes').children[1]);
  assert.equal(busyIcon.dataset.state, 'updating');
  assert.equal(elements.get('nodes').children[1].children[2].children[0].textContent, 'List: updating · downloading 42%');
  assert.match(busyIcon.title, /downloading 42%/);
  assert.equal(elements.get('nodes').children[1].children[2].children[0].dataset.state, 'updating');
  assert.equal(busyIcon.disabled, true);
  data.nodes[1].update_progress = {stage:'verifying'};
  await button.listeners.click();
  assert.equal(elements.get('nodes').children[1].children[2].children[0].textContent, 'List: updating · verifying');
  data.nodes[1].update_state = 'idle';
  data.nodes[1].update_progress = null;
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
  elements.get('package-type').value = 'fnv40';
  data.refreshing = true;
  await elements.get('settings-form').listeners.submit({preventDefault(){}});
  const saved = requests.findLast(request => request.url.endsWith('/settings') && request.options.method === 'POST');
  assert.deepEqual(JSON.parse(saved.options.body), {hagezi:{multi:'Pro',fake:true},easylist:{ads:true,privacy:true},sources:[],allowlist:['example.com'],blocklist:['ads.example.com','tracker.example.com'],package_type:'fnv40'});
  assert.equal(elements.get('settings-message').textContent, 'Refreshing the list…');
  assert.equal(elements.get('save-settings').disabled, true);
  data.refreshing = false; data.settings_published = true; data.last_refresh_succeeded = true;
  await button.listeners.click();
  assert.equal(elements.get('settings-message').textContent, 'List updated.');
  assert.equal(elements.get('save-settings').disabled, false);
  data.refreshing = true; data.settings_published = false;
  await elements.get('settings-form').listeners.submit({preventDefault(){}});
  data.refreshing = false; data.settings_published = true; data.last_refresh_succeeded = false; data.error = 'Source unavailable';
  await button.listeners.click();
  assert.match(elements.get('settings-message').textContent, /Refresh failed: Source unavailable/);
  assert.equal(elements.get('save-settings').disabled, false);
  context.fetch = async (url, options = {}) => { requests.push({url, options}); return {ok: !fail, json: async () => data}; };
  fail = true;
  await button.listeners.click();
  assert.equal(elements.get('device-refresh-status').textContent, 'Could not send device requests.');
  assert.equal(button.disabled, false);
  fail = false;
  const remove = elements.get('nodes').children[0].children[4].children.at(-1);
  assert.equal(remove.textContent, 'Remove device');
  const before = requests.length;
  await remove.listeners.click();
  assert.equal(elements.get('remove-dialog').open, true);
  assert.match(elements.get('remove-description').textContent, /up-to-date.*reappear/);
  elements.get('cancel-remove').listeners.click();
  assert.equal(elements.get('remove-dialog').open, false);
  assert.equal(requests.length, before);
  remove.listeners.click();
  context.fetch = async (url, options = {}) => {
    requests.push({url, options});
    if (url.endsWith('/remove-device')) data.nodes = data.nodes.filter(node => node.node !== JSON.parse(options.body).node);
    return {ok:true, json:async () => data};
  };
  await elements.get('confirm-remove').listeners.click();
  assert.equal(elements.get('remove-dialog').open, false);
  const removal = requests.findLast(request => request.url.endsWith('/remove-device'));
  assert.equal(removal.options.method, 'POST');
  assert.equal(JSON.parse(removal.options.body).node, 'up-to-date');
  assert.equal(elements.get('nodes').children.length, 2);
  assert.match(elements.get('device-refresh-status').textContent, /removed.*reappear/);
  const secondRemove = elements.get('nodes').children[0].children[4].children.at(-1);
  secondRemove.listeners.click();
  context.fetch = async () => ({ok:false});
  await elements.get('confirm-remove').listeners.click();
  assert.equal(elements.get('remove-dialog').open, false);
  assert.equal(elements.get('confirm-remove').disabled, false);
  assert.match(elements.get('device-refresh-status').textContent, /Could not remove/);
  context.fetch = async (url, options = {}) => { requests.push({url, options}); return {ok:true, json:async () => data}; };
  for (const [usage, expected] of [[{capacity: 0, used: 0, free: 0, list: 0, largest_free: 0, copies: 0}, 'no PSRAM'], [{capacity: 100, used: 80, free: 20, list: 60, largest_free: 15, copies: 1}, '80% (1 copy)'], [{capacity: 100, used: 80, free: 20, list: 60, largest_free: 15, copies: 2}, '80% (2 copies)'], [{capacity: 100, used: 80, free: 20, list: 60, largest_free: 15}, '80%']]) {
    data.nodes[0].psram_space = usage;
    await button.listeners.click();
    const details = elements.get('nodes').children[0].children[4];
    assert.ok(details.children.some(child => child.textContent === 'PSRAM usage: ' + expected));
    assert.ok(details.children.some(child => child.textContent.startsWith('PSRAM usage: ') && child.title === 'Reserved: ' + (usage.used - usage.list).toLocaleString() + ' bytes\nUsed: ' + usage.list.toLocaleString() + ' bytes\nFree: ' + usage.largest_free.toLocaleString() + ' bytes' + (usage.free > usage.largest_free ? '\nFragmented memory!' : '')));
    assert.ok(!details.children.some(child => child.textContent.startsWith('List copy mode:')));
  }
  for (const [size, usage, expected] of [[0, {size: 0, capacity: 0}, 'No PSRAM'], [0, {size: 0, capacity: 100}, '100 bytes'], [0, null, 'Unavailable'], [262144, {size: 786432, capacity: 1107552}, '1,107,552 bytes']]) {
    data.nodes[0].psram_largest_free_block = size;
    data.nodes[0].list_psram = usage;
    await button.listeners.click();
    const partitions = elements.get('nodes').children[0].children[4].children.at(-2).children;
    assert.ok(partitions.some(row => row.children[0].textContent === 'PSRAM' && row.children[1].textContent === expected));
    assert.ok(partitions.some(row => row.children[0].textContent === 'PSRAM' && row.title.includes('Largest free contiguous block: ' + size.toLocaleString() + ' bytes')));
  }
  data.nodes[0].psram_space = {capacity: 100, used: 50, free: 50, list: 60, largest_free: 40};
  await button.listeners.click();
  assert.ok(elements.get('nodes').children[0].children[4].children.some(child => child.textContent.startsWith('PSRAM usage:') && child.title === 'Reserved: unavailable\nUsed: unavailable\nFree: 40 bytes\nFragmented memory!'));
  data.nodes[0].psram_space = null;
  data.nodes[0].psram_largest_free_block = 262144;
  await button.listeners.click();
  assert.ok(elements.get('nodes').children[0].children[4].children.some(child => child.textContent === 'PSRAM usage: unavailable' && child.title === 'Reserved: unavailable\nUsed: unavailable\nFree: 262,144 bytes'));
  data.nodes[0].list_flash_space = {capacity: 1024, reserved: 768, reclaimable: 256, copies: 2};
  await button.listeners.click();
  assert.ok(elements.get('nodes').children[0].children[4].children.some(child => child.textContent === 'List partition usage: 75% (2 copies)' && child.title === 'Used: 768 bytes\nFree: 256 bytes'));
  console.log('Dashboard device refresh checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
