'use strict';
// node test/vault.test.js — the Credentials store: one list of every login, usage, safety.
process.env.ENCRYPTION_KEY = 'test-key-for-vault-tests';
const assert = require('assert');
const box = require('../lib/secretbox');
const vault = require('../lib/vault');

const mem = {};
const store = {
  kvGet: async (ns, id) => (mem[ns] || {})[id] || null,
  kvList: async (ns) => Object.values(mem[ns] || {}),
  kvPut: async (ns, id, v) => {
    (mem[ns] = mem[ns] || {})[id] = JSON.parse(JSON.stringify(v));
  },
  kvDelete: async (ns, id) => {
    delete (mem[ns] || {})[id];
  },
};
let n = 0;
const ok = (name, c) => {
  assert.ok(c, name);
  n++;
  console.log('  ok ', name);
};
const key = (t) => box.encrypt(`-----BEGIN KEY ${t}-----`);

(async () => {
  // logins the panel already had before the Credentials page
  await store.kvPut('wg_hubs', 'hub1', { id: 'hub1', name: 'Magic Transit', host: '2.27.157.201', sshPort: 22, sshKey: key('hub') });
  await store.kvPut('wg_nodes', 'n1', { id: 'n1', name: 'adv1', host: '87.76.191.230', sshPort: 22, sshKey: key('node') });
  await store.kvPut('dg_gateways', 'gw1', { id: 'gw1', name: 'mt1 gate', host: '2.27.157.201', sshPort: 22, hubId: 'hub1', sshKey: null });
  await store.kvPut('dg_gateways', 'gw2', { id: 'gw2', name: 'aegis gate', host: '5.5.5.5', sshPort: 2222, sshKey: key('gw2') });
  await store.kvPut('sh_meta', 'settings', { panelSsh: { host: '34.131.69.55', port: 22, dir: '/var/www/pterodactyl', sshKey: key('panel') } });
  await store.kvPut('sh_nodes', '1', { pteroId: 1, name: 'Google-1', ssh: { host: '34.131.69.55', port: 22, sshKey: key('n') } });

  let list = await vault.listServers(store);
  const at = (host) => list.find((x) => x.host === host);
  ok('every existing login is listed, one row per server', list.length === 4 && at('2.27.157.201') && at('87.76.191.230') && at('5.5.5.5') && at('34.131.69.55'));
  ok('a server used by two features shows both', at('2.27.157.201').usedBy.includes('Tunnel hub “Magic Transit”') && at('2.27.157.201').usedBy.includes('DreamGate “mt1 gate”'));
  ok('Protection logins are listed with what they do', at('34.131.69.55').usedBy.some((u) => /Pterodactyl panel/.test(u)) && at('34.131.69.55').usedBy.some((u) => /firewall for node “Google-1”/.test(u)));
  ok('the SSH port of each login is kept', at('5.5.5.5').port === 2222);

  // a server added on the Credentials page takes over its row
  await store.kvPut('cred_servers', 'srvA', { id: 'srvA', name: 'Google node', host: '34.131.69.55', port: 22, sshKey: key('cred'), detected: { panel: true, wings: true, os: 'Ubuntu 22.04' } });
  list = await vault.listServers(store);
  ok('a login added here is preferred for that server', at('34.131.69.55').ref === 'm:srvA' && at('34.131.69.55').source === 'credentials' && at('34.131.69.55').detected.panel);
  const l = await vault.loginRecord(store, 'hub:hub1');
  ok('any listed login can be used by reference', l.host === '2.27.157.201' && box.decrypt(l.sshKey) === '-----BEGIN KEY hub-----');
  let threw = await vault.loginRecord(store, 'm:nope').then(() => null, (e) => e.message);
  ok('an unknown reference gives a clear error', /no longer exists/.test(threw));

  // safety
  await store.kvPut('dg_gateways', 'gw3', { id: 'gw3', name: 'new gate', host: '34.131.69.55', sshPort: 22, credRef: 'm:srvA', sshKey: key('cred') });
  threw = await vault.removeServer(store, 'm:srvA', () => {}).then(() => null, (e) => e.message);
  ok('a login still used by a gateway can’t be removed', /Still used by DreamGate “new gate”/.test(threw));
  threw = await vault.removeServer(store, 'hub:hub1', () => {}).then(() => null, (e) => e.message);
  ok('logins owned by a tunnel/gateway are removed there, not here', /remove it there/.test(threw));
  list = await vault.listServers(store);
  ok('a gateway using a saved login doesn’t add a duplicate row', list.filter((x) => x.host === '34.131.69.55').length === 1);

  // detection parsing
  const d = vault.parseDetect('os=Ubuntu 24.04 LTS\npanel=1\nwings=1\ndocker=1\nips=10.160.0.2 34.131.69.55 \n');
  ok('what runs on a server is read from the probe', d.panel && d.wings && d.docker && !d.dreamgate && d.os === 'Ubuntu 24.04 LTS' && d.ips.join() === '10.160.0.2,34.131.69.55');

  threw = await vault.saveCloudflare(store, { token: 'short' }, () => {}).then(() => null, (e) => e.message);
  ok('a malformed Cloudflare token is refused before any request', /doesn’t look like/.test(threw));
  ok('no Cloudflare token saved yet', (await vault.cloudflareToken(store)) === null);

  // ---- categories: Magic Transit VPS / Nodes / Panel ----
  list = await vault.listServers(store);
  ok('older logins land in the right category', at('2.27.157.201').roles.includes('shield') && at('87.76.191.230').roles.includes('node'));
  ok('older server: sections come from what uses it, not from installed software', at('34.131.69.55').roles.includes('panel') && at('34.131.69.55').roles.includes('node'));
  // the Magic Transit VPS runs Wings too (it used to be a node): it must NOT show up under Nodes
  await store.kvPut('cred_servers', 'srvMT', { id: 'srvMT', name: 'mt1.dreamnodes.cloud', host: '2.27.157.201', port: 22, sshKey: key('mt'), detected: { wings: true, dreamgate: true, wireguard: true } });
  list = await vault.listServers(store);
  ok('a DreamGate / hub machine is only a Magic Transit VPS, even with Wings installed', at('2.27.157.201').roles.join() === 'shield');
  await vault.setRoles(store, 'm:srvMT', ['shield', 'node'], () => {});
  list = await vault.listServers(store);
  ok('you can still put it under Nodes yourself', at('2.27.157.201').roles.sort().join() === 'node,shield');
  await vault.setRoles(store, 'm:srvMT', ['shield'], () => {});
  await store.kvDelete('cred_servers', 'srvMT');
  list = await vault.listServers(store);
  // taking a category off a server saved before categories existed keeps the others
  await vault.setRole(store, 'm:srvA', 'panel', false, () => {});
  const kept = (await store.kvGet('cred_servers', 'srvA')).roles;
  ok('taking an older server out of one section keeps it in the others', !kept.includes('panel') && kept.includes('node') && kept.includes('shield'));
  // the same machine as a node can be the panel too: adding it again just adds the category
  await store.kvPut('cred_servers', 'srvA', { ...(await store.kvGet('cred_servers', 'srvA')), roles: ['node'] });
  const again = await vault.addServer(store, { role: 'panel', host: '34.131.69.55', name: 'x' }, () => {});
  list = await vault.listServers(store);
  ok('adding a saved server under Panel needs no password and keeps it a node', again.existing && at('34.131.69.55').roles.sort().join() === 'node,panel');
  threw = await vault.addServer(store, { host: '9.9.9.9', password: 'x' }, () => {}).then(() => null, (e) => e.message);
  ok('a server must be added under a category', /Magic Transit VPS, Nodes or Panel/.test(threw));
  // a login a tunnel already had becomes a Credentials entry without a password (unreachable here: saved anyway)
  await store.kvPut('wg_nodes', 'n2', { id: 'n2', name: 'local', host: '127.0.0.1', sshPort: 1, sshKey: key('local') });
  const ad = await vault.addServer(store, { role: 'node', host: '127.0.0.1' }, () => {});
  list = await vault.listServers(store);
  ok('re-using a tunnel’s login as a node: same key, no password, listed under Nodes', ad.ref.startsWith('m:') && at('127.0.0.1').roles.join() === 'node' && box.decrypt((await store.kvGet('cred_servers', ad.ref.slice(2))).sshKey) === '-----BEGIN KEY local-----');
  await vault.setRole(store, ad.ref, 'node', false, () => {});
  list = await vault.listServers(store);
  ok('taking its last category off forgets the entry, the tunnel keeps its own login', !(await store.kvGet('cred_servers', ad.ref.slice(2))) && at('127.0.0.1').source === 'tunnel node');
  threw = await vault.setRole(store, 'm:srvA', 'node', false, () => {}).then((x) => x, (e) => e.message);
  ok('dropping one of two categories keeps the server', (await store.kvGet('cred_servers', 'srvA')).roles.join() === 'panel');

  console.log(`\nAll ${n} credentials checks passed.`);
})().catch((e) => {
  console.error('\nTEST FAILED:', e.stack || e.message);
  process.exit(1);
});
