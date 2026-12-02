'use strict';
// node test/finance.test.js — partner finance maths + storage, with an in-memory store.
const assert = require('assert');
const fin = require('../lib/finance');

const mem = {};
const store = {
  kvGet: async (ns, id) => (mem[ns] || {})[id] || null,
  kvList: async (ns) => Object.values(mem[ns] || {}),
  kvPut: async (ns, id, v) => { (mem[ns] = mem[ns] || {})[id] = JSON.parse(JSON.stringify(v)); },
  kvDelete: async (ns, id) => { delete (mem[ns] || {})[id]; },
};
let n = 0;
const ok = (name, c) => { assert.ok(c, name); n++; console.log('  ok ', name); };
const R = (r) => r * 100; // rupees -> paise

(async () => {
  await fin.updateSettings(store, 'a', { nameA: 'Aditya', nameB: 'Rohan', splitA: 50 });
  // Aditya received ₹10,000 and spent ₹3,000; Rohan received ₹2,000 and spent ₹5,000
  await fin.addEntry(store, 'a', { type: 'income', amount: '10,000', date: '2026-11-05', person: 'a', note: 'Customer A' });
  await fin.addEntry(store, 'a', { type: 'expense', amount: 3000, date: '2026-11-06', person: 'a', category: 'Servers & VPS', note: 'InServers mt1' });
  await fin.addEntry(store, 'b', { type: 'income', amount: 2000, date: '2026-12-01', person: 'b', note: 'Customer B' });
  const gcp = await fin.addEntry(store, 'b', { type: 'expense', amount: 5000, date: '2026-12-02', person: 'b', category: 'Servers & VPS', note: 'Google Cloud node' });

  let o = await fin.overview(store, {});
  let s = o.summary;
  ok('income ₹12,000', s.income === R(12000));
  ok('expenses ₹8,000', s.expense === R(8000));
  ok('profit ₹4,000', s.profit === R(4000));
  ok('each share ₹2,000 at 50/50', s.people.a.share === R(2000) && s.people.b.share === R(2000));
  ok('Aditya holds ₹7,000, Rohan −₹3,000', s.people.a.cash === R(7000) && s.people.b.cash === R(-3000));
  ok('settle: Aditya pays Rohan ₹5,000', s.settle && s.settle.from === 'a' && s.settle.to === 'b' && s.settle.amount === R(5000));
  ok('balances are zero-sum', s.people.a.balance + s.people.b.balance === 0);
  ok('monthly rows newest first', s.monthly[0].month === '2026-12' && s.monthly[0].profit === R(-3000) && s.monthly[1].profit === R(7000));

  // period filter: December only — but settle-up stays all-time
  s = (await fin.overview(store, { from: '2026-12-01', to: '2026-12-31' })).summary;
  ok('December: income ₹2,000, expenses ₹5,000, loss ₹3,000', s.income === R(2000) && s.expense === R(5000) && s.profit === R(-3000));
  ok('settle-up still uses all time', s.settle.amount === R(5000));

  // record the settlement -> square
  await fin.addEntry(store, 'a', { type: 'transfer', amount: 5000, date: '2026-12-02', person: 'a', note: 'UPI to Rohan' });
  s = (await fin.overview(store, {})).summary;
  ok('after the transfer nobody owes anything', s.settle === null && s.people.a.balance === 0);
  ok('transfer does not change profit', s.profit === R(4000));

  // 60/40 split with an odd paise amount stays exact
  await fin.updateSettings(store, 'a', { splitA: 60 });
  await fin.addEntry(store, 'b', { type: 'income', amount: '0.01', date: '2026-12-02', person: 'b', note: 'rounding test' });
  s = (await fin.overview(store, {})).summary;
  ok('shares always add up to the profit exactly', s.people.a.allShare + s.people.b.allShare === s.allProfit);

  // edit + soft delete + log
  await fin.editEntry(store, 'a', gcp.id, { type: 'expense', amount: 5500, date: '2026-12-02', person: 'b', category: 'Servers & VPS', note: 'Google Cloud node' });
  o = await fin.overview(store, {});
  ok('edit changes the totals', o.summary.allExpense === R(8500));
  ok('edit is logged with the old value', o.log.some((l) => l.action === 'edited' && l.before && l.before.amount === R(5000)));
  await fin.deleteEntry(store, 'b', gcp.id);
  o = await fin.overview(store, {});
  ok('deleted entry no longer counts', o.summary.allExpense === R(3000));
  ok('deleted entry is kept, marked deleted', o.entries.some((e) => e.id === gcp.id && e.deleted && e.deletedBy === 'b'));
  ok('delete is logged with who did it', o.log.some((l) => l.action === 'deleted' && l.by === 'b' && /Rohan deleted/.test(l.text)));
  await fin.deleteEntry(store, 'a', gcp.id, true);
  ok('restore brings it back', (await fin.overview(store, {})).summary.allExpense === R(8500));

  // validation
  const bad = async (body) => { try { await fin.addEntry(store, 'a', body); return null; } catch (e) { return e; } };
  let e = await bad({ type: 'expense', amount: -5, date: '2026-12-02', person: 'a', note: 'x' });
  ok('negative amount refused', e && e.fields.amount);
  e = await bad({ type: 'income', amount: 100, date: '2026-02-30', person: 'a', note: 'x' });
  ok('impossible date refused', e && e.fields.date);
  e = await bad({ type: 'income', amount: 100, date: '2026-12-02', person: 'a' });
  ok('payment without a note refused (traceability)', e && e.fields.note);
  e = await bad({ type: 'expense', amount: 100, date: '2026-12-02', person: 'z', note: 'x' });
  ok('unknown person refused', e && e.fields.person);

  // partner password + owner-only settings
  ok('no partner login yet', (await fin.verifyPartner(store, 'whatever')) === null);
  await fin.updateSettings(store, 'a', { partnerPassword: 'rohan-secret-1' });
  ok('partner password works', (await fin.verifyPartner(store, 'rohan-secret-1')) === 1);
  ok('wrong partner password refused', (await fin.verifyPartner(store, 'nope')) === null);
  let denied = null;
  try { await fin.updateSettings(store, 'b', { splitA: 10 }); } catch (err) { denied = err; }
  ok('partner cannot change settings', denied && denied.status === 403);
  await fin.updateSettings(store, 'a', { partnerPassword: 'new-password-2' });
  ok('changing the password bumps the version (old sessions end)', (await fin.verifyPartner(store, 'new-password-2')) === 2);
  ok('settings never expose the hash', !('partnerHash' in (await fin.overview(store, {})).settings));

  console.log(`\nAll ${n} finance checks passed.`);
})().catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
