'use strict';
// Partner finance: both partners record expenses they paid and customer payments they
// received. The dashboard works out total profit/loss, each partner's share, who holds
// how much of the business's money, and who owes whom to settle up.
//
// Money is stored in PAISE (integer) so sums never drift. Nothing is hard-deleted:
// deleting marks the entry deleted, and every add/edit/delete goes to an activity log.
//
//   profit            = income − expenses
//   share(p)          = profit × split(p)
//   cash with p       = received(p) − spent(p) − transfers sent(p) + transfers received(p)
//   balance(p)        = share(p) − cash with p      (> 0: p is owed money, < 0: p owes)

const crypto = require('crypto');

const NS_ENTRIES = 'fin_entries';
const NS_META = 'fin_meta';
const NS_LOG = 'fin_log';
const PEOPLE = ['a', 'b']; // a = owner (admin password), b = partner (own password)

const CATEGORIES = {
  expense: ['Servers & VPS', 'DDoS protection', 'Domains', 'Software & licences', 'Marketing & ads', 'Payment fees', 'Refunds to customers', 'Other'],
  income: ['Customer payment', 'Other income'],
  transfer: ['Settlement'],
};

class FinError extends Error {
  constructor(message, fields, status = 400) {
    super(message);
    this.status = status;
    this.fields = fields;
  }
}

const DEFAULT_SETTINGS = { names: { a: 'Aditya', b: 'Basu' }, splitA: 50, partnerHash: null, partnerSalt: null, partnerVer: 0 };

async function getSettings(store) {
  const s = (await store.kvGet(NS_META, 'settings')) || {};
  const names = { ...DEFAULT_SETTINGS.names, ...(s.names || {}) };
  // the old placeholder names were never real names: show Aditya / Basu instead
  if (!names.a || names.a === 'Owner') names.a = DEFAULT_SETTINGS.names.a;
  if (!names.b || names.b === 'Partner') names.b = DEFAULT_SETTINGS.names.b;
  return { ...DEFAULT_SETTINGS, ...s, names };
}

function publicSettings(s) {
  return { names: s.names, splitA: s.splitA, splitB: 100 - s.splitA, partnerLogin: Boolean(s.partnerHash) };
}

// ---------- partner password ----------
function hashPassword(pw, salt) {
  return crypto.scryptSync(String(pw), salt, 32).toString('hex');
}
async function verifyPartner(store, pw) {
  const s = await getSettings(store);
  if (!s.partnerHash || !pw) return null;
  const h = hashPassword(pw, s.partnerSalt);
  const ok = crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(s.partnerHash, 'hex'));
  return ok ? s.partnerVer : null;
}

// ---------- validation ----------
const toPaise = (v) => {
  const n = Number(String(v ?? '').replace(/[,₹\s]/g, ''));
  return Number.isFinite(n) ? Math.round(n * 100) : NaN;
};
function validDate(d) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(d || ''))) return false;
  const t = new Date(`${d}T00:00:00Z`);
  return !Number.isNaN(t.getTime()) && t.toISOString().slice(0, 10) === d;
}

function validateEntry(body) {
  const fields = {};
  const type = ['expense', 'income', 'transfer'].includes(body.type) ? body.type : null;
  if (!type) fields.type = 'Pick expense, payment received or transfer';
  const amount = toPaise(body.amount);
  if (!(amount > 0)) fields.amount = 'Enter an amount above ₹0';
  else if (amount > 100000000 * 100) fields.amount = 'That amount is too large';
  const date = String(body.date || '').trim();
  if (!validDate(date)) fields.date = 'Pick a date';
  const person = PEOPLE.includes(body.person) ? body.person : null;
  if (!person) fields.person = 'Who paid / received it?';
  const cats = CATEGORIES[type] || [];
  const category = cats.includes(body.category) ? body.category : cats[0];
  const note = String(body.note || '').trim().slice(0, 300);
  if (type === 'income' && !note) fields.note = 'Add who paid (customer / invoice) so it can be traced';
  if (type === 'expense' && !note) fields.note = 'Add what it was for';
  if (Object.keys(fields).length) throw new FinError('Check the highlighted fields', fields);
  return { type, amount, date, person, category, note };
}

// ---------- maths ----------
/**
 * entries: live (non-deleted) entries. period: { from?: 'YYYY-MM-DD', to?: 'YYYY-MM-DD' } limits the
 * profit/loss figures; balances and settle-up always use ALL time (that's what's actually owed).
 */
function summarize(entries, settings, period = {}) {
  const live = entries.filter((e) => !e.deleted);
  const inPeriod = (e) => (!period.from || e.date >= period.from) && (!period.to || e.date <= period.to);
  const split = { a: settings.splitA, b: 100 - settings.splitA };

  const totals = (list) => {
    const t = { income: 0, expense: 0 };
    const per = Object.fromEntries(PEOPLE.map((p) => [p, { received: 0, spent: 0, sent: 0, got: 0 }]));
    for (const e of list) {
      if (e.type === 'income') {
        t.income += e.amount;
        per[e.person].received += e.amount;
      } else if (e.type === 'expense') {
        t.expense += e.amount;
        per[e.person].spent += e.amount;
      } else if (e.type === 'transfer') {
        const to = e.person === 'a' ? 'b' : 'a';
        per[e.person].sent += e.amount;
        per[to].got += e.amount;
      }
    }
    t.profit = t.income - t.expense;
    return { t, per };
  };

  const period_ = totals(live.filter(inPeriod));
  const all = totals(live);

  // shares of profit (paise), b gets the remainder so a + b == profit exactly
  const shareOf = (profit) => {
    const a = Math.round((profit * split.a) / 100);
    return { a, b: profit - a };
  };
  const pShare = shareOf(period_.t.profit);
  const aShare = shareOf(all.t.profit);

  const people = {};
  for (const p of PEOPLE) {
    const x = all.per[p];
    const cash = x.received - x.spent - x.sent + x.got;
    people[p] = {
      name: settings.names[p],
      split: split[p],
      // in the selected period
      received: period_.per[p].received,
      spent: period_.per[p].spent,
      share: pShare[p],
      // all time
      allReceived: x.received,
      allSpent: x.spent,
      allShare: aShare[p],
      cash, // business money currently with them
      balance: aShare[p] - cash, // > 0 they're owed, < 0 they owe
    };
  }
  // exact zero-sum for the settle-up line
  people.b.balance = -people.a.balance;
  const settle =
    people.a.balance === 0
      ? null
      : people.a.balance > 0
        ? { from: 'b', to: 'a', amount: people.a.balance }
        : { from: 'a', to: 'b', amount: -people.a.balance };

  // month by month (all time, newest first)
  const months = new Map();
  for (const e of live) {
    if (e.type === 'transfer') continue;
    const m = e.date.slice(0, 7);
    if (!months.has(m)) months.set(m, { month: m, income: 0, expense: 0 });
    months.get(m)[e.type === 'income' ? 'income' : 'expense'] += e.amount;
  }
  const monthly = [...months.values()]
    .sort((x, y) => (x.month < y.month ? 1 : -1))
    .map((m) => {
      const profit = m.income - m.expense;
      const s = shareOf(profit);
      return { ...m, profit, shareA: s.a, shareB: s.b };
    });

  // spending by category in the period
  const byCategory = {};
  for (const e of live.filter(inPeriod)) if (e.type === 'expense') byCategory[e.category] = (byCategory[e.category] || 0) + e.amount;

  return {
    period: { from: period.from || null, to: period.to || null },
    income: period_.t.income,
    expense: period_.t.expense,
    profit: period_.t.profit,
    allIncome: all.t.income,
    allExpense: all.t.expense,
    allProfit: all.t.profit,
    people,
    settle,
    monthly,
    byCategory: Object.entries(byCategory).sort((x, y) => y[1] - x[1]),
  };
}

// ---------- storage ----------
const newId = () => `${Date.now().toString(36)}${crypto.randomBytes(3).toString('hex')}`;
const rupees = (p) => `₹${(p / 100).toLocaleString('en-IN', { minimumFractionDigits: p % 100 ? 2 : 0, maximumFractionDigits: 2 })}`;

async function writeLog(store, by, action, entry, extra = {}) {
  const s = await getSettings(store);
  const typeWord = { expense: 'expense', income: 'payment received', transfer: 'transfer' }[entry.type];
  const id = `${Date.now().toString().padStart(15, '0')}-${crypto.randomBytes(2).toString('hex')}`;
  const rec = {
    id,
    at: new Date().toISOString(),
    by,
    byName: s.names[by],
    action, // added | edited | deleted | restored
    entryId: entry.id,
    text: `${s.names[by]} ${action} ${typeWord} ${rupees(entry.amount)} (${entry.type === 'transfer' ? `${s.names[entry.person]} → ${s.names[entry.person === 'a' ? 'b' : 'a']}` : s.names[entry.person]}, ${entry.date})${entry.note ? `: ${entry.note}` : ''}`,
    ...extra,
  };
  await store.kvPut(NS_LOG, id, rec);
  return rec;
}

async function overview(store, period) {
  const [settings, entries, log] = await Promise.all([getSettings(store), store.kvList(NS_ENTRIES), store.kvList(NS_LOG)]);
  entries.sort((x, y) => (x.date === y.date ? (x.createdAt < y.createdAt ? 1 : -1) : x.date < y.date ? 1 : -1));
  log.sort((x, y) => (x.id < y.id ? 1 : -1));
  return {
    settings: publicSettings(settings),
    categories: CATEGORIES,
    summary: summarize(entries, settings, period),
    entries,
    log: log.slice(0, 300),
  };
}

async function addEntry(store, by, body) {
  const e = validateEntry(body);
  const entry = { id: newId(), ...e, createdBy: by, createdAt: new Date().toISOString(), updatedBy: null, updatedAt: null, deleted: false };
  await store.kvPut(NS_ENTRIES, entry.id, entry);
  await writeLog(store, by, 'added', entry);
  return entry;
}

async function editEntry(store, by, id, body) {
  const old = await store.kvGet(NS_ENTRIES, id);
  if (!old) throw new FinError('That entry no longer exists — refresh the page.', null, 404);
  const e = validateEntry(body);
  const changed = Object.keys(e).filter((k) => e[k] !== old[k]);
  if (!changed.length) return old;
  const entry = { ...old, ...e, updatedBy: by, updatedAt: new Date().toISOString() };
  await store.kvPut(NS_ENTRIES, id, entry);
  const before = Object.fromEntries(changed.map((k) => [k, old[k]]));
  await writeLog(store, by, 'edited', entry, { changed, before });
  return entry;
}

async function deleteEntry(store, by, id, restore = false) {
  const old = await store.kvGet(NS_ENTRIES, id);
  if (!old) throw new FinError('That entry no longer exists — refresh the page.', null, 404);
  const entry = restore
    ? { ...old, deleted: false, deletedBy: null, deletedAt: null }
    : { ...old, deleted: true, deletedBy: by, deletedAt: new Date().toISOString() };
  await store.kvPut(NS_ENTRIES, id, entry);
  await writeLog(store, by, restore ? 'restored' : 'deleted', entry);
  return entry;
}

async function updateSettings(store, by, body) {
  if (by !== 'a') throw new FinError('Only the owner can change finance settings.', null, 403);
  const s = await getSettings(store);
  const fields = {};
  const nameA = String(body.nameA ?? s.names.a).trim().slice(0, 30);
  const nameB = String(body.nameB ?? s.names.b).trim().slice(0, 30);
  const splitA = Number(body.splitA ?? s.splitA);
  if (!nameA) fields.nameA = 'Enter a name';
  if (!nameB) fields.nameB = 'Enter a name';
  if (!Number.isFinite(splitA) || splitA < 0 || splitA > 100) fields.splitA = '0–100';
  const pw = body.partnerPassword == null ? null : String(body.partnerPassword);
  if (pw !== null && pw !== '' && pw.length < 8) fields.partnerPassword = 'At least 8 characters';
  if (Object.keys(fields).length) throw new FinError('Check the highlighted fields', fields);

  const next = { ...s, names: { a: nameA, b: nameB }, splitA: Math.round(splitA * 100) / 100 };
  const notes = [];
  if (pw) {
    next.partnerSalt = crypto.randomBytes(16).toString('hex');
    next.partnerHash = hashPassword(pw, next.partnerSalt);
    next.partnerVer = (s.partnerVer || 0) + 1; // signs out the partner's old sessions
    notes.push('partner password set');
  } else if (body.removePartnerLogin) {
    next.partnerHash = null;
    next.partnerSalt = null;
    next.partnerVer = (s.partnerVer || 0) + 1;
    notes.push('partner login removed');
  }
  if (next.splitA !== s.splitA) notes.push(`split changed to ${next.splitA}/${100 - next.splitA}`);
  if (nameA !== s.names.a || nameB !== s.names.b) notes.push(`names: ${nameA} / ${nameB}`);
  await store.kvPut(NS_META, 'settings', next);
  if (notes.length) {
    const id = `${Date.now().toString().padStart(15, '0')}-${crypto.randomBytes(2).toString('hex')}`;
    await store.kvPut(NS_LOG, id, { id, at: new Date().toISOString(), by, byName: next.names[by], action: 'settings', text: `${next.names[by]} changed settings: ${notes.join(', ')}` });
  }
  return publicSettings(next);
}

module.exports = {
  CATEGORIES,
  PEOPLE,
  FinError,
  getSettings,
  publicSettings,
  verifyPartner,
  summarize,
  validateEntry,
  overview,
  addEntry,
  editEntry,
  deleteEntry,
  updateSettings,
  rupees,
};
