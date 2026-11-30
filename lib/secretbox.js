'use strict';
// AES-256-GCM encryption for secrets kept in storage (the SSH keys the panel uses to manage tunnels).
// Key: ENCRYPTION_KEY, else CP_DB_SECRET, else a random key saved in DATA_DIR/secret.key (local runs).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

let cachedKey = null;
function key() {
  if (cachedKey) return cachedKey;
  let material = process.env.ENCRYPTION_KEY || process.env.CP_DB_SECRET;
  if (!material) {
    if (process.env.VERCEL) throw new Error('Set ENCRYPTION_KEY on Vercel.');
    const dir = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
    const file = path.join(dir, 'secret.key');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32).toString('base64'), { mode: 0o600 });
    material = fs.readFileSync(file, 'utf8').trim();
  }
  cachedKey = crypto.createHash('sha256').update(`dreamnodes-control:${material}`).digest();
  return cachedKey;
}

function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const data = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return `v1.${iv.toString('base64')}.${c.getAuthTag().toString('base64')}.${data.toString('base64')}`;
}

function decrypt(box) {
  const [v, iv, tag, data] = String(box).split('.');
  if (v !== 'v1') throw new Error('Unknown secret format');
  const d = crypto.createDecipheriv('aes-256-gcm', key(), Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
}

module.exports = { encrypt, decrypt };
