'use strict';
// Minimal Cloudflare DNS client: point a hostname at an IP with an A record (DNS only / grey cloud).
// Token permissions needed: Zone → Zone → Read, Zone → DNS → Edit.

const API = 'https://api.cloudflare.com/client/v4';

async function cf(token, method, path, body) {
  let res;
  try {
    res = await fetch(API + path, {
      method,
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20000),
    });
  } catch (e) {
    throw new Error(`Cloudflare: could not reach the API (${e.cause ? e.cause.code || e.cause.message : e.message})`);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.success) {
    const msg = (data.errors || []).map((e) => `${e.message} (${e.code})`).join('; ') || `HTTP ${res.status}`;
    if (res.status === 401 || res.status === 403) {
      throw new Error(`Cloudflare rejected the API token: ${msg}. It needs Zone → Zone → Read and Zone → DNS → Edit.`);
    }
    throw new Error(`Cloudflare: ${msg}`);
  }
  return data.result;
}

async function findZone(token, fqdn) {
  const parts = fqdn.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const name = parts.slice(i).join('.');
    const zones = await cf(token, 'GET', `/zones?name=${encodeURIComponent(name)}`);
    if (zones.length) return zones[0];
  }
  throw new Error(`Cloudflare: no zone for ${fqdn} in this account. Add the domain to Cloudflare or check the token's zone access.`);
}

/** Create or update `fqdn` → `ip` as a DNS-only A record. Removes conflicting CNAME/AAAA records for that exact name. */
async function pointARecord(token, fqdn, ip, log = () => {}) {
  const zone = await findZone(token, fqdn);
  const records = await cf(token, 'GET', `/zones/${zone.id}/dns_records?name=${encodeURIComponent(fqdn)}&per_page=100`);

  for (const r of records.filter((x) => x.type === 'CNAME' || x.type === 'AAAA')) {
    await cf(token, 'DELETE', `/zones/${zone.id}/dns_records/${r.id}`);
    log(`Removed ${r.type} ${fqdn} → ${r.content} (it would stop the A record or the SSL check from working)`);
  }

  const body = { type: 'A', name: fqdn, content: ip, ttl: 1, proxied: false, comment: 'Set by DreamNodes Control' };
  const a = records.filter((x) => x.type === 'A');
  if (a.length) {
    const [first, ...extra] = a;
    if (first.content === ip && first.proxied === false) {
      log(`A record already correct: ${fqdn} → ${ip} (DNS only)`);
    } else {
      await cf(token, 'PUT', `/zones/${zone.id}/dns_records/${first.id}`, body);
      log(`Updated A record: ${fqdn} → ${ip} (DNS only, was ${first.content}${first.proxied ? ', proxied' : ''})`);
    }
    for (const r of extra) {
      await cf(token, 'DELETE', `/zones/${zone.id}/dns_records/${r.id}`);
      log(`Removed extra A record ${fqdn} → ${r.content}`);
    }
  } else {
    await cf(token, 'POST', `/zones/${zone.id}/dns_records`, body);
    log(`Created A record: ${fqdn} → ${ip} (DNS only)`);
  }
}

module.exports = { pointARecord };
