'use strict';
// PROXY protocol v2 header builder. Prepended to the backend connection so the
// Minecraft server sees the player's real IP instead of the gateway's.
// The backend must be configured to EXPECT PROXY protocol, or it will reject the
// connection (Paper: proxy-protocol: true; Velocity/Fabric: matching setting).

const SIG = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);

function ipv4ToBytes(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return Buffer.from(parts);
}

function ipv6ToBytes(ip) {
  // Node gives ::ffff:a.b.c.d for v4-mapped; caller handles that separately.
  let head = ip;
  let tail = '';
  if (ip.includes('::')) {
    const [h, t] = ip.split('::');
    head = h;
    tail = t;
  }
  const hs = head ? head.split(':') : [];
  const ts = tail ? tail.split(':') : [];
  const missing = 8 - hs.length - ts.length;
  if (missing < 0) return null;
  const groups = [...hs, ...Array(missing).fill('0'), ...ts];
  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const g = parseInt(groups[i] || '0', 16);
    if (Number.isNaN(g)) return null;
    out.writeUInt16BE(g, i * 2);
  }
  return out;
}

/**
 * Build a PROXY v2 header.
 * src/dst = { address, port }. family is inferred from the source address.
 * opts.udp = true marks it as DGRAM (UDP) instead of STREAM (TCP) — for Bedrock/Geyser.
 * Returns a Buffer, or a LOCAL header if the address can't be parsed (never throws).
 */
function buildV2Header(src, dst, opts = {}) {
  const proto = opts.udp ? 0x02 : 0x01; // low nibble: 1 = STREAM, 2 = DGRAM
  let srcAddr = src.address || '';
  let dstAddr = dst.address || '';
  // Normalise v4-mapped IPv6 (::ffff:1.2.3.4) down to plain IPv4.
  const unmap = (a) => (a && a.startsWith('::ffff:') && a.includes('.') ? a.slice(7) : a);
  srcAddr = unmap(srcAddr);
  dstAddr = unmap(dstAddr);

  const v4src = ipv4ToBytes(srcAddr);
  const v4dst = ipv4ToBytes(dstAddr);

  let fam;
  let addrBlock;
  if (v4src && v4dst) {
    fam = 0x10 | proto; // AF_INET + STREAM/DGRAM
    addrBlock = Buffer.concat([v4src, v4dst, u16(src.port), u16(dst.port)]);
  } else {
    const v6src = ipv6ToBytes(srcAddr);
    const v6dst = ipv6ToBytes(dstAddr);
    if (v6src && v6dst) {
      fam = 0x20 | proto; // AF_INET6 + STREAM/DGRAM
      addrBlock = Buffer.concat([v6src, v6dst, u16(src.port), u16(dst.port)]);
    } else {
      // Unknown — send a LOCAL command so the backend ignores addresses but still accepts.
      const verCmd = Buffer.from([0x20]); // v2 + LOCAL
      const famByte = Buffer.from([0x00]); // UNSPEC
      const len = Buffer.alloc(2);
      return Buffer.concat([SIG, verCmd, famByte, len]);
    }
  }
  const verCmd = Buffer.from([0x21]); // v2 + PROXY
  const famByte = Buffer.from([fam]);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(addrBlock.length, 0);
  return Buffer.concat([SIG, verCmd, famByte, len, addrBlock]);
}

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE((n || 0) & 0xffff, 0);
  return b;
}

module.exports = { buildV2Header };
