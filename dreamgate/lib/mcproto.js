'use strict';
// Minimal Minecraft Java protocol helpers — just enough to read the handshake
// packet a client sends first, and to send a disconnect (kick) message.
//
// Handshake packet (serverbound, state = handshaking):
//   VarInt  packet length
//   VarInt  packet id (0x00)
//   VarInt  protocol version
//   String  server address  (the hostname the player typed)  <-- what we route on
//   UShort  server port
//   VarInt  next state  (1 = status/ping, 2 = login, 3 = transfer)
//
// We never decrypt or decompress anything: the handshake is always plain,
// and so is the disconnect we send during login before compression is set.

const MAX_VARINT_BYTES = 5;
const MAX_HANDSHAKE_BYTES = 2048; // a real handshake is tiny; cap to avoid abuse

/** Read a VarInt at offset. Returns { value, size } or null if more bytes are needed. */
function readVarInt(buf, offset = 0) {
  let value = 0;
  let size = 0;
  for (;;) {
    if (offset + size >= buf.length) return null; // incomplete
    const byte = buf[offset + size];
    value |= (byte & 0x7f) << (7 * size);
    size += 1;
    if ((byte & 0x80) === 0) break;
    if (size >= MAX_VARINT_BYTES) throw new Error('VarInt too large');
  }
  return { value: value >>> 0, size };
}

/** Encode a non-negative integer as a VarInt Buffer. */
function writeVarInt(value) {
  const bytes = [];
  let v = value >>> 0;
  for (;;) {
    if ((v & ~0x7f) === 0) {
      bytes.push(v);
      break;
    }
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  return Buffer.from(bytes);
}

/**
 * Try to parse a handshake from the bytes received so far.
 * Returns:
 *   { ok:true, hostname, port, protocol, nextState, length }  — length = bytes the packet occupies
 *   { incomplete:true }   — need to read more bytes, call again later
 *   { legacy:true }       — pre-1.7 legacy ping (0xFE); route to default, no hostname
 *   throws Error          — malformed / not a Minecraft handshake
 */
function parseHandshake(buf) {
  if (buf.length === 0) return { incomplete: true };
  if (buf[0] === 0xfe) return { legacy: true }; // legacy server list ping

  const len = readVarInt(buf, 0);
  if (!len) return { incomplete: true };
  if (len.value < 1 || len.value > MAX_HANDSHAKE_BYTES) throw new Error('bad handshake length');

  const packetStart = len.size;
  const packetEnd = packetStart + len.value;
  if (buf.length < packetEnd) return { incomplete: true }; // whole packet not here yet

  let off = packetStart;
  const pid = readVarInt(buf, off);
  if (!pid) return { incomplete: true };
  if (pid.value !== 0x00) throw new Error(`unexpected packet id 0x${pid.value.toString(16)}`);
  off += pid.size;

  const proto = readVarInt(buf, off);
  if (!proto) throw new Error('truncated protocol version');
  off += proto.size;

  const strLen = readVarInt(buf, off);
  if (!strLen) throw new Error('truncated address length');
  off += strLen.size;
  if (strLen.value > 255 * 4 + 1) throw new Error('address too long');
  if (off + strLen.value + 2 + 1 > packetEnd) throw new Error('truncated address');
  let hostname = buf.toString('utf8', off, off + strLen.value);
  off += strLen.value;

  const port = buf.readUInt16BE(off);
  off += 2;

  const next = readVarInt(buf, off);
  if (!next) throw new Error('truncated next state');

  // Clean the hostname: Forge (FML/FML2/FML3) and proxy chains append \0-separated
  // extra data; SRV lookups can add a trailing dot; hostnames are case-insensitive.
  hostname = hostname.split('\0')[0].replace(/\.$/, '').trim().toLowerCase();

  return { ok: true, hostname, port, protocol: proto.value, nextState: next.value, length: packetEnd };
}

/** Build a login-state disconnect packet carrying a chat message (shown on the player's screen). */
function buildKickPacket(message) {
  const json = JSON.stringify({ text: String(message) });
  const body = Buffer.concat([writeVarInt(0x00), writeVarInt(Buffer.byteLength(json, 'utf8')), Buffer.from(json, 'utf8')]);
  return Buffer.concat([writeVarInt(body.length), body]);
}

/** Build a status-state response so an unknown host still shows an MOTD instead of a dead ping. */
function buildStatusResponse(motd, protocol) {
  const payload = JSON.stringify({
    version: { name: 'DreamGate', protocol: protocol || 0 },
    players: { max: 0, online: 0 },
    description: { text: String(motd) },
  });
  const body = Buffer.concat([writeVarInt(0x00), writeVarInt(Buffer.byteLength(payload, 'utf8')), Buffer.from(payload, 'utf8')]);
  return Buffer.concat([writeVarInt(body.length), body]);
}

/**
 * Cheap early check for mixed ports: true as soon as the bytes can't be the start of a
 * Minecraft handshake (e.g. "GET " from a web map), so plain TCP needn't wait for a timeout.
 * A handshake is [VarInt length 3..1024][packet id 0x00]…, or a legacy ping starting 0xFE.
 */
function notMinecraft(buf) {
  if (!buf.length || buf[0] === 0xfe) return false;
  let len;
  try {
    len = readVarInt(buf, 0);
  } catch {
    return true;
  }
  if (!len) return false; // need more bytes
  if (len.value < 3 || len.value > 1024) return true;
  if (buf.length <= len.size) return false;
  return buf[len.size] !== 0x00;
}

module.exports = { notMinecraft, readVarInt, writeVarInt, parseHandshake, buildKickPacket, buildStatusResponse, MAX_HANDSHAKE_BYTES };
