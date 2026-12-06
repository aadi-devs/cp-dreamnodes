'use strict';
// Input validation for the install form.
const crypto = require('crypto');

// ---- validation ------------------------------------------------------------------
const RE = {
  ipv4: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,
  host: /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/,
  fqdn: /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/,
  sshUser: /^[a-z_][a-z0-9_-]{0,31}$/,
  email: /^[^\s@'"`$\\]+@[^\s@'"`$\\]+\.[a-zA-Z]{2,}$/,
  panelUser: /^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$/,
  name: /^[\p{L}0-9 .'-]{1,40}$/u,
  locShort: /^[a-zA-Z0-9-]{1,30}$/,
  nodeName: /^[A-Za-z0-9_.-][A-Za-z0-9 _.-]{0,63}$/,
};

function str(v) {
  return typeof v === 'string' ? v.trim() : v == null ? '' : String(v).trim();
}
function intOr(v, d) {
  const n = Number(v);
  return Number.isFinite(n) && String(v).trim() !== '' ? Math.trunc(n) : d;
}
function validTimezone(tz) {
  try {
    new Intl.DateTimeFormat('en', { timeZone: tz });
    return /^[A-Za-z_]+(\/[A-Za-z0-9_+-]+){0,2}$|^UTC$/.test(tz);
  } catch {
    return false;
  }
}
function strongPassword(pw) {
  return pw.length >= 8 && /[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw);
}
function generatePassword(len = 18) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  for (;;) {
    let out = '';
    const bytes = crypto.randomBytes(len);
    for (const b of bytes) out += chars[b % chars.length];
    if (strongPassword(out)) return out;
  }
}

function parseCreds(body, errors) {
  const host = str(body.host);
  const port = intOr(body.sshPort, 22);
  const username = str(body.username) || 'root';
  const password = typeof body.password === 'string' ? body.password : '';
  if (!RE.ipv4.test(host) && !RE.host.test(host)) errors.host = 'Enter a valid IP address or hostname';
  if (port < 1 || port > 65535) errors.sshPort = 'Port must be 1–65535';
  if (!RE.sshUser.test(username)) errors.username = 'Invalid Linux username';
  if (!password && !body.credRef) errors.password = 'Password is required';
  else if (password.length > 256) errors.password = 'Password is too long';
  return { host, port, username, password };
}

function parseInstall(body) {
  const errors = {};
  const creds = parseCreds(body, errors);

  const panelFqdn = str(body.panelFqdn).toLowerCase();
  const nodeFqdn = str(body.nodeFqdn).toLowerCase();
  const ssl = Boolean(body.ssl) && Boolean(panelFqdn);
  if (panelFqdn && !RE.fqdn.test(panelFqdn)) errors.panelFqdn = 'Enter a domain like panel.example.com';
  if (nodeFqdn && !RE.fqdn.test(nodeFqdn) && !RE.ipv4.test(nodeFqdn)) errors.nodeFqdn = 'Enter a domain like node1.example.com';
  if (ssl && nodeFqdn && RE.ipv4.test(nodeFqdn)) errors.nodeFqdn = 'With SSL the node needs a domain, not an IP';
  if (Boolean(body.ssl) && !panelFqdn) errors.panelFqdn = 'SSL needs a panel domain';

  const adminEmail = str(body.adminEmail);
  const adminUsername = str(body.adminUsername) || 'admin';
  let adminPassword = typeof body.adminPassword === 'string' ? body.adminPassword : '';
  const adminFirstName = str(body.adminFirstName) || 'Admin';
  const adminLastName = str(body.adminLastName) || 'User';
  if (!RE.email.test(adminEmail)) errors.adminEmail = 'Enter a valid email';
  if (!RE.panelUser.test(adminUsername)) errors.adminUsername = '3–32 letters, numbers, . _ -';
  if (adminPassword) {
    if (!strongPassword(adminPassword)) errors.adminPassword = 'At least 8 characters with upper, lower case and a number';
    else if (adminPassword.length > 72) errors.adminPassword = 'Maximum 72 characters';
  } else {
    adminPassword = generatePassword();
  }
  if (!RE.name.test(adminFirstName)) errors.adminFirstName = 'Letters only';
  if (!RE.name.test(adminLastName)) errors.adminLastName = 'Letters only';

  const timezone = str(body.timezone) || 'Asia/Kolkata';
  if (!validTimezone(timezone)) errors.timezone = 'Unknown timezone';

  const locationShort = str(body.locationShort) || 'in-1';
  const locationLong = (str(body.locationLong) || 'India').replace(/[^\p{L}0-9 ,.()/&-]/gu, '').slice(0, 100) || 'Main';
  const nodeName = str(body.nodeName) || 'Node-1';
  if (!RE.locShort.test(locationShort)) errors.locationShort = 'Letters, numbers and - only';
  if (!RE.nodeName.test(nodeName)) errors.nodeName = 'Letters, numbers, space . _ - only';

  const portStart = intOr(body.portStart, 25565);
  const portEnd = intOr(body.portEnd, 25600);
  if (portStart < 1024 || portStart > 65535) errors.portStart = '1024–65535';
  if (portEnd < portStart || portEnd > 65535) errors.portEnd = 'Must be ≥ start port';
  else if (portEnd - portStart > 1000) errors.portEnd = 'Maximum 1000 ports at once';
  if ([8080, 2022].some((p) => p >= portStart && p <= portEnd)) errors.portStart = 'Range must not include 8080 or 2022 (Wings)';

  const nodeMemory = Math.max(0, intOr(body.nodeMemory, 0));
  const nodeDisk = Math.max(0, intOr(body.nodeDisk, 0));
  const skipDnsCheck = Boolean(body.skipDnsCheck);
  const prepullImages = body.prepullImages === undefined ? true : Boolean(body.prepullImages);

  const companyName = str(body.companyName) || 'DreamNodes';
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._&-]{0,49}$/.test(companyName)) errors.companyName = 'Letters, numbers, space . _ & - (max 50)';

  const cfToken = str(body.cfToken);
  if (cfToken && !/^[A-Za-z0-9_-]{30,120}$/.test(cfToken)) errors.cfToken = 'That does not look like a Cloudflare API token';
  if (cfToken && !panelFqdn && !nodeFqdn) errors.cfToken = 'Enter a panel or node domain for the token to use';

  const smtpHost = str(body.smtpHost).toLowerCase();
  const smtpPort = intOr(body.smtpPort, 587);
  const smtpUser = str(body.smtpUser);
  const smtpPassword = typeof body.smtpPassword === 'string' ? body.smtpPassword : '';
  const encIn = body.smtpEncryption === undefined ? 'tls' : str(body.smtpEncryption);
  const smtpEncryption = ['tls', 'ssl', ''].includes(encIn) ? encIn : 'tls';
  const mailFrom = str(body.mailFrom);
  if (smtpHost) {
    if (!RE.fqdn.test(smtpHost) && !RE.ipv4.test(smtpHost)) errors.smtpHost = 'Enter a host like smtp.gmail.com';
    if (smtpPort < 1 || smtpPort > 65535) errors.smtpPort = '1–65535';
    if (smtpUser.length > 200) errors.smtpUser = 'Too long';
    if (smtpPassword.length > 300) errors.smtpPassword = 'Too long';
    if (mailFrom && !RE.email.test(mailFrom)) errors.mailFrom = 'Enter a valid email';
  }

  const config = {
    panelFqdn,
    nodeFqdn,
    ssl,
    adminEmail,
    adminUsername,
    adminPassword,
    adminFirstName,
    adminLastName,
    dbPassword: generatePassword(24),
    timezone,
    locationShort,
    locationLong,
    nodeName,
    portStart,
    portEnd,
    nodeMemory,
    nodeDisk,
    skipDnsCheck,
    prepullImages,
    companyName,
    cfToken,
    smtpHost,
    smtpPort,
    smtpUser,
    smtpPassword,
    smtpEncryption,
    mailFrom,
  };
  return { errors, creds, config };
}

module.exports = { parseCreds, parseInstall, generatePassword };
