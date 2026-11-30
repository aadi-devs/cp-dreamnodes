'use strict';
// Thin promise wrappers around ssh2 for the things the installer needs:
// connect with a password, run a command, stream a command, upload a file.

const { Client } = require('ssh2');

/** Single-quote a string for bash. */
function shq(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

function friendlyError(err) {
  const msg = (err && err.message) || String(err);
  if ((err && err.level === 'client-authentication') || /All configured authentication methods failed/i.test(msg)) {
    return new Error('SSH login failed — check the username and password (and that password login is allowed).');
  }
  if (/ECONNREFUSED/.test(msg)) return new Error('Connection refused — is SSH running on that port?');
  if (/ETIMEDOUT|Timed out while waiting for handshake/i.test(msg)) {
    return new Error('Could not reach the server (timed out). Check the IP, the SSH port and any firewall.');
  }
  if (/ENOTFOUND|EAI_AGAIN/.test(msg)) return new Error('Host not found — check the IP address or hostname.');
  if (/EHOSTUNREACH|ENETUNREACH/.test(msg)) return new Error('Host unreachable — check the IP address.');
  return new Error(msg);
}

/** Open an SSH connection using a private key, or a password (plus keyboard-interactive). */
function connect({ host, port, username, password, privateKey }) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let settled = false;
    conn.on('ready', () => {
      settled = true;
      resolve(conn);
    });
    conn.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(friendlyError(err));
      }
    });
    conn.on('keyboard-interactive', (_name, _instr, _lang, prompts, finish) => {
      finish(prompts.map(() => password || ''));
    });
    conn.connect({
      host,
      port,
      username,
      ...(privateKey ? { privateKey } : { password, tryKeyboard: true }),
      readyTimeout: 20000,
      keepaliveInterval: 15000,
      keepaliveCountMax: 8,
    });
  });
}

/**
 * Run a command and stream its stdout+stderr to onData.
 * Resolves { code } when the remote command exits. If the connection drops first,
 * resolves { code: null, dropped: true } so the caller can reconnect.
 */
function execStream(conn, command, { stdin, onData, raw = false } = {}) {
  return new Promise((resolve, reject) => {
    conn.exec(command, (err, stream) => {
      if (err) return reject(err);
      let code = null;
      let finished = false;
      const finish = (extra = {}) => {
        if (finished) return;
        finished = true;
        conn.removeListener('close', onConnClose);
        resolve({ code, ...extra });
      };
      const onConnClose = () => finish({ dropped: code === null });
      conn.once('close', onConnClose);

      stream.on('exit', (c) => {
        code = typeof c === 'number' ? c : null;
      });
      stream.on('close', () => finish({ dropped: code === null }));
      stream.on('data', (d) => onData && onData(raw ? d : d.toString('utf8')));
      stream.stderr.on('data', (d) => onData && onData(raw ? d : d.toString('utf8')));
      if (stdin != null) stream.write(stdin);
      stream.end();
    });
  });
}

/** Run a command and collect its output. */
async function exec(conn, command, opts = {}) {
  let out = '';
  const { code, dropped } = await execStream(conn, command, {
    ...opts,
    onData: (d) => {
      out += d;
    },
  });
  if (dropped) throw new Error('SSH connection closed while running a command.');
  return { code, out };
}

/** Run a command and collect stdout as raw bytes (stderr is ignored). */
function execBuffer(conn, command, { stdin } = {}) {
  return new Promise((resolve, reject) => {
    conn.exec(command, (err, stream) => {
      if (err) return reject(err);
      const chunks = [];
      let code = null;
      stream.on('exit', (c) => (code = c));
      stream.on('data', (d) => chunks.push(d));
      stream.stderr.on('data', () => {});
      stream.on('close', () => resolve({ code, out: Buffer.concat(chunks) }));
      if (stdin != null) stream.write(stdin);
      stream.end();
    });
  });
}

/** Upload a file over SFTP with the given mode. */
function writeFile(conn, remotePath, data, mode = 0o600) {
  return new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => {
      if (err) return reject(err);
      sftp.writeFile(remotePath, data, { mode }, (e) => {
        sftp.end();
        if (e) return reject(e);
        resolve();
      });
    });
  });
}

/**
 * Wrap a shell command so it runs as root. For root logins it is a plain bash -c;
 * otherwise it goes through `sudo -S` and the password is fed on stdin.
 */
function asRoot(command, { isRoot, password }) {
  if (isRoot) return { cmd: `bash -c ${shq(command)}`, stdin: null };
  return { cmd: `sudo -S -p '' bash -c ${shq(command)}`, stdin: `${password}\n` };
}

module.exports = { connect, exec, execStream, execBuffer, writeFile, asRoot, shq, friendlyError };
