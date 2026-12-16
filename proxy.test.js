import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { TlsPassthroughProxy } from './index.js';

function createSelfSignedCert(cn) {
  const dir = mkdtempSync(join(tmpdir(), 'nano-tls-cert-'));
  const keyPath = join(dir, 'key.pem');
  const certPath = join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-subj', `/CN=${cn}`,
  ], { stdio: 'ignore' });
  const key = readFileSync(keyPath);
  const cert = readFileSync(certPath);
  rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

function startTlsEchoServer(name, creds) {
  return new Promise((resolve) => {
    const conns = new Set(); const server = tls.createServer(creds, (socket) => {
      socket.once('data', (data) => {
        socket.write(`${name}:${data.toString('utf8')}`);
      });
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        close: () => { for (const c of conns) c.destroy(); return new Promise((r) => server.close(r)); },
      });
    });
  });
}

function tlsRoundTrip(proxyPort, servername, payload) {
  return new Promise((resolve, reject) => {
    const client = tls.connect({
      host: '127.0.0.1',
      port: proxyPort,
      servername,
      rejectUnauthorized: false,
    }, () => {
      client.write(payload);
    });
    client.once('data', (d) => {
      client.end();
      client.destroy(); resolve(d.toString('utf8'));
    });
    client.once('error', reject);
  });
}

test('TlsPassthroughProxy routes end-to-end encrypted TLS streams by exact and wildcard SNI', async () => {
  const alphaCreds = createSelfSignedCert('alpha.nano.test');
  const wildcardCreds = createSelfSignedCert('*.apps.nano.test');

  const alphaSrv = await startTlsEchoServer('ALPHA', alphaCreds);
  const appsSrv = await startTlsEchoServer('APPS_WILDCARD', wildcardCreds);

  const fallbackSrv = net.createServer((sock) => {
    sock.once('data', (d) => sock.end(`TCP_DEFAULT:${d.toString('utf8')}`));
  });
  await new Promise((r) => fallbackSrv.listen(0, '127.0.0.1', r));
  const fallbackPort = fallbackSrv.address().port;

  const proxy = new TlsPassthroughProxy({
    routes: {
      'alpha.nano.test': { host: '127.0.0.1', port: alphaSrv.port },
      '*.apps.nano.test': { host: '127.0.0.1', port: appsSrv.port },
    },
    defaultUpstream: { host: '127.0.0.1', port: fallbackPort },
  });

  const proxyAddr = await proxy.start();

  try {
    const r1 = await tlsRoundTrip(proxyAddr.port, 'alpha.nano.test', 'ping');
    assert.equal(r1, 'ALPHA:ping');

    const r2 = await tlsRoundTrip(proxyAddr.port, 'billing.apps.nano.test', 'hello');
    assert.equal(r2, 'APPS_WILDCARD:hello');

    // Plaintext TCP traffic falls back cleanly to defaultUpstream
    const r3 = await new Promise((resolve) => {
      const sock = net.connect(proxyAddr.port, '127.0.0.1', () => sock.write('raw'));
      sock.once('data', (d) => { sock.destroy(); client.destroy(); sock.destroy(); resolve(d.toString('utf8')); });
    });
    assert.equal(r3, 'TCP_DEFAULT:raw');

    assert.equal(proxy.stats.sniMatches, 2);
    assert.equal(proxy.stats.defaultFallbacks, 1);
  } finally {
    await proxy.close();
    await alphaSrv.close();
    await appsSrv.close();
    fallbackSrv.close();
  }
});
