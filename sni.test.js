import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { extractSni } from './sni.js';

function captureClientHello(servername) {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      socket.once('data', (chunk) => {
        socket.destroy();
        server.close(() => resolve(chunk));
      });
    });

    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const client = tls.connect({
        host: '127.0.0.1',
        port,
        servername,
        rejectUnauthorized: false,
      });
      client.on('error', () => {});
    });
  });
}

test('extractSni parses real Node.js TLS ClientHello SNI hostnames', async () => {
  const hello = await captureClientHello('api.kenya.nano.internal');

  assert.deepEqual(extractSni(hello.subarray(0, 10)), { status: 'NEED_MORE_DATA' });
  assert.deepEqual(extractSni(hello), {
    status: 'OK',
    serverName: 'api.kenya.nano.internal',
  });
});

test('extractSni returns NOT_TLS for plaintext HTTP traffic', () => {
  const httpReq = Buffer.from('GET / HTTP/1.1\r\nHost: example.com\r\n\r\n', 'ascii');
  assert.deepEqual(extractSni(httpReq), { status: 'NOT_TLS' });
});
