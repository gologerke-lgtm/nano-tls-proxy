import net from 'node:net';
import { extractSni } from './sni.js';

export class TlsPassthroughProxy {
  constructor(options = {}) {
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port ?? 0;
    this.routes = new Map(); // normalized hostname or '*.domain' -> { host, port }
    this.defaultUpstream = options.defaultUpstream ?? null; // { host, port }
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? 3000;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 3000;
    this.server = null;

    this.stats = {
      totalConnections: 0,
      activeConnections: 0,
      sniMatches: 0,
      defaultFallbacks: 0,
      rejectedConnections: 0,
    };

    if (options.routes) {
      for (const [pattern, target] of Object.entries(options.routes)) {
        this.addRoute(pattern, target);
      }
    }
  }

  addRoute(pattern, target) {
    const key = pattern.toLowerCase().replace(/\.+$/, '');
    this.routes.set(key, { host: target.host ?? '127.0.0.1', port: target.port });
    return this;
  }

  resolveUpstream(serverName) {
    if (serverName) {
      const normalized = serverName.toLowerCase().replace(/\.+$/, '');
      if (this.routes.has(normalized)) {
        return { upstream: this.routes.get(normalized), matchedBy: 'exact' };
      }
      const dotIdx = normalized.indexOf('.');
      if (dotIdx !== -1) {
        const wildcard = `*${normalized.slice(dotIdx)}`;
        if (this.routes.has(wildcard)) {
          return { upstream: this.routes.get(wildcard), matchedBy: 'wildcard' };
        }
      }
    }

    if (this.defaultUpstream) {
      return { upstream: this.defaultUpstream, matchedBy: 'default' };
    }
    return null;
  }

  #handleClient(clientSocket) {
    this.stats.totalConnections += 1;
    this.stats.activeConnections += 1;

    let cleanedUp = false;
    const onDone = () => {
      if (cleanedUp) return;
      cleanedUp = true;
      this.stats.activeConnections = Math.max(0, this.stats.activeConnections - 1);
    };
    clientSocket.once('close', onDone);
    clientSocket.once('error', () => {});

    const chunks = [];
    let totalBytes = 0;
    const maxPeekBytes = 16 * 1024;

    const handshakeTimer = setTimeout(() => {
      clientSocket.removeListener('data', onFirstData);
      this.stats.rejectedConnections += 1;
      clientSocket.destroy();
    }, this.handshakeTimeoutMs);
    handshakeTimer.unref?.();

    const finishPeek = (initialBuffer, serverName) => {
      clearTimeout(handshakeTimer);
      clientSocket.removeListener('data', onFirstData);

      const resolved = this.resolveUpstream(serverName);
      if (!resolved) {
        this.stats.rejectedConnections += 1;
        clientSocket.destroy();
        return;
      }

      if (resolved.matchedBy === 'default') this.stats.defaultFallbacks += 1;
      else this.stats.sniMatches += 1;

      const upstreamSocket = net.connect({
        host: resolved.upstream.host,
        port: resolved.upstream.port,
      });

      const connectTimer = setTimeout(() => {
        upstreamSocket.destroy(new Error('Upstream connect timeout'));
      }, this.connectTimeoutMs);
      connectTimer.unref?.();

      upstreamSocket.once('connect', () => {
        clearTimeout(connectTimer);
        if (initialBuffer.length > 0) {
          upstreamSocket.write(initialBuffer);
        }
        clientSocket.pipe(upstreamSocket);
        upstreamSocket.pipe(clientSocket);
      });

      upstreamSocket.on('error', () => {
        clearTimeout(connectTimer);
        clientSocket.destroy();
      });

      clientSocket.on('error', () => {
        upstreamSocket.destroy();
      });
    };

    const onFirstData = (chunk) => {
      chunks.push(chunk);
      totalBytes += chunk.length;
      const combined = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);

      const parsed = extractSni(combined);
      if (parsed.status === 'NEED_MORE_DATA' && totalBytes < maxPeekBytes) {
        return; // Wait for remainder of TLS ClientHello record
      }

      const serverName = parsed.status === 'OK' ? parsed.serverName : null;
      finishPeek(combined, serverName);
    };

    clientSocket.on('data', onFirstData);
  }

  start() {
    return new Promise((resolve, reject) => {
      this.sockets = new Set(); this.server = net.createServer((sock) => { this.sockets.add(sock); sock.on("close", () => this.sockets.delete(sock)); this.#handleClient(sock); });
      this.server.once('error', reject);
      this.server.listen(this.port, this.host, () => {
        this.server.removeListener('error', reject);
        const addr = this.server.address();
        this.port = addr.port;
        resolve({ host: this.host, port: this.port });
      });
    });
  }

  close() {
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      for (const s of this.sockets) s.destroy(); this.sockets.clear(); this.server.close(() => {
        this.server = null;
        resolve();
      });
    });
  }
}
