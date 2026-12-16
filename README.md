# nano-tls-proxy

Zero-dependency SNI-inspecting TCP/TLS passthrough reverse proxy and stream router built on `node:net`.

## Features

- **Zero-Termination SNI Inspection:** Parses raw TLS `ClientHello` records (`0x16` / `0x01`) and `server_name` extensions (`0x0000`) directly from the initial TCP stream without decrypting application traffic.
- **Exact, Wildcard & Fallback Routing:** Supports exact hostnames (`example.com`), wildcard domains (`*.apps.example.com`), and default TCP fallbacks for non-TLS traffic.
- **Lossless Byte Replay:** Buffers partial `ClientHello` fragments until the TLS record boundary is complete, replays the exact handshake bytes to the upstream socket, and pipes bidirectional streams.

## Quick Start

    npm test
