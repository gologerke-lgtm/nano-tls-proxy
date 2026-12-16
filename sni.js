const TLS_HANDSHAKE = 0x16;
const HANDSHAKE_CLIENT_HELLO = 0x01;
const EXT_SERVER_NAME = 0x0000;
const SNI_HOST_NAME = 0x00;

export function extractSni(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 5) {
    return { status: 'NEED_MORE_DATA' };
  }

  // TLS Record Header: [1B ContentType][2B LegacyVersion][2B RecordLength]
  const contentType = buf[0];
  if (contentType !== TLS_HANDSHAKE) {
    return { status: 'NOT_TLS' };
  }

  const recordLength = buf.readUInt16BE(3);
  if (buf.length < 5 + recordLength) {
    return { status: 'NEED_MORE_DATA' };
  }

  const recordEnd = 5 + recordLength;
  let offset = 5;

  // Handshake Header: [1B HandshakeType][3B Length]
  if (offset + 4 > recordEnd) return { status: 'NOT_TLS' };
  const handshakeType = buf[offset];
  if (handshakeType !== HANDSHAKE_CLIENT_HELLO) {
    return { status: 'NOT_TLS' };
  }

  const handshakeLen = (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3];
  offset += 4;
  if (offset + handshakeLen > recordEnd) return { status: 'NOT_TLS' };

  // ClientVersion (2B) + Random (32B)
  if (offset + 34 > recordEnd) return { status: 'NOT_TLS' };
  offset += 34;

  // SessionID: [1B len][sessionId]
  if (offset + 1 > recordEnd) return { status: 'NOT_TLS' };
  const sessionIdLen = buf[offset];
  offset += 1 + sessionIdLen;

  // CipherSuites: [2B len][suites]
  if (offset + 2 > recordEnd) return { status: 'NOT_TLS' };
  const cipherSuitesLen = buf.readUInt16BE(offset);
  offset += 2 + cipherSuitesLen;

  // CompressionMethods: [1B len][methods]
  if (offset + 1 > recordEnd) return { status: 'NOT_TLS' };
  const compressionLen = buf[offset];
  offset += 1 + compressionLen;

  // Extensions (optional)
  if (offset === recordEnd) {
    return { status: 'OK', serverName: null };
  }
  if (offset + 2 > recordEnd) return { status: 'NOT_TLS' };

  const extensionsLen = buf.readUInt16BE(offset);
  offset += 2;
  const extensionsEnd = Math.min(recordEnd, offset + extensionsLen);

  while (offset + 4 <= extensionsEnd) {
    const extType = buf.readUInt16BE(offset);
    const extLen = buf.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + extLen > extensionsEnd) break;

    if (extType === EXT_SERVER_NAME && extLen >= 2) {
      const listLen = buf.readUInt16BE(offset);
      let sniPos = offset + 2;
      const sniEnd = Math.min(offset + extLen, sniPos + listLen);

      while (sniPos + 3 <= sniEnd) {
        const nameType = buf[sniPos];
        const nameLen = buf.readUInt16BE(sniPos + 1);
        sniPos += 3;
        if (sniPos + nameLen > sniEnd) break;

        if (nameType === SNI_HOST_NAME) {
          const serverName = buf.subarray(sniPos, sniPos + nameLen).toString('ascii').toLowerCase();
          return { status: 'OK', serverName };
        }
        sniPos += nameLen;
      }
    }

    offset += extLen;
  }

  return { status: 'OK', serverName: null };
}
