const assert = require('node:assert/strict');
const { once } = require('node:events');
const { createHmac, randomBytes } = require('node:crypto');
const { createRequire } = require('node:module');
const { mkdtemp, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');

test('real WebSocket upload and authenticated HTTP download', { timeout: 30000 }, async () => {
  const fileDir = await mkdtemp(join(tmpdir(), 'send-ws-smoke-'));
  // Use only the temporary local filesystem and the application's in-memory Redis.
  Object.assign(process.env, {
    NODE_ENV: 'development',
    REDIS_HOST: 'localhost',
    FILE_DIR: fileDir,
    S3_BUCKET: '',
    GCS_BUCKET: '',
    FXA_REQUIRED: 'false',
    DETECT_BASE_URL: 'false',
    BASE_URL: 'http://localhost:1443'
  });

  const express = require('express');
  const expressWs = require('express-ws');
  const WebSocket = createRequire(require.resolve('express-ws'))('ws');
  const storage = require('../server/storage');
  const app = express();
  const wsServer = expressWs(app, null, { perMessageDeflate: false });
  require('../server/routes')(app);
  app.ws('/api/ws', require('../server/routes/ws'));
  const server = app.listen(0, '127.0.0.1');
  const sockets = new Set();

  async function connect(endpoint) {
    const ws = new WebSocket(endpoint);
    sockets.add(ws);
    ws.once('close', () => sockets.delete(ws));
    await once(ws, 'open');
    return ws;
  }

  function reply(ws) {
    return once(ws, 'message').then(([data]) => JSON.parse(data.toString()));
  }

  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const endpoint = base.replace('http:', 'ws:') + '/api/ws';
    const key = randomBytes(32);
    const payload = randomBytes(128 * 1024);
    const ws = await connect(endpoint);
    const uploadInfo = reply(ws);
    ws.send(JSON.stringify({
      fileMetadata: 'smoke-test-metadata',
      authorization: `send-v1 ${key.toString('base64')}`,
      timeLimit: 300,
      dlimit: 1
    }));
    const info = await uploadInfo;
    assert.match(info.id, /^[0-9a-f]{16}$/);
    assert.ok(info.ownerToken);

    const finished = reply(ws);
    ws.send(payload.subarray(0, 64 * 1024));
    ws.send(payload.subarray(64 * 1024));
    ws.send(Buffer.from([0]));
    assert.deepEqual(await finished, { ok: true });

    const download = base + '/api/download/' + info.id;
    const unauthorized = await fetch(download, {
      headers: { Authorization: `send-v1 ${Buffer.alloc(32).toString('base64')}` }
    });
    assert.equal(unauthorized.status, 401);
    const challenge = unauthorized.headers.get('www-authenticate');
    assert.match(challenge, /^send-v1 [A-Za-z0-9+/=]+$/);
    await unauthorized.arrayBuffer();
    const nonce = Buffer.from(challenge.split(' ')[1], 'base64');
    const signature = createHmac('sha256', key).update(nonce).digest('base64');
    const response = await fetch(download, {
      headers: { Authorization: `send-v1 ${signature}` }
    });
    assert.equal(response.status, 200);
    assert.equal(Number(response.headers.get('content-length')), payload.length);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), payload);

    const invalid = await connect(endpoint);
    const rejected = reply(invalid);
    invalid.send(JSON.stringify({ fileMetadata: '', authorization: '' }));
    assert.deepEqual(await rejected, { error: 400 });
    console.log('Verified 128 KiB binary upload, authenticated download, exact bytes and invalid metadata rejection.');
  } finally {
    for (const ws of sockets) ws.terminate();
    for (const ws of wsServer.getWss().clients) ws.terminate();
    await new Promise(resolve => server.close(resolve));
    await new Promise(resolve => wsServer.getWss().close(resolve));
    storage.redis.quit();
    await rm(fileDir, { recursive: true, force: true });
  }
});
