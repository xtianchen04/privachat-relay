// PrivaChat relay: forwards end-to-end-encrypted envelopes between clients.
// Privacy guarantees enforced here:
//   - payloads are opaque ciphertext; the relay cannot read them
//   - nothing is ever written to disk; offline queues live in RAM only
//   - queued envelopes are deleted the moment they are delivered
//   - undelivered envelopes expire after MAX_QUEUE_AGE_MS
const http = require('http');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8787;
const MAX_QUEUE_AGE_MS = 24 * 60 * 60 * 1000;

const clients = new Map(); // userId -> ws
const queues = new Map(); // userId -> [{envelope, queuedAt}]

// Minimal HTTP surface so hosting platforms (Render, Railway, Fly) can
// health-check the service; the WebSocket server shares the same port.
const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', connections: clients.size, queued: queues.size }));
    return;
  }
  res.writeHead(404);
  res.end();
});

const wss = new WebSocketServer({ server });

function deliver(userId, envelope) {
  const ws = clients.get(userId);
  if (ws && ws.readyState === ws.OPEN) {
    ws.send(JSON.stringify({ type: 'envelope', envelope }));
    return true;
  }
  return false;
}

function flushQueue(userId) {
  const queue = queues.get(userId);
  if (!queue) return;
  const remaining = queue.filter(({ envelope }) => !deliver(userId, envelope));
  if (remaining.length) queues.set(userId, remaining);
  else queues.delete(userId);
}

setInterval(() => {
  const cutoff = Date.now() - MAX_QUEUE_AGE_MS;
  for (const [userId, queue] of queues) {
    const fresh = queue.filter((item) => item.queuedAt > cutoff);
    if (fresh.length) queues.set(userId, fresh);
    else queues.delete(userId);
  }
}, 60 * 1000);

wss.on('connection', (ws) => {
  let userId = null;

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return;
    }

    if (msg.type === 'register' && typeof msg.userId === 'string') {
      userId = msg.userId;
      clients.set(userId, ws);
      ws.send(JSON.stringify({ type: 'registered', userId }));
      flushQueue(userId);
      return;
    }

    if (msg.type === 'send' && msg.envelope && typeof msg.envelope.to === 'string') {
      const { envelope } = msg;
      if (!deliver(envelope.to, envelope)) {
        if (!queues.has(envelope.to)) queues.set(envelope.to, []);
        queues.get(envelope.to).push({ envelope, queuedAt: Date.now() });
      }
      ws.send(JSON.stringify({ type: 'ack', id: envelope.id }));
    }
  });

  ws.on('close', () => {
    if (userId && clients.get(userId) === ws) clients.delete(userId);
  });
});

server.listen(PORT, () => {
  console.log(`PrivaChat relay listening on :${PORT} (HTTP health + WS, RAM only, zero persistence)`);
});
