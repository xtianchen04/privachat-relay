// PrivaChat relay: forwards end-to-end-encrypted envelopes between clients.
// Privacy guarantees enforced here:
//   - payloads are opaque ciphertext; the relay cannot read them
//   - nothing is ever written to disk; offline queues and push tokens live in
//     RAM only, wiped on restart
//   - queued envelopes are deleted the moment they are delivered
//   - undelivered envelopes expire after MAX_QUEUE_AGE_MS
//   - wake-up pushes carry a generic title only — never message content
const http = require('http');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8787;
const MAX_QUEUE_AGE_MS = 24 * 60 * 60 * 1000;
const EXPO_PUSH_URL = 'https://exp.host/--/api/v2/push/send';

const clients = new Map(); // userId -> ws
const queues = new Map(); // userId -> [{envelope, queuedAt}]
const pushTokens = new Map(); // userId -> Expo push token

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

// Wakes a recipient's device via Expo's push service when they're not
// connected. Content-blind by design: the relay cannot decrypt the envelope,
// so the notification carries no message text, only a generic prompt.
async function notifyOffline(userId) {
  const token = pushTokens.get(userId);
  if (!token) return;
  try {
    await fetch(EXPO_PUSH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        to: token,
        title: 'Umbra',
        body: 'Nouveau message chiffré',
        sound: 'default',
        priority: 'high',
      }),
    });
  } catch {
    // Push delivery is best-effort; the message itself is already queued.
  }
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
      if (typeof msg.pushToken === 'string' && msg.pushToken) {
        pushTokens.set(userId, msg.pushToken);
      }
      ws.send(JSON.stringify({ type: 'registered', userId }));
      flushQueue(userId);
      return;
    }

    if (msg.type === 'push-token' && userId && typeof msg.token === 'string') {
      pushTokens.set(userId, msg.token);
      return;
    }

    if (msg.type === 'send' && msg.envelope && typeof msg.envelope.to === 'string') {
      const { envelope } = msg;
      if (!deliver(envelope.to, envelope)) {
        if (!queues.has(envelope.to)) queues.set(envelope.to, []);
        queues.get(envelope.to).push({ envelope, queuedAt: Date.now() });
        notifyOffline(envelope.to);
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
