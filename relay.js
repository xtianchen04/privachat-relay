// PrivaChat relay: forwards end-to-end-encrypted envelopes between clients.
// Privacy guarantees enforced here:
//   - payloads are opaque ciphertext; the relay cannot read them
//   - nothing is ever written to disk; offline queues and push tokens live in
//     RAM only, wiped on restart
//   - queued envelopes are deleted the moment they are delivered
//   - undelivered envelopes expire after MAX_QUEUE_AGE_MS
//   - wake-up pushes carry a generic title only — never message content
const http = require('http');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');
const { apnsConfigured, sendVoipPush } = require('./apns');

const PORT = process.env.PORT || 8787;
const MAX_QUEUE_AGE_MS = 24 * 60 * 60 * 1000;
const EXPO_PUSH_URL = 'https://exp.host/--/api/v2/push/send';

// Abuse and memory bounds. The queue lives in RAM (free plan: 512 MB), so an
// unbounded queue lets a few oversized sends to random ids crash the instance
// and wipe every user's pending messages. All limits refuse EXPLICITLY (a
// 'nack' with a reason) rather than dropping silently.
// The app lets a user send a document of up to 11 M base64 characters. That text is
// encrypted and base64-encoded AGAIN inside the envelope, so the largest legitimate
// envelope is ~14.7 MB (14.0 MiB). A smaller cap silently kills the connection of
// anyone sending a document above ~4.7 MB (an earlier 8 MiB cap did exactly that).
const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_QUEUE_ITEMS_PER_USER = 200;
const MAX_QUEUE_BYTES_PER_USER = 48 * 1024 * 1024; // room for a few large documents
const MAX_QUEUE_BYTES_GLOBAL = 160 * 1024 * 1024;
const RATE_WINDOW_MS = 10 * 1000;
const RATE_MAX_MESSAGES = 200; // per connection per window; call signalling (ICE candidates) is bursty
const MAX_CONNECTIONS_PER_IP = 50; // shared NAT / office networks are legitimate
// Heartbeat: a phone killed or lost off-network never sends a TCP FIN, so
// without this the relay keeps believing a dead socket is connected and sends
// NO wake-up push — messages vanish into a socket that nobody reads, and calls
// never ring.
const HEARTBEAT_MS = 15 * 1000;
const STALE_AFTER_MS = 20 * 1000; // a live idle socket answers within HEARTBEAT_MS

const clients = new Map(); // userId -> ws
const queues = new Map(); // userId -> [{envelope, queuedAt, size}]
const connectionsPerIp = new Map(); // ip -> open connection count
const pushTokens = new Map(); // userId -> Expo push token
const voipTokens = new Map(); // userId -> iOS PushKit token (native VoIP ring)

const PRIVACY_POLICY_HTML = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pénombre — Politique de confidentialité / Privacy Policy</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 720px; margin: 0 auto; padding: 32px 20px 80px; line-height: 1.6; color: #1a1a1a; background: #fff; }
  h1 { font-size: 1.6rem; margin-bottom: 4px; }
  h2 { font-size: 1.15rem; margin-top: 2.2em; border-top: 1px solid #eee; padding-top: 1.2em; }
  .lang-note { color: #666; font-size: 0.9rem; margin-bottom: 2em; }
  .updated { color: #888; font-size: 0.85rem; }
  ul { padding-left: 1.3em; }
  code { background: #f2f2f2; padding: 1px 5px; border-radius: 3px; font-size: 0.9em; }
  hr { margin: 3em 0; border: none; border-top: 2px solid #eee; }
</style>
</head>
<body>

<h1>Pénombre — Politique de confidentialité</h1>
<p class="updated">Dernière mise à jour : 24 août 2026</p>
<p class="lang-note">English version below.</p>

<p>Pénombre est une messagerie chiffrée de bout en bout, développée par Fjord Tech Finance et exploitée par OICS (Organisme d'Intervention Communautaire Spécialisée). Cette politique explique quelles données l'application traite et pourquoi.</p>

<h2>Aucun compte, aucune donnée d'inscription</h2>
<p>Pénombre ne demande ni numéro de téléphone, ni courriel, ni mot de passe. Au premier lancement, l'application génère une identité cryptographique directement sur ton appareil. Cette identité n'est jamais transmise à un serveur central : tu la partages toi-même, par QR code ou en la collant, uniquement avec les personnes que tu choisis de contacter.</p>

<h2>Chiffrement de bout en bout</h2>
<p>Chaque message, photo et appel est chiffré sur ton appareil et déchiffré uniquement sur celui du destinataire. Personne d'autre — ni Fjord Tech Finance, ni OICS, ni le serveur relais — ne peut lire le contenu de tes échanges.</p>

<h2>Stockage local</h2>
<p>Toutes tes conversations, contacts et paramètres sont stockés uniquement sur ton appareil, chiffrés au repos. Rien n'est copié vers un serveur. Tu peux supprimer ces données à tout moment depuis l'application, ou instantanément via un code de destruction si tu en configures un.</p>

<h2>Le serveur relais</h2>
<p>Pour acheminer un message quand le destinataire n'est pas connecté, Pénombre passe par un serveur relais que nous exploitons. Ce relais :</p>
<ul>
  <li>ne voit jamais que du texte chiffré (ciphertext) — il ne peut pas le lire ;</li>
  <li>ne l'écrit jamais sur disque : la file d'attente hors ligne vit uniquement en mémoire (RAM) ;</li>
  <li>supprime chaque message dès qu'il est livré, ou après 24 heures s'il ne l'a pas été ;</li>
  <li>ne conserve aucun journal de qui parle à qui.</li>
</ul>

<h2>Notifications</h2>
<p>Si tu autorises les notifications, Pénombre utilise les services de notification d'Apple et de Google (via Expo) pour te signaler un message ou un appel entrant quand l'app est fermée. Ces notifications sont volontairement génériques (par exemple « Nouveau message chiffré ») : elles ne contiennent jamais le contenu réel de tes messages, que le relais ne peut de toute façon pas lire.</p>

<h2>Appels audio et vidéo</h2>
<p>Les appels sont établis en pair-à-pair et chiffrés. Un mode optionnel de protection IP relaie le média chiffré via un serveur TURN plutôt que d'exposer directement l'adresse réseau des deux appareils ; ce serveur relaie des flux chiffrés sans y accéder en clair.</p>

<h2>Fonction Entreprise et réponse automatique (optionnelle)</h2>
<p>Si tu actives un profil d'entreprise avec réponse automatique en mode IA, le message du client entrant est transmis à un service d'assistance externe (infrastructure Supabase et modèle de langage Anthropic) pour rédiger une réponse suggérée. Cette fonction est désactivée par défaut, entièrement optionnelle, et ne concerne que les échanges avec un profil d'entreprise — jamais tes conversations personnelles, qui restent chiffrées de bout en bout et invisibles à quiconque en dehors de la conversation.</p>

<h2>Importation d'historique</h2>
<p>Si tu importes un historique WhatsApp ou Telegram, ce fichier est analysé entièrement sur ton appareil. Rien n'est téléversé vers un serveur.</p>

<h2>Ce que nous ne faisons pas</h2>
<ul>
  <li>Nous ne vendons aucune donnée — il n'y en a aucune à vendre.</li>
  <li>Nous n'affichons aucune publicité.</li>
  <li>Nous n'utilisons aucun outil d'analyse ou de suivi tiers dans l'application.</li>
  <li>Nous ne maintenons aucun annuaire central d'utilisateurs.</li>
</ul>

<h2>Enfants</h2>
<p>Pénombre ne s'adresse pas aux enfants de moins de 13 ans et ne collecte sciemment aucune donnée les concernant.</p>

<h2>Modifications</h2>
<p>Si cette politique change, la nouvelle version sera publiée à cette même adresse avec une date de mise à jour révisée.</p>

<h2>Nous contacter</h2>
<p>Des questions sur cette politique ? Écris à <a href="mailto:support@ocis-scio.ca">support@ocis-scio.ca</a>.</p>

<hr>

<h1>Pénombre — Privacy Policy</h1>
<p class="updated">Last updated: August 24, 2026</p>

<p>Pénombre is an end-to-end encrypted messenger, developed by Fjord Tech Finance and operated by OICS (Organisme d'Intervention Communautaire Spécialisée). This policy explains what data the app handles and why.</p>

<h2>No account, no sign-up data</h2>
<p>Pénombre never asks for a phone number, email, or password. On first launch, the app generates a cryptographic identity directly on your device. That identity is never sent to a central server: you share it yourself, by QR code or by pasting it, only with the people you choose to contact.</p>

<h2>End-to-end encryption</h2>
<p>Every message, photo, and call is encrypted on your device and decrypted only on the recipient's. No one else — not Fjord Tech Finance, not OICS, not the relay server — can read the content of your exchanges.</p>

<h2>Local storage</h2>
<p>All your conversations, contacts, and settings are stored only on your device, encrypted at rest. Nothing is copied to a server. You can delete this data at any time from within the app, or instantly via a kill code if you configure one.</p>

<h2>The relay server</h2>
<p>To deliver a message when the recipient isn't connected, Pénombre passes through a relay server we operate. This relay:</p>
<ul>
  <li>only ever sees encrypted ciphertext — it cannot read it;</li>
  <li>never writes it to disk: the offline queue lives in memory (RAM) only;</li>
  <li>deletes each message as soon as it's delivered, or after 24 hours if it isn't;</li>
  <li>keeps no log of who is talking to whom.</li>
</ul>

<h2>Notifications</h2>
<p>If you allow notifications, Pénombre uses Apple's and Google's notification services (via Expo) to alert you to a message or incoming call while the app is closed. These notifications are deliberately generic (e.g. "New encrypted message"): they never contain your actual message content, which the relay can't read anyway.</p>

<h2>Audio and video calls</h2>
<p>Calls are established peer-to-peer and encrypted. An optional IP-protection mode relays the encrypted media through a TURN server instead of exposing both devices' network addresses directly; that server relays encrypted streams without accessing them in the clear.</p>

<h2>Business feature and auto-reply (optional)</h2>
<p>If you enable a business profile with AI auto-reply, the incoming client's message is sent to an external assistance service (Supabase infrastructure and an Anthropic language model) to draft a suggested reply. This feature is off by default, entirely optional, and only applies to conversations with a business profile — never to your personal conversations, which remain end-to-end encrypted and invisible to anyone outside the conversation.</p>

<h2>History import</h2>
<p>If you import a WhatsApp or Telegram history file, it is parsed entirely on your device. Nothing is uploaded to a server.</p>

<h2>What we don't do</h2>
<ul>
  <li>We don't sell any data — there is none to sell.</li>
  <li>We don't show ads.</li>
  <li>We don't use any third-party analytics or tracking tools in the app.</li>
  <li>We don't maintain a central user directory.</li>
</ul>

<h2>Children</h2>
<p>Pénombre is not directed at children under 13 and does not knowingly collect data about them.</p>

<h2>Changes</h2>
<p>If this policy changes, the new version will be published at this same address with a revised update date.</p>

<h2>Contact us</h2>
<p>Questions about this policy? Email <a href="mailto:support@ocis-scio.ca">support@ocis-scio.ca</a>.</p>

</body>
</html>
`;

// Minimal HTTP surface so hosting platforms (Render, Railway, Fly) can
// health-check the service; the WebSocket server shares the same port.
// /privacy serves a static bilingual policy page — required by app store
// listings (Google Play, Apple) and kept here since this relay is the
// project's only always-on public HTTP endpoint.
const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', connections: clients.size, queued: queues.size }));
    return;
  }
  if (req.url === '/privacy') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(PRIVACY_POLICY_HTML);
    return;
  }
  res.writeHead(404);
  res.end();
});

// maxPayload: ws defaults to 100 MiB per message, which one client can use to
// exhaust memory. Oversized frames close the connection with code 1009.
const wss = new WebSocketServer({ server, maxPayload: MAX_MESSAGE_BYTES });

function clientIp(req) {
  // Behind Render's proxy the real client is the first x-forwarded-for entry.
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function queueBytes(items) {
  let total = 0;
  for (const it of items) total += it.size;
  return total;
}

function globalQueueBytes() {
  let total = 0;
  for (const items of queues.values()) total += queueBytes(items);
  return total;
}

// Returns null when queued, or a short reason string when refused.
function enqueue(userId, envelope) {
  const size = Buffer.byteLength(JSON.stringify(envelope));
  const items = queues.get(userId) || [];
  if (items.length >= MAX_QUEUE_ITEMS_PER_USER) return 'recipient-queue-full';
  if (queueBytes(items) + size > MAX_QUEUE_BYTES_PER_USER) return 'recipient-queue-full';
  if (globalQueueBytes() + size > MAX_QUEUE_BYTES_GLOBAL) return 'relay-busy';
  items.push({ envelope, queuedAt: Date.now(), size });
  queues.set(userId, items);
  return null;
}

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
// so the notification carries no message text, only a generic prompt. The
// optional `hint` (never derived from the encrypted payload — set explicitly by
// the sender) lets a call wake the device as an incoming call rather than a
// plain message.
async function notifyOffline(userId, hint) {
  const isCall = hint === 'call';

  // Native VoIP ring: for a call to an iOS device that registered a PushKit
  // token, a VoIP push makes the phone ring full-screen via CallKit even when
  // the app is killed or locked. The payload carries only a random call id —
  // no caller identity. If it lands, we skip the plain Expo banner to avoid a
  // duplicate alert; otherwise we fall through to the best-effort push below.
  if (isCall && apnsConfigured()) {
    const voipToken = voipTokens.get(userId);
    if (voipToken) {
      const ok = await sendVoipPush(voipToken, { uuid: crypto.randomUUID(), video: false });
      if (ok) return;
    }
  }

  const token = pushTokens.get(userId);
  if (!token) {
    // Diagnostic only: no identifiers are logged, just whether a call could be woken.
    if (isCall) console.log('call push: skipped, no push token registered for recipient');
    return;
  }
  try {
    const res = await fetch(EXPO_PUSH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        to: token,
        title: 'Pénombre',
        body: isCall ? 'Appel entrant' : 'Nouveau message chiffré',
        sound: 'default',
        priority: 'high',
        // Message wake-ups go to the high-importance 'messages' channel (banner + sound).
        // Safe: a device only ever has a push token AFTER the app created that channel.
        // Calls are left on the default channel, because the 'calls' channel is not
        // guaranteed to exist on every installed version, and Expo shows nothing at all
        // for a notification whose channel is missing.
        ...(isCall ? {} : { channelId: 'messages' }),
        // An unanswered call is worthless after a minute; a message can wait
        // as long as the relay would keep it queued.
        ttl: isCall ? 45 : MAX_QUEUE_AGE_MS / 1000,
        // Interruption level lifts the call alert above normal notifications
        // on iOS so it's more likely to break through Focus modes.
        interruptionLevel: isCall ? 'time-sensitive' : 'active',
      }),
    });
    // A dead token (app uninstalled, token rotated) would otherwise stay in
    // RAM forever and every future wake-up for this user would silently fail.
    const body = await res.json().catch(() => null);
    const ticket = body && body.data && (Array.isArray(body.data) ? body.data[0] : body.data);
    if (ticket && ticket.status === 'error') {
      if (ticket.details && ticket.details.error === 'DeviceNotRegistered') pushTokens.delete(userId);
      if (isCall) console.log('call push: Expo rejected ticket:', ticket.details && ticket.details.error);
    } else if (isCall) {
      console.log('call push: accepted by Expo');
    }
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

// Heartbeat sweep: ping every connection; one that has not answered since the
// previous sweep is dead (phone killed, network lost) and is terminated so the
// relay stops believing it is reachable.
setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    try { ws.ping(); } catch { /* socket already closing */ }
  }
}, HEARTBEAT_MS);

wss.on('connection', (ws, req) => {
  const ip = clientIp(req);
  const open = connectionsPerIp.get(ip) || 0;
  if (open >= MAX_CONNECTIONS_PER_IP) {
    ws.close(1013, 'too-many-connections');
    return;
  }
  connectionsPerIp.set(ip, open + 1);

  let userId = null;
  let windowStart = Date.now();
  let windowCount = 0;
  ws.isAlive = true;
  ws.lastSeen = Date.now();

  // Without an 'error' listener, ws re-throws (e.g. "Max payload size
  // exceeded") as an uncaught exception that would crash the whole relay.
  ws.on('error', () => ws.terminate());
  ws.on('pong', () => {
    ws.isAlive = true;
    ws.lastSeen = Date.now();
  });

  ws.on('message', (raw) => {
    ws.isAlive = true;
    ws.lastSeen = Date.now();
    const now = Date.now();
    if (now - windowStart > RATE_WINDOW_MS) {
      windowStart = now;
      windowCount = 0;
    }
    windowCount += 1;
    const overRate = windowCount > RATE_MAX_MESSAGES;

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
      if (typeof msg.voipToken === 'string' && msg.voipToken) {
        voipTokens.set(userId, msg.voipToken);
      }
      ws.send(JSON.stringify({ type: 'registered', userId }));
      flushQueue(userId);
      return;
    }

    if (msg.type === 'push-token' && userId && typeof msg.token === 'string') {
      pushTokens.set(userId, msg.token);
      return;
    }

    if (msg.type === 'voip-token' && userId && typeof msg.token === 'string') {
      voipTokens.set(userId, msg.token);
      return;
    }

    if (msg.type === 'send' && msg.envelope && typeof msg.envelope.to === 'string') {
      const { envelope } = msg;
      // Explicit refusal, never a silent drop: the client can tell the user
      // (or retry) instead of believing the message left.
      if (overRate) {
        ws.send(JSON.stringify({ type: 'nack', id: envelope.id, reason: 'rate-limited' }));
        return;
      }
      // A recipient whose socket has not answered a ping lately is almost
      // certainly gone (killed app, lost network). Treat it as offline so the
      // message is queued AND a wake-up push is sent — otherwise it is written
      // into a dead socket and lost, and a call never rings.
      const target = clients.get(envelope.to);
      if (target && Date.now() - target.lastSeen > STALE_AFTER_MS) {
        clients.delete(envelope.to);
        target.terminate();
      }
      if (!deliver(envelope.to, envelope)) {
        const refused = enqueue(envelope.to, envelope);
        if (refused) {
          ws.send(JSON.stringify({ type: 'nack', id: envelope.id, reason: refused }));
          return;
        }
        notifyOffline(envelope.to, envelope.hint);
      }
      ws.send(JSON.stringify({ type: 'ack', id: envelope.id }));
    }
  });

  ws.on('close', () => {
    if (userId && clients.get(userId) === ws) clients.delete(userId);
    const n = (connectionsPerIp.get(ip) || 1) - 1;
    if (n <= 0) connectionsPerIp.delete(ip);
    else connectionsPerIp.set(ip, n);
  });
});

server.listen(PORT, () => {
  console.log(`PrivaChat relay listening on :${PORT} (HTTP health + WS, RAM only, zero persistence)`);
});
