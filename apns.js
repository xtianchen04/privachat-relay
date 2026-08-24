// APNs VoIP push sender — zero third-party dependencies (Node's built-in
// http2 + crypto only), matching the relay's dependency-light ethos.
//
// Sends a PushKit "voip" push so an offline callee's phone rings natively via
// CallKit. The payload carries ONLY a random call UUID (and a video flag) —
// never the caller's identity — so Apple's servers never learn who is calling
// whom for a given ring.
//
// SECRETS: the APNs signing key (.p8) is NEVER stored in this repo. It is read
// at runtime from the environment. Set these on your host (e.g. Render):
//   APNS_KEY_ID     – the 10-char Key ID of your APNs Auth Key
//   APNS_TEAM_ID    – your 10-char Apple Team ID
//   APNS_BUNDLE_ID  – app bundle id (defaults to com.fjordtech.umbra)
//   APNS_HOST       – api.push.apple.com (default) or api.sandbox.push.apple.com
//                     Use the sandbox host for development/dev-client builds;
//                     the production host for TestFlight and App Store builds.
//   and ONE of:
//   APNS_KEY        – the full .p8 PEM contents (paste into a secret env var), or
//   APNS_KEY_PATH   – path to the .p8 file (e.g. a Render secret file mount)
const http2 = require('http2');
const crypto = require('crypto');
const fs = require('fs');

const KEY_ID = process.env.APNS_KEY_ID;
const TEAM_ID = process.env.APNS_TEAM_ID;
const BUNDLE_ID = process.env.APNS_BUNDLE_ID || 'com.fjordtech.umbra';
const HOST = process.env.APNS_HOST || 'api.push.apple.com';

function loadKey() {
  if (process.env.APNS_KEY) return process.env.APNS_KEY;
  if (process.env.APNS_KEY_PATH) {
    try {
      return fs.readFileSync(process.env.APNS_KEY_PATH, 'utf8');
    } catch {
      return null;
    }
  }
  return null;
}

const AUTH_KEY = loadKey();

// VoIP pushes are only sent when fully configured; otherwise the relay simply
// falls back to its existing best-effort Expo notification.
function apnsConfigured() {
  return Boolean(KEY_ID && TEAM_ID && AUTH_KEY);
}

// Apple requires the provider JWT be refreshed every 20–60 min and rejects
// tokens older than 1h. Cache and regenerate well within that window.
let cachedJwt = null;
let cachedAt = 0;
const JWT_TTL_MS = 40 * 60 * 1000;

function providerToken() {
  const now = Date.now();
  if (cachedJwt && now - cachedAt < JWT_TTL_MS) return cachedJwt;
  const header = { alg: 'ES256', kid: KEY_ID };
  const payload = { iss: TEAM_ID, iat: Math.floor(now / 1000) };
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const signingInput = `${b64(header)}.${b64(payload)}`;
  // dsaEncoding 'ieee-p1363' yields the raw R||S signature JOSE/ES256 expects
  // (not the DER encoding crypto.sign produces by default).
  const signature = crypto
    .sign('sha256', Buffer.from(signingInput), { key: AUTH_KEY, dsaEncoding: 'ieee-p1363' })
    .toString('base64url');
  cachedJwt = `${signingInput}.${signature}`;
  cachedAt = now;
  return cachedJwt;
}

// One reused HTTP/2 session to APNs, lazily (re)opened. APNs multiplexes many
// requests over a single connection.
let session = null;
function getSession() {
  if (session && !session.closed && !session.destroyed) return session;
  session = http2.connect(`https://${HOST}:443`);
  session.on('error', () => { session = null; });
  session.on('goaway', () => { try { session.close(); } catch {} session = null; });
  return session;
}

// Sends a VoIP push to one PushKit token. Resolves to true on APNs 200.
// Best-effort: any failure resolves false so the caller can fall back.
function sendVoipPush(voipToken, { uuid, video }) {
  return new Promise((resolve) => {
    if (!apnsConfigured() || !voipToken) return resolve(false);
    let jwt;
    try {
      jwt = providerToken();
    } catch {
      return resolve(false);
    }
    const body = Buffer.from(JSON.stringify({ uuid, video: Boolean(video) }));
    let s;
    try {
      s = getSession();
    } catch {
      return resolve(false);
    }
    let req;
    try {
      req = s.request({
        ':method': 'POST',
        ':path': `/3/device/${voipToken}`,
        'authorization': `bearer ${jwt}`,
        'apns-topic': `${BUNDLE_ID}.voip`,
        'apns-push-type': 'voip',
        'apns-priority': '10',
        'apns-expiration': '0',
        'content-type': 'application/json',
        'content-length': body.length,
      });
    } catch {
      return resolve(false);
    }
    let status = 0;
    req.on('response', (headers) => { status = headers[':status']; });
    req.on('error', () => resolve(false));
    req.on('end', () => resolve(status === 200));
    req.setTimeout(5000, () => { try { req.close(); } catch {} resolve(false); });
    req.end(body);
  });
}

module.exports = { apnsConfigured, sendVoipPush };
