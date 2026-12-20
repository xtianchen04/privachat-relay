# PrivaChat Relay

Serveur relais WebSocket sans persistance pour PrivaChat. Il transporte des
enveloppes chiffrées de bout en bout : il ne peut pas lire les messages, ne les
écrit jamais sur disque, et supprime les messages hors ligne dès leur livraison.

## Local

```
npm install
node relay.js
# écoute sur :8787 (HTTP /health + WebSocket)
```

## Déploiement sur Render (gratuit, WebSocket supporté)

1. Pousser ce dossier sur GitHub (déjà fait si tu lis ceci depuis le repo).
2. Sur https://render.com → New → Web Service → connecter le repo.
3. Render détecte `render.yaml` automatiquement. Sinon :
   - Build Command : `npm install`
   - Start Command : `node relay.js`
   - Health Check Path : `/health`
4. Déployer. Render fournit une URL type `https://privachat-relay.onrender.com`.
5. Dans l'app, créer un fichier `.env` (voir `.env.example`) avec :
   `EXPO_PUBLIC_RELAY_URL=wss://privachat-relay.onrender.com`
   (noter le `wss://`, pas `https://`).

## Autres hébergeurs

`render.yaml` est spécifique à Render, mais `relay.js` tourne partout où Node +
WebSocket sont supportés (Railway, Fly.io, un VPS). Le port est lu depuis
`process.env.PORT`.

## Garanties de confidentialité

- Charge utile = ciphertext opaque, illisible par le relais.
- Files d'attente hors ligne en RAM uniquement, jamais sur disque.
- Enveloppe supprimée dès livraison, ou expirée après 24 h.

> Reprise du projet (où c'est publié, services, état, comment relancer) : voir [REPRISE.md](REPRISE.md).
