# REPRISE — PrivaChat Relay

Mis à jour le 20 décembre 2026.

## À quoi ça sert
Petit serveur relais WebSocket pour l'application PrivaChat. Il transporte des messages déjà chiffrés, ne les lit pas et ne les écrit pas sur disque.

## Où c'est publié
Hébergé sur Render (service gratuit). Une page d'état `/health` existe.

## Où est le code et services
- Code : ce dépôt, branche `main`. Node.js (`relay.js`, `apns.js`).
- Services : Render, Apple Push Notifications.
- Variables (noms seulement) : `PORT`, `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_BUNDLE_ID`, `APNS_KEY`, `APNS_KEY_PATH`, `APNS_HOST`.

## État actuel
Actif : dernier commit le 9 décembre 2026 (limite de charge portée à 16 Mio). Le service gratuit s'endort ; l'application cliente le réveille par un ping régulier (voir le dépôt `penombre-app`).

## Branches non fusionnées
Aucune.

## Comment relancer
```bash
npm install
node relay.js      # écoute sur le port 8787 par défaut
```
Déploiement : voir `README.md` et `render.yaml`.

## Comptes à vérifier
GitHub, Render, Apple Developer.
