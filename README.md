# railway-node

Node web app, no dependencies.

- `GET /` returns `ok`
- `WS /WS` VLESS over WebSocket (TCP)
- `GET /sub` base64 subscription

Environment variables: `PORT` (default 8080), `UUID`, `NODES` (`name|host,name|host`).
