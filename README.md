# SATYAM CONVO — Backend Server (`ws3-fca` + Express + SQLite)

## Overview
Production Node.js backend for **SATYAM CONVO** featuring:
- **`ws3-fca` (FCA Library)** integration with AppState JSON, session cookie, and authorized API token support
- **AES-256-GCM** encrypted token storage at rest & strict secret redaction in all logs
- **SQLite (WAL)** persistence for tasks, tokens, authorized Group UIDs, and console logs
- **Automatic Rate-Limit Protection** with safe cooldown & retry
- **WebSocket Live Console** (`/ws/console`) + REST API (`/api/*`)
- **Automatic Crash Recovery** resuming interrupted tasks from their last saved index

## Quick Start (Local or VPS)
```bash
cd server
cp .env.example .env
# Edit .env and set strong JWT_SECRET and TOKEN_ENCRYPTION_KEY
npm install
npm start
```

## 24/7 Long-Term Deployment (Docker / PM2 / HTTPS)
1. **Docker Compose**:
   ```bash
   docker compose up -d --build
   ```
2. **PM2 (Linux VPS)**:
   ```bash
   npm install -g pm2
   pm2 start ecosystem.config.js
   pm2 save
   pm2 startup
   ```
3. **HTTPS Reverse Proxy (Nginx + Certbot)**:
   Proxy `https://your-domain.com` -> `http://127.0.0.1:3000` (with WebSocket upgrade headers for `/ws/console`).
4. **Cloud PaaS (Render / Railway / Fly.io)**:
   Deploy the `/server` directory with `npm start`, attach a persistent disk at `/app/data`, and enter your HTTPS URL inside the **Server** tab of the SATYAM CONVO Android app.
