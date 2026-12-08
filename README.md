# MailTrack CRM

A single-user Gmail conversation tracker for vendor and contact follow-up.

## Deployment architecture
- Vercel Node.js / Express backend
- Static browser interface in `public/`
- Neon PostgreSQL via `@neondatabase/serverless` for persistent contacts, activity, settings, and OAuth tokens
- Gmail OAuth scope: `https://www.googleapis.com/auth/gmail.readonly` only

## Required Vercel environment variables
- `DATABASE_URL`: Neon pooled connection string
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REDIRECT_URI`: `https://YOUR-VERCEL-DOMAIN/auth/google/callback`
- `APP_URL`: `https://YOUR-VERCEL-DOMAIN`
- `SESSION_SECRET`: long random secret (at least 32 characters)
- `ALLOWED_EMAIL`: the one Google mailbox permitted to use this single-user deployment

Do not commit secrets or place them in chat. Add them only in Vercel Project Settings → Environment Variables.

## Gmail setup
Enable Gmail API in Google Cloud, configure an OAuth consent screen, add the allowed mailbox as a test user if the app remains in Testing, and register the exact callback URL above as an Authorized redirect URI.

## Data and privacy
The Gmail integration is read-only. It does not send, draft, delete, label, archive, or mark messages as read. Pipeline statuses and notes are stored in the app database only. Gmail's API does not provide dependable recipient-open tracking; **Email Seen** is a manual status.

## Deployment status
This repository is the source project. It is not live until the Vercel project is connected, the Neon database is provisioned, all environment variables are set, and the production deployment is verified.
