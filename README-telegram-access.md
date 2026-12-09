# Наедине — Telegram access API

Render web service for verifying Telegram channel membership before returning protected blocks 3–17.

## Required environment variables

- `TELEGRAM_BOT_TOKEN` — token for @NaedineAccessBot. Keep secret.
- `TELEGRAM_CHANNEL_ID` — defaults to `@zhenazekaa`.
- `FIREBASE_SERVICE_ACCOUNT_JSON` — complete Firebase service-account JSON.
- `FIREBASE_PROJECT_ID` — `koloda-app` (optional if present in service-account JSON).
- `PROTECTED_QUESTIONS_JSON` — private JSON object containing blocks 3–7; keep this only in Render environment variables, never in the public repository.

The bot must be an administrator of @zhenazekaa. Configure the Telegram Login Widget domain with @BotFather for `naedine-love.github.io` using `/setdomain`.

The API verifies Firebase ID tokens, checks Telegram channel membership through the bot, stores the Telegram binding privately, and grants/removes server-only Firestore entitlements. Blocks 1–2 remain free; blocks 3–17 require an active channel subscription. A subscription by either room participant unlocks the protected blocks for both. The private Render question payload currently supplies blocks 3–7; prompts for blocks 8–17 are bundled with the static frontend, while access to those blocks is gated by the app and Firestore rules.

## Endpoints

- `GET /health`
- `POST /api/telegram/start` — creates a short-lived bot deep-link session.
- `POST /api/telegram/status` — polls the user's bot verification session.
- `POST /api/telegram/verify` — Authorization: Bearer Firebase ID token; JSON body `{ "telegram": { ...widget data } }`
- `POST /api/telegram/access` — Authorization: Bearer Firebase ID token; rechecks the bound Telegram account's membership.

Deploy as a Node web service with build command `npm install` and start command `npm start`.
