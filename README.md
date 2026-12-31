# ScamShield Family

A scam checker built for Pakistani families. Paste a suspicious SMS, WhatsApp
message, link or call transcript — in Roman Urdu, Urdu or English — and get a
clear risk score, the reasons behind it in simple Roman Urdu, and what to do
next. Guardians can watch over family members and get alerted when someone at
home checks something dangerous.

## Why this exists

Most scam losses at home do not start with hacking. They start with a message:
"aap ka account band ho jayega", a fake JazzCash / EasyPaisa / bank link, a
prize that was never won, a caller asking for an OTP. Elders and first-time
smartphone users are the main target, and the message is usually in Roman
Urdu — so the warning has to be in Roman Urdu too.

## Features

- **Message checker** — paste a message or call transcript, get a 0–100 risk
  score, a verdict (safe / suspicious / dangerous), reasons in Roman Urdu and
  safe next steps.
- **Link analysis** — checks links for look-alike bank and wallet domains,
  URL shorteners, raw IP hosts, suspicious words and other phishing signals.
- **Family protection** — a guardian account manages family members; high-risk
  checks by a member raise an alert for the guardian.
- **History and dashboard** — every check is saved, with trends, top scam
  types and a family safety summary.
- **Measured, not guessed** — a labelled synthetic dataset of scam and safe
  messages ships with the project, and an evaluation report shows accuracy
  and false alarms.
- **Runs without any account or key** — the rules engine works fully offline.
  An AI provider can be added through environment config for a second opinion;
  without one, the app says so honestly and still gives the rules verdict.

## Roles

- **Guardian** — creates the family, adds members, sees alerts and history.
- **Member** — checks messages and links; dangerous results alert the guardian.

Public registration always creates a guardian account. Member accounts are
created by a guardian or by the seed script, never from a public request.

## Tech stack

- **Client:** React + Vite
- **Server:** Node.js + Express, JWT auth, bcrypt password hashing
- **Database:** MongoDB via Mongoose when `MONGODB_URI` is set; otherwise the
  server runs on in-memory data so the demo works with zero setup (data
  resets on restart)

## Run locally

You need Node.js 18 or newer.

```bash
# 1. Server
cd server
cp .env.example .env        # set JWT_SECRET to any long random string
npm install
npm start                   # http://localhost:5000

# 2. Client (second terminal)
cd client
cp .env.example .env
npm install
npm run dev                 # http://localhost:5173
```

Open http://localhost:5173, create a guardian account and sign in.

### Optional: MongoDB and demo accounts

Set `MONGODB_URI` in `server/.env`, fill the `DEMO_GUARDIAN_*` and
`DEMO_MEMBER_*` values, then run:

```bash
cd server
npm run seed
```

### Tests

```bash
cd server
npm test
```

## Environment variables

Server (`server/.env`):

| Variable | Purpose |
| --- | --- |
| `PORT` | API port (default 5000) |
| `MONGODB_URI` | MongoDB connection string; empty = in-memory demo mode |
| `JWT_SECRET` | Secret used to sign login tokens (required) |
| `CLIENT_URL` | Allowed browser origin(s), comma-separated |
| `AI_PROVIDER` / `AI_API_KEY` | Optional AI second opinion; empty = rules only |
| `DEMO_GUARDIAN_EMAIL` / `DEMO_GUARDIAN_PASSWORD` | Seed guardian account |
| `DEMO_MEMBER_EMAIL` / `DEMO_MEMBER_PASSWORD` | Seed member account |
| `TRUST_PROXY` | Set to `1` behind a host proxy so rate limits see real IPs |

Client (`client/.env`):

| Variable | Purpose |
| --- | --- |
| `VITE_API_URL` | API base URL (default http://localhost:5000) |

## Security notes

- Passwords are hashed with bcrypt; hashes are never sent to the client.
- Login errors never reveal whether an email has an account.
- Auth routes are rate limited; role checks run on the server for every
  protected route.
- No secrets in the repo — everything sensitive comes from the environment.

## Project structure

```
client/   React app (Vite)
server/   Express API
  src/models/      Mongoose models
  src/store/       Data stores (in-memory + Mongoose)
  src/services/    Business logic (auth, scam engine, ...)
  src/routes/      API routes
  tests/           Node test runner suites
```
