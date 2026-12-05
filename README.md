# AgendaOS

A multi-account agenda app built with HTML/CSS/JavaScript, Node.js, Express, and Turso (libSQL).

## 1. Requirements
- Node.js 18 or newer
- A Turso database URL and auth token

## 2. Install
```bash
npm install
```

## 3. Configure Turso
Copy `.env.example` to `.env`, then fill in:
- `TURSO_DATABASE_URL`
- `TURSO_AUTH_TOKEN`
- `SESSION_SECRET` (use a long, random secret)

The server creates the `users` and `events` tables automatically when it starts.

## 4. Run
```bash
npm start
```
Open http://localhost:3000

For development with automatic server restarts:
```bash
npm run dev
```

## Notes
- Each account can only access its own events.
- Passwords are hashed with bcryptjs.
- The browser receives a signed, HTTP-only session cookie.
- Do not commit your `.env` file or expose your Turso auth token.
- Set `NODE_ENV=production` when deploying over HTTPS so session cookies use the `Secure` flag.
- The included cookie-session setup is stateless; changing the session secret logs users out.
