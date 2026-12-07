# Secure ATM Management System (C + MySQL + HTML/CSS/JavaScript)

Educational portfolio project. The backend is written in C and exposes a small JSON API; the frontend is a browser UI.

## Security features added

1. **Salted PIN hashing:** PINs are stored as PBKDF2-HMAC-SHA256 hashes (120,000 iterations) with a unique 16-byte random salt per account. The original PIN is not stored.
2. **Login lockout:** after 3 consecutive incorrect PIN attempts, the account is locked for 15 minutes. A successful login resets the failed-attempt counter and lock timestamp.
3. **SQL injection protection:** dynamic database values are passed through MySQL prepared statements (including login, account lookup, balance, transactions, and history). User strings are not concatenated into SQL statements.

## Requirements (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install build-essential default-libmysqlclient-dev libmicrohttpd-dev libjson-c-dev libssl-dev mysql-server
```

## Database setup

**Important:** the earlier project version stored unsalted SHA-256 PIN hashes. The updated schema uses separate `pin_hash` and `pin_salt` columns, so create a fresh database before importing it. If you need existing data, back it up first.

```bash
sudo mysql -e "DROP DATABASE IF EXISTS atm_db;"
mysql -u root -p < backend/schema.sql
```

Demo accounts (for local testing only):
- Account `1001`, PIN `1234`
- Account `1002`, PIN `2345`

The demo PIN hashes are already salted PBKDF2 values in the SQL file. Do not use these demo credentials in a real deployment.

## Build and run

From the project root:

```bash
gcc backend/server.c -o atm-server $(pkg-config --cflags --libs libmicrohttpd json-c) -lmysqlclient -lcrypto
./atm-server
```

By default the backend connects to MySQL at `localhost` as `root` with an empty password, matching a common local development setup. Prefer environment variables for your local database credentials:

```bash
ATM_DB_HOST=localhost ATM_DB_USER=your_mysql_user ATM_DB_PASSWORD='your_password' ./atm-server
```

The API listens on `http://localhost:8080`.

## Frontend

Open `frontend/index.html` in a browser. If local API requests are blocked, serve the frontend:

```bash
cd frontend
python3 -m http.server 5500
```

Then open `http://localhost:5500`.

## API routes

- `POST /api/login` JSON: `{"accountNumber":"1001","pin":"1234"}`
- `GET /api/balance?accountId=1`
- `POST /api/deposit` JSON: `{"accountId":1,"amount":500}`
- `POST /api/withdraw` JSON: `{"accountId":1,"amount":500}`
- `POST /api/transfer` JSON: `{"accountId":1,"receiverAccount":"1002","amount":500}`
- `GET /api/history?accountId=1`

## Test the lockout

1. Try the correct account number with a wrong PIN three times.
2. The third failure should report that the account is locked for 15 minutes.
3. Try the correct PIN during the lock period; login should still be rejected.
4. After the lock period expires, a correct PIN should work and reset the counter.

## Important limitations

This is a learning project, **not real banking software**. The three requested protections are implemented, but the existing API still uses a client-supplied account ID for balance/transaction routes rather than a server-verified authenticated session. CORS is also permissive and the demo server uses plain HTTP. Before any public deployment, add authenticated server-side sessions, HTTPS, restrictive CORS, CSRF protections, stronger authorization checks, rate limiting, secure secret management, and independent security testing. Never use real customer data or real PINs.
