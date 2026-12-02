# Pinecrest Supply Co. — online storefront

A small e-commerce web application (Flask + SQLite) built for the DFCS H4013 Application Security CA3 project.
Customers browse a catalogue, review products, manage a cart, address book and saved cards, and check out
through a mock card gateway. Staff manage products and order fulfilment; admins also manage user accounts.

> **Synthetic data only.** All users, addresses and cards are fictional. Payments go through `payments.py`
> (SandboxPay), a local mock that never contacts a real provider. Host locally / on an isolated VM only.

## Branches

| Branch | State |
|--------|-------|
| `v0`   | AI-developed baseline — functional, before dedicated security hardening |
| `v1`   | AI-secured — after prompting AI to implement the documented security requirements |
| `v2`   | Verified / remediated — after independent testing, remediation and regression tests |

## Running it (v1)

```bash
python -m venv .venv
.venv\Scripts\activate                 # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python generate_secrets.py             # creates .env with random secrets (git-ignored)
python app.py                          # https://127.0.0.1:5000
```

* The app now serves **HTTPS** with a self-signed certificate, so the browser will show a certificate
  warning the first time — choose *Advanced → Proceed*. Use `https://`, not `http://`.
* The database (`data/shop.db`) is created with sample data on first run. Reset it with
  `flask --app app init-db`. Security events go to `data/security.log`; check its integrity with
  `flask --app app verify-logs` or the admin **Security log** page.
* The app refuses to start without real secrets in `.env` / environment variables (see `.env.example`).
* Local debugging over plain HTTP only: set `PINECREST_HTTP=1` (drops Secure cookies and HSTS).
* Tests: `pip install pytest`, then `cd tests` and `python -m pytest -q`.

Docker: `docker build -t pinecrest . && docker run --env-file .env -p 5000:5000 pinecrest`

## Sample accounts (v1)

| Role     | Email                  | Password             |
|----------|------------------------|----------------------|
| Admin    | admin@pinecrest.test   | Pinecrest-Admin-2026 |
| Staff    | staff@pinecrest.test   | Pinecrest-Staff-2026 |
| Customer | alice@example.test     | Alice-Murphy-Dublin  |
| Customer | bob@example.test       | Bob-Kelly-Cork-26    |
| Customer | carol@example.test     | Carol-Byrne-Galway   |

Staff and admin must set up an authenticator app (Google/Microsoft Authenticator, Authy…) the first
time they log in, then enter a 6-digit code on every login. Resetting the database clears enrolments.

## Test cards (SandboxPay)

| Number              | Result |
|---------------------|--------|
| 4242 4242 4242 4242 | Approved (Visa) |
| 5555 5555 5555 4444 | Approved (Mastercard) |
| 4000 0000 0000 0002 | Declined |
| 4000 0000 0000 9995 | Insufficient funds |

Any future expiry and any 3-digit CVV. CVVs are never stored, so paying with a saved card asks for it again.

## Roles and functions

| Area | Customer | Staff | Admin |
|------|:-------:|:-----:|:-----:|
| Browse / search / sort catalogue | ✓ | ✓ | ✓ |
| Reviews — create, edit, delete own | ✓ | ✓ | ✓ |
| Cart — add, update, remove | ✓ | ✓ | ✓ |
| Checkout with card payment | ✓ | ✓ | ✓ |
| Order history, cancel unshipped order | ✓ | ✓ | ✓ |
| Profile, password, address book (CRUD), saved cards | ✓ | ✓ | ✓ |
| Products — create, edit, delete |  | ✓ | ✓ |
| Orders — view all, change status |  | ✓ | ✓ |
| Users — list, change role, delete |  |  | ✓ |
| Security log viewer + integrity check |  |  | ✓ |

## Structure

```
app.py          routes, auth/role checks, CSRF, headers, error handling
security/       v1 controls: config.py (secrets), sessions.py (server-side sessions + CSRF),
                passwords.py (Argon2id + policy), audit_log.py (hash-chained JSON log),
                card_crypto.py (AES-256-GCM), validation.py (allow-list validation)
tests/          automated checks for each user story (pytest)
docs/           v0 attack surface, v1 change map and known weak spots
payments.py     SandboxPay mock gateway (Luhn, expiry, CVV, test-card outcomes)
schema.sql      SQLite schema (users, products, reviews, cart_items, addresses, cards, orders, order_items)
seed.py         synthetic sample data
templates/      Jinja2 views (shop, account/, admin/)
static/         CSS, JavaScript and product photos (static/products/)
```

## Product photos

Product photos are in `static/products/` (resized to max 900 px JPEGs, metadata stripped). They are
third-party images found online and used for a non-commercial coursework demo only; record each
image's source page in the report. To add them to an existing database without resetting it, run
`flask --app app load-product-images`.

## Third-party components

| Component | Version | Licence |
|-----------|---------|---------|
| Flask (+ Werkzeug, Jinja2, MarkupSafe, itsdangerous, click, blinker) | 3.1.3 | BSD-3-Clause |
| argon2-cffi | 25.1.0 | MIT |
| cryptography | 50.0.1 | Apache-2.0 / BSD |
| pyotp | 2.12.2 | MIT |
| qrcode | 8.2 | BSD |
| python-dotenv | 1.2.3 | BSD-3-Clause |
| Common-password list (`security/common-passwords.txt`, from Django) | 5.2.8 | BSD-3-Clause |
| SQLite (Python stdlib `sqlite3`) | bundled | Public domain |
