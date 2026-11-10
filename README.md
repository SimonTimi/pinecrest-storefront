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

## Running it

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
flask --app app init-db        # creates shop.db with sample data (re-run to reset)
python app.py                  # http://127.0.0.1:5000
```

Or with Docker:

```bash
docker build -t pinecrest . && docker run -p 5000:5000 pinecrest
```

## Sample accounts

| Role     | Email                  | Password    |
|----------|------------------------|-------------|
| Admin    | admin@pinecrest.test   | Admin123!   |
| Staff    | staff@pinecrest.test   | Staff123!   |
| Customer | alice@example.test     | alice2026   |
| Customer | bob@example.test       | password1   |
| Customer | carol@example.test     | Sunshine!9  |

## Test cards (SandboxPay)

| Number              | Result |
|---------------------|--------|
| 4242 4242 4242 4242 | Approved (Visa) |
| 5555 5555 5555 4444 | Approved (Mastercard) |
| 4000 0000 0000 0002 | Declined |
| 4000 0000 0000 9995 | Insufficient funds |

Any future expiry and any 3-digit CVV.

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

## Structure

```
app.py          routes, auth helpers, DB helpers
payments.py     SandboxPay mock gateway (Luhn, expiry, CVV, test-card outcomes)
schema.sql      SQLite schema (users, products, reviews, cart_items, addresses, cards, orders, order_items)
seed.py         synthetic sample data
templates/      Jinja2 views (shop, account/, admin/)
static/         CSS
```

## Third-party components

| Component | Version | Licence |
|-----------|---------|---------|
| Flask (+ Werkzeug, Jinja2, MarkupSafe, itsdangerous, click, blinker) | 3.1.3 | BSD-3-Clause |
| SQLite (Python stdlib `sqlite3`) | bundled | Public domain |
