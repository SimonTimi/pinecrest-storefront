# v0 initial attack surface (AI-generated notes — verify independently)

These notes were produced by the AI assistant that generated v0 (Claude Opus 5.5). They describe where v0
has no dedicated security controls. Treat every line as a *claim to check*, not as a finding: reproduce
each one yourself, record the evidence, and map it to your security user stories before writing v1.

## Entry points

| Surface | Routes |
|---------|--------|
| Authentication | `POST /login`, `POST /register`, `GET /logout`, `POST /account/password` |
| Catalogue input | `GET /?q=&category=&sort=`, `GET /product/<id>` |
| User-generated content | `POST /product/<id>/review`, `/review/<id>/edit`, `/review/<id>/delete` |
| Object-by-ID access | `/orders/<id>`, `/api/orders/<id>`, `/api/users/<id>`, `/cart/<id>/…`, `/account/addresses/<id>/…`, checkout `address_id` / `card_id` |
| Profile update | `POST /account/profile` |
| Payment | `POST /checkout` (card data, saved card, quantities) |
| Back office | `/admin/*` (staff), `/admin/users*` (admin) |

## Weaknesses by area (candidate OWASP Top 10 mapping)

**Authentication (A07)**
- No rate limiting or lockout on `/login` — online brute force / credential stuffing is unrestricted.
- Login errors differ ("No account found" vs "Incorrect password") — username enumeration.
- No password policy at registration or change; change-password doesn't ask for the current password.
- Passwords hashed with unsalted single-round SHA-256 (A02).

**Session management (A07)**
- Hard-coded `SECRET_KEY` in source — session cookies can be forged by anyone with the repo.
- Role cached in the session cookie and trusted by `staff_required` / `admin_required`.
- No idle/absolute timeout, no `Secure`/`SameSite` settings configured, session not rotated on login.
- `/logout` is a GET request.

**Access control (A01)**
- IDOR: `/orders/<id>` and `/api/orders/<id>` return any customer's order (name, email, address).
- IDOR: `/api/users/<id>` returns any user's email/phone/role.
- IDOR: address edit/delete, cart update/remove, review delete, checkout `address_id` and saved `card_id` are not checked against the logged-in user.
- Mass assignment: `/account/profile` updates any `users` column posted, including `role` → privilege escalation to admin.
- Open redirect via `/login?next=`.
- No CSRF tokens on any state-changing form.

**Injection / XSS (A03)**
- SQL injection in the `sort` parameter (interpolated into `ORDER BY`).
- Reflected XSS: search term rendered via `Markup()` in the results heading.
- Stored XSS: review bodies and product descriptions rendered with `|safe`.
- Product `image_url` accepts any URL/scheme.

**Business logic / input validation (A04)**
- Negative or zero quantities accepted in cart → negative order totals; stock can go below zero.
- Unvalidated `rating` (any integer) and order `status`/user `role` values from forms.
- Non-numeric input to `int()`/`float()` causes unhandled 500 errors.

**Data protection (A02)**
- Saved cards store the full PAN *and CVV* in plaintext (CVV storage is prohibited by PCI DSS).

**Configuration, errors and logging (A05, A09)**
- Runs with `debug=True` on `0.0.0.0` — Werkzeug debugger and stack traces exposed.
- No security headers (CSP, X-Frame-Options, HSTS, etc.).
- No audit logging of logins, failed logins, role changes, payments or admin actions.
- Unpinned transitive dependencies only partly pinned (`requirements.txt` pins Flask only).
