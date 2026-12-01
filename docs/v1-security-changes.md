# v1 security changes (AI-implemented — verify independently)

v1 was produced by prompting an AI assistant (Claude Opus 5.5) with the group's security user stories
(`appSecAssignment1.xlsx`, US-01 to US-08) and asking it to add the controls without changing the
store's core functionality. **Everything below is the AI's claim about its own work.** Each claim
must be checked by the story owner with their own manual and tool-based tests before it is counted
as a verified control in the report.

`tests/test_v1_security.py` contains 43 automated checks the AI wrote (run `python -m pytest -q`
inside `tests/`). They passed when v1 was committed. Because the same AI wrote the code and the
tests, they are not independent verification.

## Where each acceptance criterion is implemented

### Mark — US-01 Error handling (ASVS 16.5.1, 16.5.3, 16.5.4)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 generic error + reference ID, detail server-side | `app.py` → `handle_unexpected_error`, `_error_page`, `GENERIC_MESSAGES`; `templates/error.html` shows the reference; full traceback written to `data/app-errors.log` under the same ID (also returned as `X-Request-ID`) | `test_errors_ac1_*` |
| AC-2 auth/authz check error → deny, roll back, log | `login_required` / `role_required` wrap the check in `try/except` → 403 + `authz_check error_denied` event; `close_db` and `_error_page` roll back the transaction; checkout runs in one explicit transaction | `test_errors_ac2_*` |
| AC-3 last-resort handler, app keeps running | `@app.errorhandler(Exception)`; `PROPAGATE_EXCEPTIONS=False` | `test_errors_ac3_*` |

### Mark — US-01 Logging (ASVS 16.2.1, 16.2.5, 16.3.1, 16.3.2, 16.4.1, 16.4.2)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 JSON entry: UTC time, user, IP, endpoint, outcome, request ID | `security/audit_log.py` → `AuditLog.write`; `app.py` → `security_event()`. Events: login success/failure/throttled, MFA, logout, access_denied, csrf, validation, mass_assignment, payment, admin_action, error, csp_violation, startup refused | `test_logging_ac1_*` |
| AC-2 neutralise injected newlines, mask secrets/personal data | `_neutralise()` escapes control characters, masks card-like numbers and emails; `_clean()` replaces values of sensitive keys (password, cvv, token, code…) with `***` | `test_logging_ac2_*` |
| AC-3 hash chain detects edits/deletions; only authorised roles read logs | each entry stores `prev_hash` + `hash` (SHA-256); `AuditLog.verify_chain()`; `flask --app app verify-logs` CLI; `/admin/logs` (admin only) shows the integrity result; file created with mode 0600 | `test_logging_ac3_*` |

### Simon — US-02 Object-level access control (ASVS 8.2.2, 8.3.1)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 other customers' records → 404, nothing changed, logged | `owned_or_404()` (query by record ID **and** user ID) used for addresses, cards, cart items, reviews, orders; `order_for_viewer()` for `/orders/<id>` and `/api/orders/<id>` (owner, or staff/admin); `/api/users/<id>` self or admin only; every UPDATE/DELETE also filters on `user_id` | `test_us02_ac1_*` |
| AC-2 checkout with someone else's address/card → no payment, no order | `checkout()` resolves `address_id` and `card_id` through `owned_or_404()` **before** `payments.charge()` | `test_us02_ac2_*` |
| AC-3 enforced server-side, own records still work | ownership is in SQL, not in templates | `test_us02_ac3_*` |

### Simon — US-03 Roles and privilege escalation (ASVS 8.2.1, 8.2.3, 8.3.1, 8.3.2, 15.3.3)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 profile form only updates name/email/phone; extras logged | `update_profile()` with `PROFILE_FIELDS` allow-list and a fixed UPDATE statement; `mass_assignment blocked` event | `test_us03_ac1_*` |
| AC-2 403 without the role; staff ≠ admin | `role_required()`, `staff_required`, `admin_required` | `test_us03_ac2_*` |
| AC-3 role change applies on next request | `current_user()` reloads the user (and role) from the database on every request; the role is no longer stored in the session | `test_us03_ac3_*` |
| AC-4 invalid role/status → 400 | `v.choice()` in `admin_user_role` / `admin_order_status`; `CHECK` constraints in `schema.sql` as a second layer | `test_us03_ac4_*` |

### Simon — US-04 Card data protection (ASVS 11.3.2, 11.3.3, 13.3.1; PCI DSS 3.3.1, 3.5.1)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 CVV never stored; re-entered for saved cards | `cards` table has no CVV column; checkout asks for `saved_cvv`; CVV only passed to the gateway | `test_us04_ac1_*` |
| AC-2 card number AES-256-GCM encrypted, key from env, tamper fails | `security/card_crypto.py` (`CardCipher`, random 96-bit nonce, user ID as associated data); key from `CARD_ENCRYPTION_KEY` via `security/config.py` | `test_us04_ac2_*` |
| AC-3 only masked numbers shown | templates show `brand •••• last4`; queries for pages/APIs never select `number_enc` | `test_us04_ac3_*` |

### Luke — US-05 Authentication (ASVS 6.2.1, 6.2.4, 6.2.8, 6.2.9, 6.3.1, 6.3.3, 6.3.8, 11.4.2)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 ≥12 chars, common-password list, 64+ accepted unaltered | `security/passwords.py` → `policy_error()`; `security/common-passwords.txt` (19,640 entries from Django's list, BSD licence); max 128; no trimming | `test_us05_ac1_*` |
| AC-2 Argon2id with unique salt | `argon2-cffi` `PasswordHasher` (argon2id); rehash on login if parameters change | `test_us05_ac2_*` |
| AC-3 5 per account / 20 per IP in 15 min → 429 for 15 min, unregistered emails too | `login_attempts` table; `_locked_until()`, `login_throttled()`, `record_login_failure()`; attempts while locked are not recorded (lock can't be extended by hammering) | `test_us05_ac3_*` |
| AC-4 same status/message, no timing difference | one message "Invalid email or password." with 401 for both; `burn_time()` runs a dummy Argon2 verify for unknown emails | `test_us05_ac4_*` |
| AC-5 TOTP for staff/admin; enrol-only until done; reuse rejected; failures count | `/mfa/enroll`, `/mfa/verify`, `/mfa/qr.svg`; `pyotp`; `mfa_last_step` blocks reuse; failed codes call `record_login_failure()`; user is not logged in until the code is accepted | `test_us05_ac5_*` |

### Luke — US-06 Session management (ASVS 3.3.x, 3.5.1, 3.5.3, 7.2.x, 7.3.x, 7.4.1)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 new session ID at login | `security/sessions.py` server-side sessions; `session.rotate()` in `complete_login()` (and before MFA) | `test_us06_ac1_*` |
| AC-2 15 min idle / 8 h absolute | `IDLE_TIMEOUT`, `ABSOLUTE_TIMEOUT` checked in `open_session()` | `test_us06_ac2_*` |
| AC-3 replayed cookie after logout rejected | `logout()` → `session.destroy()` deletes the server-side row | `test_us06_ac3_*` |
| AC-4 CSRF on every state change incl. login; GET never changes data | `before_request` token check (form field or `X-CSRF-Token`); token per session, compared with `hmac.compare_digest`; logout is POST-only | `test_us06_ac4_*` |
| AC-5 `__Host-` cookie, Secure, HttpOnly, SameSite=Lax, Path=/ | `DatabaseSessionInterface.save_session()`; app serves HTTPS by default | `test_us06_ac5_*` |

### Kyle — US-07 Input validation and XSS (ASVS 1.2.1, 1.2.4, 2.2.1, 2.2.2, 3.2.2)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 allow-list validation → 400, nothing saved, logged | `security/validation.py`; used in every route that takes input; `ValidationError` handler logs and returns 400 | `test_us07_ac1_*` |
| AC-2 parameterised queries | all values bound with `?`; sort order chosen from `SORTS` dict instead of user text; LIKE wildcards escaped | `test_us07_ac2_*` |
| AC-3 stored/reflected XSS shown as text | removed every `|safe` and `Markup()`; Jinja auto-escaping everywhere; reviews/descriptions are plain text | `test_us07_ac3_*` |
| AC-4 DOM uses textContent | `static/account.js` | `test_us07_ac4_*` |
| (also) open redirects | `v.safe_next()` for `next` parameters; `cart_add` no longer redirects to the Referer header | `test_us07_open_redirect_blocked` |

### Kyle — US-08 Configuration and headers (ASVS 3.4.x, 13.3.1, 13.4.x)
| AC | Implementation | Automated check |
|----|----------------|-----------------|
| AC-1 no debug, no versions, .env/.git → 404 | `app.debug = False`; startup refuses `FLASK_DEBUG`; `QuietRequestHandler` sets `Server: Pinecrest`; only `/static` is served; binds to 127.0.0.1 by default | `test_us08_ac1_*` |
| AC-2 CSP (no unsafe-inline/eval, frame-ancestors 'none'), HSTS, nosniff, Referrer-Policy | `security_headers()` after-request hook; inline `onchange`/`onsubmit`/`<script>` moved to `static/app.js` and `static/account.js` | `test_us08_ac2_*` |
| AC-3 injected inline script blocked and reported | CSP `report-uri /csp-report` → `csp_violation` log event | `test_us08_ac3_*` (+ browser check) |
| AC-4 refuse to start with missing/default secrets | `security/config.py`; `generate_secrets.py` creates `.env` (git-ignored); `.env.example` holds placeholders the app rejects | `test_us08_ac4_*` |

## Known weak spots to test in v2

These are places where v1 is incomplete, makes a trade-off, or is outside the user stories. They are
the most likely places for a claimed control to fail or be bypassed. Check them before relying on v1.

### Logging and errors (Mark)
1. **The hash chain is not keyed.** Anyone who can write to `data/security.log` can edit an entry and recompute every later hash, and `verify_chain()` will still pass. AC-3 is only met against naive edits. Fix: HMAC each entry with a separate secret, or ship logs to an append-only store.
2. `data/app-errors.log` holds full tracebacks. It is not masked, neutralised or hash-chained.
3. The 0600 file permission only applies on Linux/macOS. On Windows the log files get default permissions.
4. `/csp-report` is unauthenticated and exempt from CSRF (it has to be). An attacker can flood the security log with fake reports.
5. IP addresses are personal data under GDPR, and there's no retention or rotation policy for the logs.

### Authentication and sessions (Luke)
6. **MFA enrolment can be hijacked.** Staff and admin enrol on first login with only their password. Someone who steals a staff password before the real user enrols can register their own authenticator.
7. The TOTP secret is stored in plaintext in `users.mfa_secret`, unlike card numbers. There are no recovery codes and no admin MFA reset.
8. **Account lockout can be used for denial of service.** Anyone can lock a known email address for 15 minutes. That's a trade-off AC-3 accepts, but it's still a risk.
9. The per-IP limit uses `request.remote_addr`. Behind a reverse proxy every user shares one IP. Reading `X-Forwarded-For` naively would make the limit spoofable.
10. **The registration and profile pages leak which emails exist** ("An account with that email already exists"). AC-4 only covers login.
11. Changing a password doesn't ask for the current one and doesn't sign out other sessions (ASVS 6.2.3 and 7.4.3 are outside the stories).
12. Expired rows in `sessions` and `login_attempts` are never cleaned up, so both tables grow forever.
13. `PINECREST_HTTP=1` (plain-HTTP dev mode) drops the `__Host-` prefix, Secure and HSTS. The app also uses Werkzeug's development server with a self-signed certificate, which isn't a production server.

### Authorisation and data (Simon)
14. Staff can see every customer's orders, including email and shipping address. Whether that's least privilege is worth testing and discussing.
15. Destructive admin actions (deleting a user, which cascades their orders; changing a role) need no re-authentication.
16. The card encryption key in `.env` sits on the same machine as the database. Anyone who compromises the server gets both. There's no key rotation, and no KMS or HSM.
17. The full card number is decrypted in memory and passed to the mock gateway. A real store would tokenise through the payment provider to shrink PCI scope.
18. Only card numbers are encrypted. Names, emails, phone numbers and addresses are stored in plaintext.

### Input, business logic and configuration (Kyle)
19. **Stock isn't checked at checkout**, so stock can go negative and two simultaneous checkouts can oversell.
20. The card is charged before the order transaction. If the database write fails after approval, the customer is charged with no order and no refund or void.
21. Cancelling an order shows "refund issued", but no refund is made.
22. CSP `img-src https:` lets staff use tracking images from any HTTPS host.
23. No general request rate limiting outside login, e.g. on search, reviews, the APIs or `/csp-report`.
24. Dependencies are pinned but haven't been scanned. Run `pip-audit` and Semgrep/Bandit, and log their false positives (Bandit's two `B608` hits are false positives: the SQL fragments come from fixed allow-lists).
25. The Docker image still runs the development server, and secrets passed as environment variables are visible to anyone who can inspect the process.
