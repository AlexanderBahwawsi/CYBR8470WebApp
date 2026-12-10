# VulnLedger security safeguards

This document maps each Milestone 1 mis-user story to the safeguard that was
built, where it lives in the code, the tests that demonstrate it (IDs from
[TESTING.md](TESTING.md)), and what is still not covered.

## Authentication

| What | How | Where | Tests |
|------|-----|-------|-------|
| Every page and API endpoint needs a signed-in user (only sign-in and the health check are public) | `login_required` / `LoginRequiredMixin` on views; `IsAuthenticated` default on the API | `findings/views.py`, `vulnledger/settings.py` | AUTH-01, AUTH-02, AUTH-13, AUTH-14 |
| Passwords are never stored in plain text | Django's salted PBKDF2 hashing | `django.contrib.auth` | AUTH-12 |
| Password policy: 12+ characters, not common, not all digits, not similar to the username | `AUTH_PASSWORD_VALIDATORS` | `vulnledger/settings.py` | AUTH-10, AUTH-11 |
| Failed sign-in does not reveal whether the username exists | One generic message | `templates/registration/login.html` | AUTH-04 |
| Brute-force lockout: 5 failures for a username from an address locks that pair for 15 minutes (hosted: locks the username, see limitations) | django-axes | `vulnledger/settings.py` (`AXES_*`) | AUTH-05, AUTH-06, AUTH-07 |
| Sessions expire after 8 hours; cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` under HTTPS | Session settings | `vulnledger/settings.py` | AUTH-08, INPUT-19 |
| Sign-out cannot be triggered by a link or image | Sign-out accepts `POST` only | Django `LogoutView` | AUTH-09 |

## Authorization

Roles are Django groups, checked on the server for every request in
`findings/permissions.py`. Hiding a button is never the only control.

| Action | Analyst | Owner | Manager | No role |
|--------|:-------:|:-----:|:-------:|:-------:|
| View dashboard, findings, engagements | ✓ | ✓ | ✓ | ✓ |
| Create or edit findings and engagements (pages and API) | ✓ | ✗ | ✗ | ✗ |
| Change status of a finding assigned to them | ✓ | ✓ | ✗ | ✗ |
| Change status of any other finding | ✓ | ✗ | ✗ | ✗ |
| Export CSV | ✓ | ✗ | ✓ | ✗ |
| Delete a finding, engagement or audit event | ✗ | ✗ | ✗ | ✗ |

The admin site (user and role management) is limited to staff accounts, which
are separate from the three roles.

Tests: AUTHZ-01 to AUTHZ-13.

## Input handling

| What | How | Tests |
|------|-----|-------|
| Required fields, maximum lengths, dates and choice lists are validated on the server | Django forms and DRF serializers; the same rules apply to pages and API | INPUT-01 to INPUT-07 |
| Business rules: a control reference needs its framework; a finding cannot be assigned to a disabled account; closing as Risk accepted or False positive needs a note | `findings/forms.py`, `findings/serializers.py` | INPUT-05, INPUT-06, INPUT-08, INPUT-09 |
| Invalid filter or query parameters are ignored, not executed or echoed | Filter form validation | INPUT-12 |
| Unknown IDs return 404 with no internal detail | `get_object_or_404`, custom error pages, `DEBUG=0` | INPUT-13 |

## Mis-user stories

| Story | Safeguard | Tests | Status |
|-------|-----------|-------|--------|
| **MS-1** Guess a password | Password policy, hashed storage, generic failure message, lockout after 5 failures | AUTH-04, AUTH-05, AUTH-06, AUTH-07, AUTH-10, AUTH-12 | Implemented |
| **MS-2** Close findings that are not mine | Server-side owner/analyst check on status changes; analyst-only edits on pages and API; every change audited with the actor; note required to close without a fix | AUTHZ-02 to AUTHZ-05, AUTHZ-07, INPUT-08 | Implemented |
| **MS-3** Inject a script or SQL | Template auto-escaping everywhere; ORM-only parameterised queries; `HttpOnly` session cookie; Content-Security-Policy that forbids inline and third-party scripts | INPUT-10, INPUT-11, INPUT-18, INPUT-19 | Implemented |
| **MS-4** Weaponize the export | Cells starting with `=`, `+`, `-`, `@` are prefixed with `'`; export limited to analysts and managers; each export audited | INPUT-14, INPUT-15, AUTHZ-09, FLOW-07 | Implemented |
| **MS-5** Forge a request from another site | CSRF token required on every state-changing request; state changes refuse `GET`; `SameSite=Lax` cookies; `X-Frame-Options: DENY` and `frame-ancestors 'none'` | INPUT-16, INPUT-17, INPUT-18, AUTH-09 | Implemented |
| **MS-6** Erase the evidence | No delete for findings, engagements or audit events in pages, API or admin; engagement deletion is blocked by the database while it has findings; audit events are read-only; admin edits are audited | AUTHZ-08, AUTHZ-10, AUTHZ-12, AUTHZ-13 | Implemented |

## Secrets and deployment settings

- The secret key and database password come from environment variables. `.env`
  is git-ignored; only `.env.example` with placeholder values is committed.
- The application refuses to start with `DJANGO_DEBUG=0` and no secret key.
- `DJANGO_HTTPS=1` turns on HTTPS redirect, `Secure` cookies and HSTS for any
  online deployment.
- The container runs as an unprivileged user under Gunicorn, not the Django
  development server.
- The API is throttled to 120 requests per minute per user.
- The demo accounts hold only fictional sample data and none of them is a
  staff or superuser account.

## Remaining limitations

These are known and not addressed in this version:

1. **Lockout can be used to annoy a user.** Locally the lock is keyed on
   username *and* address, so a real user at another address is unaffected.
   Behind a hosting platform's proxy every visitor arrives from the proxy's
   address, so the hosted configuration (`LOGIN_LOCKOUT_KEY=username`) locks
   the username for everyone. Anyone who knows a username can therefore lock
   it for the cool-off period. The hosted demo uses a 2-minute cool-off to
   limit this. Reading the real client address from the proxy's forwarding
   header would remove the trade-off and is not implemented.
2. **No multi-factor authentication** and no self-service password reset (there
   is no email service). An administrator resets passwords in the admin site.
3. **A superuser with database access can still alter anything**, including the
   audit trail. The audit trail is protected from the application and admin
   site, not from the database administrator.
4. **Every signed-in user can read every finding.** There is no per-engagement
   or per-organization separation, so one deployment should serve one
   organization.
5. **The API has no per-status note rule.** An analyst can close a finding
   through the API without a note; the change is still audited as "via API".
6. **No rate limit on the sign-in page by address alone**, so an attacker can
   try a few passwords against many usernames (password spraying) without
   reaching the per-username limit.
7. **Audit events record that an edit happened and which fields changed, not
   the old and new values.**
