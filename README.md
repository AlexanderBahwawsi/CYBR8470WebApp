# VulnLedger

[![CI](https://github.com/AlexanderBahwawsi/CYBR8470WebApp/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexanderBahwawsi/CYBR8470WebApp/actions/workflows/ci.yml)

**Track every security finding from discovery to fix.**

## Executive summary

A security assessment is only as useful as what happens after the report is
delivered. Findings usually end up in a PDF or a spreadsheet that goes stale
the day it is sent: nobody is sure who owns each fix, which items are overdue,
or whether "remediated" was ever verified. Small organizations such as local
governments feel this most, because they have real risk and no budget for an
enterprise vulnerability-management platform.

VulnLedger is a lightweight web application that turns an assessment report
into a living record. Security analysts log each finding with a severity, the
affected asset, and a mapping to the framework it violates (CIS Benchmarks,
NIST CSF, MITRE ATT&CK, or the OWASP Top Ten). Each finding is assigned to a
remediation owner with a due date. Owners update status as they work, managers
see open risk by severity and what is overdue on a single dashboard, and every
change is written to an append-only history so there is always an answer to
"who changed this, and when?"

What VulnLedger provides:

- **One source of truth** for findings across assessments ("engagements")
- **Framework mapping** so findings can be reported against CIS, NIST CSF, ATT&CK and OWASP
- **Clear ownership** with due dates and overdue highlighting
- **Role-based access**: analysts write, owners update their own findings, managers review
- **Audit trail** of every creation, edit, status change and export
- **CSV export** for reporting, and a **REST API** for automation
- **Built-in protections**: sign-in lockout, CSRF and XSS defences, a strict
  Content-Security-Policy, and safe exports

## Live demo

**<https://vulnledger.onrender.com>**

Sign in with one of the demo accounts. They hold fictional data only and none
of them can open the admin site.

| Username  | Password    | Role    |
|-----------|-------------|---------|
| `analyst` | `review123` | Creates and edits findings, changes any status, exports |
| `owner`   | `review123` | Changes the status of findings assigned to them |
| `manager` | `review123` | Views everything, exports CSV |

The demo runs on a free hosting plan: if nobody has visited for 15 minutes the
first page takes up to a minute to load. Five wrong passwords lock that
username for 2 minutes.

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/README.md`](docs/README.md) | User stories, mis-user stories, mockup, C4 architecture diagrams |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Safeguards for each mis-user story, role matrix, remaining limitations |
| [`docs/TESTING.md`](docs/TESTING.md) | Test cases with expected and actual results, CI, evidence |

## Installation

### Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine with the Compose plugin)
- [Git](https://git-scm.com/downloads)

### Run it

```bash
git clone https://github.com/AlexanderBahwawsi/CYBR8470WebApp.git
cd CYBR8470WebApp
cp .env.example .env          # Windows PowerShell: Copy-Item .env.example .env
docker compose up --build
```

Wait for `Listening at: http://0.0.0.0:8000`, then open
<http://localhost:8000>.

On start-up the container applies database migrations and, because
`SEED_DEMO=1` in `.env.example`, creates the demo accounts and sample findings.

To stop, press `Ctrl+C` or run `docker compose down`. Add `-v` to also delete
the database.

### Demo accounts

All three use the `DEMO_PASSWORD` value from `.env`
(`ChangeMe-demo-123` unless you changed it). They hold fictional data only and
none of them can open the admin site.

| Username  | Role    | Can do                                                    |
|-----------|---------|-----------------------------------------------------------|
| `analyst` | Analyst | Create and edit engagements and findings, change any status, export |
| `owner`   | Owner   | View everything, change the status of findings assigned to them |
| `manager` | Manager | View everything, export CSV                               |

To manage users and roles, create an administrator and open
<http://localhost:8000/admin/>:

```bash
docker compose exec web python manage.py createsuperuser
```

### Configuration

All configuration is read from `.env`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `DJANGO_SECRET_KEY` | placeholder | Signing key. **Change it.** The app will not start without one when debug is off. |
| `DJANGO_DEBUG` | `0` | `1` shows developer error pages. Never use `1` online. |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Host names the app will answer to. |
| `DJANGO_HTTPS` | `0` | `1` forces HTTPS, marks cookies `Secure` and enables HSTS. Use `1` for any online deployment. |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | empty | Public origin when behind an HTTPS proxy, e.g. `https://vulnledger.example.com`. |
| `LOGIN_FAILURE_LIMIT` | `5` | Failed sign-ins before lockout. |
| `LOGIN_LOCKOUT_MINUTES` | `15` | Lockout length. |
| `LOGIN_LOCKOUT_KEY` | `username_ip` | `username_ip` locks a username from one address. `username` locks it everywhere; use it behind a proxy. |
| `DATABASE_URL` | unset | A `postgres://` URL from a hosting platform. Takes priority over `POSTGRES_*`. |
| `POSTGRES_*` | see file | Database name, user, password, host and port. **Change the password.** |
| `SEED_DEMO` | `1` | `1` creates demo accounts and sample data on start-up. |
| `DEMO_PASSWORD` | `ChangeMe-demo-123` | Password for the demo accounts. |

### Running without Docker

The application falls back to SQLite when `POSTGRES_HOST` is not set:

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
export DJANGO_DEBUG=1                                # PowerShell: $env:DJANGO_DEBUG=1
python manage.py migrate
python manage.py seed_demo
python manage.py runserver
```

### Deploying online

The live demo is deployed on [Render](https://render.com) from the Blueprint
in this repository, [`render.yaml`](render.yaml). It runs the same Docker image
as a free web service with a free PostgreSQL database and automatic HTTPS. To
deploy your own copy:

1. Sign in to Render with your GitHub account.
2. Choose **New > Blueprint** and select this repository.
3. When asked for `DEMO_PASSWORD`, type the password the demo accounts should
   use, then choose **Deploy Blueprint**.
4. When the service shows **Live**, open its `https://<name>.onrender.com`
   address and sign in with a demo account.

The Blueprint sets `DJANGO_DEBUG=0` and `DJANGO_HTTPS=1`, generates the secret
key on Render so it never appears in the repository, and reads the database
credentials from Render's `DATABASE_URL`.

Things to know about the free plan:

- The service sleeps after 15 minutes without traffic. The next visit takes up
  to a minute to load.
- The free database expires 30 days after it is created.
- There is no shell, so `createsuperuser` and `axes_reset` cannot be run. The
  hosted lockout lasts 2 minutes instead of 15 for that reason.

On any other container host set, at minimum, `DJANGO_DEBUG=0`,
`DJANGO_HTTPS=1`, a long random `DJANGO_SECRET_KEY`, the database settings
(`DATABASE_URL` or `POSTGRES_*`), `DJANGO_ALLOWED_HOSTS`,
`DJANGO_CSRF_TRUSTED_ORIGINS` and `LOGIN_LOCKOUT_KEY=username`.

## Getting started

1. **Sign in** at <http://localhost:8000> with one of the demo accounts. Click
   your username in the header to change your password.

2. **Dashboard** – shows open findings by severity, what is overdue, what is
   assigned to you, and recent activity. Click a tile to jump to the matching
   findings.

3. **Record a finding** (as `analyst`) – choose **New finding**, pick the
   engagement, give it a title, description, severity, the framework and
   control reference (for example `CIS 1.5` or `A01:2021`), an owner and a due
   date, then **Save**.

4. **Work a finding** (as `owner`) – open a finding assigned to you, pick a new
   status, add a short note, and choose **Save status**. Closing a finding as
   Risk accepted or False positive requires a note. The change appears in the
   finding's **History**.

5. **Find and report** (as `manager`) – on **Findings**, search or filter by
   severity, status or engagement, then choose **Export CSV** to download
   exactly what is on screen.

6. **REST API** – while signed in, <http://localhost:8000/api/findings/> and
   <http://localhost:8000/api/engagements/> return JSON. Findings support
   `?status=` and `?severity=`.

7. **Locked out?** Five wrong passwords lock that username for 15 minutes. To
   unlock immediately:

   ```bash
   docker compose exec web python manage.py axes_reset
   ```

## Testing

```bash
docker compose exec web python manage.py test --verbosity 2
```

There are 57 automated tests covering the user stories and the mis-user
stories. GitHub Actions runs them on every push, both directly and inside the
built Docker image against PostgreSQL. See [`docs/TESTING.md`](docs/TESTING.md)
for the full list with expected and actual results.

## Technology

| Layer | Choice |
|-------|--------|
| Language and framework | Python 3.12, Django 5.1, Django REST Framework |
| Database | PostgreSQL 16 (SQLite for quick local runs) |
| Sign-in lockout | django-axes |
| Serving | Gunicorn, static files through WhiteNoise |
| Packaging | Docker, Docker Compose |
| CI | GitHub Actions |

## Project status

### Changes since the original proposal

- **Sign-in lockout was built.** It was listed as planned in the original
  mis-user stories.
- **Closing a finding without fixing it now requires a note.** The original
  story let an owner pick any status freely.
- **Findings and engagements can no longer be deleted anywhere**, including the
  admin site, and an engagement cannot be removed while it has findings.
- **The browsable HTML view of the API was removed.** The API returns JSON
  only, which allowed a strict Content-Security-Policy with no inline scripts.
- **The container now runs Gunicorn with debug off** instead of the Django
  development server, and seeds demo data automatically.
- **The application is hosted online** over HTTPS, in addition to the Docker
  Compose delivery.
- **Password change** and a **health-check endpoint** were added.

### Not implemented

- Multi-factor authentication and self-service password reset by email.
- Separation of data between organizations in one deployment.
- File attachments (evidence screenshots) on findings.
- A page for editing an engagement after it is created (possible in the admin site).

Security limitations are listed in [`docs/SECURITY.md`](docs/SECURITY.md#remaining-limitations).

## License

VulnLedger is released under the [MIT License](LICENSE).
