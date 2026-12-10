# VulnLedger test plan and results

VulnLedger has **57 automated tests** (24 positive, 33 negative) in
[`backend/findings/tests.py`](../backend/findings/tests.py). Positive tests show
that a legitimate user can complete a user story. Negative tests show that a
misuse attempt or bad input is refused. Every test is named with an ID that
matches the tables below.

## How to run the tests

With Docker (runs against PostgreSQL):

```bash
docker compose exec web python manage.py test --verbosity 2
```

Without Docker (runs against SQLite):

```bash
cd backend
pip install -r requirements-dev.txt
export DJANGO_DEBUG=1            # PowerShell: $env:DJANGO_DEBUG=1
coverage run manage.py test --verbosity 2
coverage report
```

## Continuous integration

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs on every push and
pull request. It has two jobs:

| Job | What it does |
|-----|--------------|
| **Unit and security tests** | Installs dependencies, runs the Django system check, confirms migrations are up to date, runs all tests with coverage (fails under 85%), and runs Django's production settings check. |
| **Docker build and tests on PostgreSQL** | Builds the images from `.env.example`, starts the stack, waits for it to be healthy, smoke-tests the running container (health check, sign-in page, redirect for anonymous users, API refusal, CSP header), then runs the full test suite inside the container against PostgreSQL. |

Results of each run are on the repository's **Actions** tab:
<https://github.com/AlexanderBahwawsi/CYBR8470WebApp/actions>

## Test cases

"Actual" is the result of the run recorded under [Evidence](#evidence).

### Authentication (US-1, MS-1)

| ID | Type | Expected outcome | Actual | Test function |
|----|------|------------------|--------|---------------|
| AUTH-01 | Negative | Anonymous visitors are redirected to sign-in. | Pass | `test_pages_require_login` |
| AUTH-02 | Negative | The REST API refuses anonymous requests. | Pass | `test_api_requires_login` |
| AUTH-03 | Positive | Correct credentials reach the dashboard. | Pass | `test_valid_sign_in` |
| AUTH-04 | Negative | Unknown user and wrong password give the same response. | Pass | `test_failed_sign_in_does_not_reveal_which_part_was_wrong` |
| AUTH-05 | Negative | Five failures lock the account, even for the right password. | Pass | `test_lockout_after_repeated_failures` |
| AUTH-06 | Positive | Locking one account does not block other users. | Pass | `test_lockout_is_per_account` |
| AUTH-07 | Positive | A few typos followed by a success do not add up to a lockout. | Pass | `test_success_resets_failure_count` |
| AUTH-08 | Positive | After signing out the session no longer works. | Pass | `test_sign_out_ends_session` |
| AUTH-09 | Negative | A link or image cannot sign a user out (GET is refused). | Pass | `test_sign_out_requires_post` |
| AUTH-10 | Negative | The password policy rejects short and common passwords. | Pass | `test_weak_new_password_is_refused` |
| AUTH-11 | Positive | A user can change their password to a strong one. | Pass | `test_strong_new_password_is_accepted` |
| AUTH-12 | Positive | The database never holds the plain-text password. | Pass | `test_passwords_are_stored_hashed` |
| AUTH-13 | Positive | The health check works unauthenticated and leaks nothing. | Pass | `test_health_check_is_public_and_minimal` |
| AUTH-14 | Positive | The health probe works with any Host header; pages do not. | Pass | `test_health_check_ignores_host_header` |

### Authorization (US-2, US-4, MS-2, MS-6)

| ID | Type | Expected outcome | Actual | Test function |
|----|------|------------------|--------|---------------|
| AUTHZ-01 | Positive | Analysts can open the create and edit forms. | Pass | `test_analyst_can_open_forms` |
| AUTHZ-02 | Negative | Owners, managers and users with no role cannot write findings. | Pass | `test_non_analysts_cannot_create_or_edit` |
| AUTHZ-03 | Positive | The assigned owner can update status; it is audited. | Pass | `test_owner_can_change_status_of_own_finding` |
| AUTHZ-04 | Negative | A hand-crafted request for someone else's finding is refused. | Pass | `test_other_users_cannot_change_status` |
| AUTHZ-05 | Negative | The status form is not offered on findings you do not own. | Pass | `test_status_control_hidden_from_non_owner` |
| AUTHZ-06 | Negative | Only analysts can create engagements. | Pass | `test_engagement_create_is_analyst_only` |
| AUTHZ-07 | Negative | The API enforces the same write rule as the pages. | Pass | `test_api_write_is_analyst_only` |
| AUTHZ-08 | Negative | No role can delete a finding through the API or pages. | Pass | `test_findings_cannot_be_deleted` |
| AUTHZ-09 | Negative | Owners and unassigned users cannot export. | Pass | `test_export_roles` |
| AUTHZ-10 | Negative | Even a superuser cannot add, change or delete audit events. | Pass | `test_audit_trail_is_read_only_in_admin` |
| AUTHZ-11 | Negative | Ordinary users cannot open the admin site. | Pass | `test_admin_site_requires_staff` |
| AUTHZ-12 | Negative | The admin site cannot delete findings; its edits are logged. | Pass | `test_admin_cannot_delete_and_edits_are_audited` |
| AUTHZ-13 | Negative | The database itself refuses to cascade-delete findings. | Pass | `test_engagement_with_findings_cannot_be_removed` |

### Input handling and browser protections (MS-3, MS-4, MS-5)

| ID | Type | Expected outcome | Actual | Test function |
|----|------|------------------|--------|---------------|
| INPUT-01 | Negative | A finding without required fields is not saved. | Pass | `test_required_fields` |
| INPUT-02 | Negative | Values outside the allowed choices are refused. | Pass | `test_tampered_choice_values_are_rejected` |
| INPUT-03 | Negative | Input longer than the field allows is refused. | Pass | `test_overlong_title_is_rejected` |
| INPUT-04 | Negative | A malformed due date is refused. | Pass | `test_invalid_date_is_rejected` |
| INPUT-05 | Negative | A control reference needs its framework (form and API). | Pass | `test_reference_requires_framework` |
| INPUT-06 | Negative | A finding cannot be assigned to a disabled account. | Pass | `test_disabled_account_cannot_be_owner` |
| INPUT-07 | Negative | A status that does not exist is refused. | Pass | `test_invalid_status_is_rejected` |
| INPUT-08 | Negative | Risk accepted / False positive need a written note. | Pass | `test_closing_without_fix_requires_reason` |
| INPUT-09 | Positive | With a note the finding can be closed as risk accepted. | Pass | `test_closing_with_reason_is_accepted` |
| INPUT-10 | Negative | Stored XSS: markup in any field is shown as text. | Pass | `test_script_in_finding_is_escaped` |
| INPUT-11 | Negative | SQL injection strings are treated as plain search text. | Pass | `test_sql_metacharacters_in_search_are_harmless` |
| INPUT-12 | Negative | Garbage filter parameters do not cause an error. | Pass | `test_invalid_filter_values_are_ignored` |
| INPUT-13 | Negative | Requesting an ID that does not exist returns 404. | Pass | `test_unknown_finding_returns_404` |
| INPUT-14 | Negative | Formula-looking cells are neutralised. | Pass | `test_csv_safe` |
| INPUT-15 | Negative | A formula saved as a title cannot execute from the export. | Pass | `test_export_neutralises_formulas` |
| INPUT-16 | Negative | CSRF: a forged cross-site POST is rejected. | Pass | `test_status_change_without_csrf_token_is_refused` |
| INPUT-17 | Negative | State cannot be changed with a GET request. | Pass | `test_status_change_rejects_get` |
| INPUT-18 | Positive | Every page carries the defensive browser headers. | Pass | `test_security_headers` |
| INPUT-19 | Positive | The session cookie is HttpOnly and SameSite=Lax. | Pass | `test_session_cookie_flags` |

### Legitimate user workflows (US-2 to US-8)

| ID | Type | Expected outcome | Actual | Test function |
|----|------|------------------|--------|---------------|
| FLOW-01 | Positive | US-2/US-3: an analyst records a mapped finding. | Pass | `test_analyst_records_finding` |
| FLOW-02 | Positive | US-2/US-8: an edit is saved and the history names the fields. | Pass | `test_analyst_edits_finding` |
| FLOW-03 | Positive | US-4/US-8: status changes appear in the finding history. | Pass | `test_history_shows_on_detail_page` |
| FLOW-04 | Positive | US-5: open counts by severity exclude closed findings. | Pass | `test_dashboard_counts` |
| FLOW-05 | Positive | US-6: overdue and my-findings lists are correct. | Pass | `test_dashboard_overdue_and_mine` |
| FLOW-06 | Positive | US-7: search and each filter narrow the list. | Pass | `test_filters` |
| FLOW-07 | Positive | US-7: the CSV holds exactly the filtered findings. | Pass | `test_export_matches_filters_and_is_audited` |
| FLOW-08 | Positive | Engagements show total and open finding counts. | Pass | `test_engagement_list_counts` |
| FLOW-09 | Positive | The API lists, filters and creates findings as JSON. | Pass | `test_api_list_filter_and_create` |
| FLOW-10 | Positive | The demo data command can be run more than once safely. | Pass | `test_seed_demo_is_repeatable` |
| FLOW-11 | Positive | A hosting platform's DATABASE_URL becomes database settings. | Pass | `test_database_url_is_parsed` |

## Manual checks

These were checked by hand in a browser against the application running under
Gunicorn with `DJANGO_DEBUG=0`, because they depend on real browser behaviour.

| ID | Check | Expected outcome | Actual |
|----|-------|------------------|--------|
| MAN-01 | Browse every page (including the admin site) with the developer console open | No Content-Security-Policy violations; pages render with their styles | Pass |
| MAN-02 | Enter a wrong password five times, then the right one | "Too many attempts" page (HTTP 429) each time after the fifth failure | Pass |
| MAN-03 | As `owner`, set a finding to False positive with no note | Red message "Explain why this finding is being closed without a fix."; status unchanged | Pass |
| MAN-04 | As `owner`, open `/findings/new/` directly | "Not allowed" page (HTTP 403) | Pass |
| MAN-05 | Open a URL that does not exist | Custom "Not found" page with no debug details | Pass |
| MAN-06 | Open `/api/findings/?severity=4` while signed in | JSON list containing only critical findings | Pass |

## What the tests found

Writing the tests exposed three defects, all fixed:

1. **Anonymous users got "403 Forbidden" on the New finding page** instead of
   being redirected to sign in (AUTH-01). The analyst-only view mixin raised
   the permission error before checking whether anyone was signed in.
2. **Deleting an engagement would have silently deleted its findings**
   (AUTHZ-13), which contradicted mis-user story MS-6. The relationship is now
   `PROTECT`, and the admin site can no longer delete findings or engagements
   (AUTHZ-12).
3. **Edits made through the admin site were not written to the audit trail**
   (AUTHZ-12). They are now recorded as "via admin".

There are no unresolved test failures.

## Evidence

Run on 2026-12-09 against PostgreSQL 16 (the same database engine the Docker
stack uses). The suite also passes on SQLite.

```text
System check identified no issues (0 silenced).
test_api_requires_login (findings.tests.AuthenticationTests.test_api_requires_login)
AUTH-02 (-) The REST API refuses anonymous requests. ... ok
test_failed_sign_in_does_not_reveal_which_part_was_wrong (findings.tests.AuthenticationTests.test_failed_sign_in_does_not_reveal_which_part_was_wrong)
AUTH-04 (-) Unknown user and wrong password give the same response. ... ok
test_health_check_ignores_host_header (findings.tests.AuthenticationTests.test_health_check_ignores_host_header)
AUTH-14 (+) The health probe works with any Host header; pages do not. ... Invalid HTTP_HOST header: 'evil.example'. You may need to add 'evil.example' to ALLOWED_HOSTS.
Traceback (most recent call last):
  File "/usr/local/lib/python3.13/site-packages/django/core/handlers/exception.py", line 55, in inner
    response = get_response(request)
  File "/usr/local/lib/python3.13/site-packages/django/utils/deprecation.py", line 128, in __call__
    response = self.process_request(request)
  File "/usr/local/lib/python3.13/site-packages/django/middleware/common.py", line 48, in process_request
    host = request.get_host()
  File "/usr/local/lib/python3.13/site-packages/django/http/request.py", line 151, in get_host
    raise DisallowedHost(msg)
django.core.exceptions.DisallowedHost: Invalid HTTP_HOST header: 'evil.example'. You may need to add 'evil.example' to ALLOWED_HOSTS.
ok
test_health_check_is_public_and_minimal (findings.tests.AuthenticationTests.test_health_check_is_public_and_minimal)
AUTH-13 (+) The health check works unauthenticated and leaks nothing. ... ok
test_lockout_after_repeated_failures (findings.tests.AuthenticationTests.test_lockout_after_repeated_failures)
AUTH-05 (-) Five failures lock the account, even for the right password. ... ok
test_lockout_is_per_account (findings.tests.AuthenticationTests.test_lockout_is_per_account)
AUTH-06 (+) Locking one account does not block other users. ... ok
test_pages_require_login (findings.tests.AuthenticationTests.test_pages_require_login)
AUTH-01 (-) Anonymous visitors are redirected to sign-in. ... ok
test_passwords_are_stored_hashed (findings.tests.AuthenticationTests.test_passwords_are_stored_hashed)
AUTH-12 (+) The database never holds the plain-text password. ... ok
test_sign_out_ends_session (findings.tests.AuthenticationTests.test_sign_out_ends_session)
AUTH-08 (+) After signing out the session no longer works. ... ok
test_sign_out_requires_post (findings.tests.AuthenticationTests.test_sign_out_requires_post)
AUTH-09 (-) A link or image cannot sign a user out (GET is refused). ... ok
test_strong_new_password_is_accepted (findings.tests.AuthenticationTests.test_strong_new_password_is_accepted)
AUTH-11 (+) A user can change their password to a strong one. ... ok
test_success_resets_failure_count (findings.tests.AuthenticationTests.test_success_resets_failure_count)
AUTH-07 (+) A few typos followed by a success do not add up to a lockout. ... ok
test_valid_sign_in (findings.tests.AuthenticationTests.test_valid_sign_in)
AUTH-03 (+) Correct credentials reach the dashboard. ... ok
test_weak_new_password_is_refused (findings.tests.AuthenticationTests.test_weak_new_password_is_refused)
AUTH-10 (-) The password policy rejects short and common passwords. ... ok
test_admin_cannot_delete_and_edits_are_audited (findings.tests.AuthorizationTests.test_admin_cannot_delete_and_edits_are_audited)
AUTHZ-12 (-) The admin site cannot delete findings; its edits are logged. ... ok
test_admin_site_requires_staff (findings.tests.AuthorizationTests.test_admin_site_requires_staff)
AUTHZ-11 (-) Ordinary users cannot open the admin site. ... ok
test_analyst_can_open_forms (findings.tests.AuthorizationTests.test_analyst_can_open_forms)
AUTHZ-01 (+) Analysts can open the create and edit forms. ... ok
test_api_write_is_analyst_only (findings.tests.AuthorizationTests.test_api_write_is_analyst_only)
AUTHZ-07 (-) The API enforces the same write rule as the pages. ... ok
test_audit_trail_is_read_only_in_admin (findings.tests.AuthorizationTests.test_audit_trail_is_read_only_in_admin)
AUTHZ-10 (-) Even a superuser cannot add, change or delete audit events. ... ok
test_engagement_create_is_analyst_only (findings.tests.AuthorizationTests.test_engagement_create_is_analyst_only)
AUTHZ-06 (-) Only analysts can create engagements. ... ok
test_engagement_with_findings_cannot_be_removed (findings.tests.AuthorizationTests.test_engagement_with_findings_cannot_be_removed)
AUTHZ-13 (-) The database itself refuses to cascade-delete findings. ... ok
test_export_roles (findings.tests.AuthorizationTests.test_export_roles)
AUTHZ-09 (-) Owners and unassigned users cannot export. ... ok
test_findings_cannot_be_deleted (findings.tests.AuthorizationTests.test_findings_cannot_be_deleted)
AUTHZ-08 (-) No role can delete a finding through the API or pages. ... ok
test_non_analysts_cannot_create_or_edit (findings.tests.AuthorizationTests.test_non_analysts_cannot_create_or_edit)
AUTHZ-02 (-) Owners, managers and users with no role cannot write findings. ... ok
test_other_users_cannot_change_status (findings.tests.AuthorizationTests.test_other_users_cannot_change_status)
AUTHZ-04 (-) A hand-crafted request for someone else's finding is refused. ... ok
test_owner_can_change_status_of_own_finding (findings.tests.AuthorizationTests.test_owner_can_change_status_of_own_finding)
AUTHZ-03 (+) The assigned owner can update status; it is audited. ... ok
test_status_control_hidden_from_non_owner (findings.tests.AuthorizationTests.test_status_control_hidden_from_non_owner)
AUTHZ-05 (-) The status form is not offered on findings you do not own. ... ok
test_closing_with_reason_is_accepted (findings.tests.InputHandlingTests.test_closing_with_reason_is_accepted)
INPUT-09 (+) With a note the finding can be closed as risk accepted. ... ok
test_closing_without_fix_requires_reason (findings.tests.InputHandlingTests.test_closing_without_fix_requires_reason)
INPUT-08 (-) Risk accepted / False positive need a written note. ... ok
test_csv_safe (findings.tests.InputHandlingTests.test_csv_safe)
INPUT-14 (-) Formula-looking cells are neutralised. ... ok
test_disabled_account_cannot_be_owner (findings.tests.InputHandlingTests.test_disabled_account_cannot_be_owner)
INPUT-06 (-) A finding cannot be assigned to a disabled account. ... ok
test_export_neutralises_formulas (findings.tests.InputHandlingTests.test_export_neutralises_formulas)
INPUT-15 (-) A formula saved as a title cannot execute from the export. ... ok
test_invalid_date_is_rejected (findings.tests.InputHandlingTests.test_invalid_date_is_rejected)
INPUT-04 (-) A malformed due date is refused. ... ok
test_invalid_filter_values_are_ignored (findings.tests.InputHandlingTests.test_invalid_filter_values_are_ignored)
INPUT-12 (-) Garbage filter parameters do not cause an error. ... ok
test_invalid_status_is_rejected (findings.tests.InputHandlingTests.test_invalid_status_is_rejected)
INPUT-07 (-) A status that does not exist is refused. ... ok
test_overlong_title_is_rejected (findings.tests.InputHandlingTests.test_overlong_title_is_rejected)
INPUT-03 (-) Input longer than the field allows is refused. ... ok
test_reference_requires_framework (findings.tests.InputHandlingTests.test_reference_requires_framework)
INPUT-05 (-) A control reference needs its framework (form and API). ... ok
test_required_fields (findings.tests.InputHandlingTests.test_required_fields)
INPUT-01 (-) A finding without required fields is not saved. ... ok
test_script_in_finding_is_escaped (findings.tests.InputHandlingTests.test_script_in_finding_is_escaped)
INPUT-10 (-) Stored XSS: markup in any field is shown as text. ... ok
test_security_headers (findings.tests.InputHandlingTests.test_security_headers)
INPUT-18 (+) Every page carries the defensive browser headers. ... ok
test_session_cookie_flags (findings.tests.InputHandlingTests.test_session_cookie_flags)
INPUT-19 (+) The session cookie is HttpOnly and SameSite=Lax. ... ok
test_sql_metacharacters_in_search_are_harmless (findings.tests.InputHandlingTests.test_sql_metacharacters_in_search_are_harmless)
INPUT-11 (-) SQL injection strings are treated as plain search text. ... ok
test_status_change_rejects_get (findings.tests.InputHandlingTests.test_status_change_rejects_get)
INPUT-17 (-) State cannot be changed with a GET request. ... ok
test_status_change_without_csrf_token_is_refused (findings.tests.InputHandlingTests.test_status_change_without_csrf_token_is_refused)
INPUT-16 (-) CSRF: a forged cross-site POST is rejected. ... Forbidden (CSRF cookie not set.): /findings/4/status/
ok
test_tampered_choice_values_are_rejected (findings.tests.InputHandlingTests.test_tampered_choice_values_are_rejected)
INPUT-02 (-) Values outside the allowed choices are refused. ... ok
test_unknown_finding_returns_404 (findings.tests.InputHandlingTests.test_unknown_finding_returns_404)
INPUT-13 (-) Requesting an ID that does not exist returns 404. ... ok
test_analyst_edits_finding (findings.tests.WorkflowTests.test_analyst_edits_finding)
FLOW-02 (+) US-2/US-8: an edit is saved and the history names the fields. ... ok
test_analyst_records_finding (findings.tests.WorkflowTests.test_analyst_records_finding)
FLOW-01 (+) US-2/US-3: an analyst records a mapped finding. ... ok
test_api_list_filter_and_create (findings.tests.WorkflowTests.test_api_list_filter_and_create)
FLOW-09 (+) The API lists, filters and creates findings as JSON. ... ok
test_dashboard_counts (findings.tests.WorkflowTests.test_dashboard_counts)
FLOW-04 (+) US-5: open counts by severity exclude closed findings. ... ok
test_dashboard_overdue_and_mine (findings.tests.WorkflowTests.test_dashboard_overdue_and_mine)
FLOW-05 (+) US-6: overdue and my-findings lists are correct. ... ok
test_database_url_is_parsed (findings.tests.WorkflowTests.test_database_url_is_parsed)
FLOW-11 (+) A hosting platform's DATABASE_URL becomes database settings. ... ok
test_engagement_list_counts (findings.tests.WorkflowTests.test_engagement_list_counts)
FLOW-08 (+) Engagements show total and open finding counts. ... ok
test_export_matches_filters_and_is_audited (findings.tests.WorkflowTests.test_export_matches_filters_and_is_audited)
FLOW-07 (+) US-7: the CSV holds exactly the filtered findings. ... ok
test_filters (findings.tests.WorkflowTests.test_filters)
FLOW-06 (+) US-7: search and each filter narrow the list. ... ok
test_history_shows_on_detail_page (findings.tests.WorkflowTests.test_history_shows_on_detail_page)
FLOW-03 (+) US-4/US-8: status changes appear in the finding history. ... ok
test_seed_demo_is_repeatable (findings.tests.WorkflowTests.test_seed_demo_is_repeatable)
FLOW-10 (+) The demo data command can be run more than once safely. ... ok

----------------------------------------------------------------------
Ran 57 tests in 10.107s

OK
Destroying test database for alias 'default' ('test_vulnledger')...
```

Coverage from the same run (files at 100% are omitted):

```text
Name                                        Stmts   Miss  Cover   Missing
-------------------------------------------------------------------------
findings/api.py                                30      3    90%   16, 39-40
findings/management/commands/seed_demo.py      28      2    93%   36-37
findings/models.py                             74      1    99%   129
vulnledger/settings.py                         74     14    81%   14-16, 26, 94, 107, 138, 180, 187-192
-------------------------------------------------------------------------
TOTAL                                         508     20    96%

15 files skipped due to complete coverage.
```
