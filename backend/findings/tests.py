"""Automated tests for VulnLedger.

Each test's docstring starts with the ID used in docs/TESTING.md, followed by
(+) for a positive case (a legitimate user succeeds) or (-) for a negative
case (misuse or bad input is refused).

Run with:  python manage.py test
"""
from datetime import timedelta
from io import StringIO

from django.contrib.admin.sites import site as admin_site
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from .models import AuditEvent, Engagement, Finding
from .permissions import ANALYST, MANAGER, OWNER
from .views import csv_safe

PASSWORD = "pw-for-tests-123"


class BaseCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.users = {}
        for role in (ANALYST, OWNER, MANAGER):
            user = User.objects.create_user(role.lower(), password=PASSWORD)
            user.groups.add(Group.objects.create(name=role))
            cls.users[role] = user
        cls.outsider = User.objects.create_user("other", password=PASSWORD)
        cls.engagement = Engagement.objects.create(
            name="E1", organization="Org", created_by=cls.users[ANALYST]
        )
        cls.finding = Finding.objects.create(
            engagement=cls.engagement,
            title="Root account has no MFA",
            description="d",
            severity=Finding.Severity.CRITICAL,
            owner=cls.users[OWNER],
            created_by=cls.users[ANALYST],
        )

    def login(self, role):
        self.client.force_login(self.users[role])

    def finding_payload(self, **overrides):
        data = {
            "engagement": self.engagement.pk,
            "title": "Open bucket",
            "description": "Public read",
            "severity": 3,
            "framework": "owasp",
            "control_ref": "A01:2021",
        }
        data.update(overrides)
        return data

    def status_url(self, finding=None):
        return reverse("finding-status", args=[(finding or self.finding).pk])


# --------------------------------------------------------------------------
# Authentication (US-1, MS-1)
# --------------------------------------------------------------------------
class AuthenticationTests(BaseCase):
    def sign_in(self, username, password, client=None):
        return (client or self.client).post(
            reverse("login"), {"username": username, "password": password}
        )

    def test_pages_require_login(self):
        """AUTH-01 (-) Anonymous visitors are redirected to sign-in."""
        urls = [
            reverse("dashboard"),
            reverse("finding-list"),
            reverse("finding-create"),
            reverse("finding-export"),
            reverse("engagement-list"),
            reverse("finding-detail", args=[self.finding.pk]),
            reverse("password_change"),
        ]
        for url in urls:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, url)
            self.assertIn("/login/", response["Location"], url)

    def test_api_requires_login(self):
        """AUTH-02 (-) The REST API refuses anonymous requests."""
        self.assertEqual(self.client.get("/api/findings/").status_code, 403)
        self.assertEqual(self.client.get("/api/engagements/").status_code, 403)

    def test_valid_sign_in(self):
        """AUTH-03 (+) Correct credentials reach the dashboard."""
        response = self.sign_in("analyst", PASSWORD)
        self.assertRedirects(response, reverse("dashboard"))
        self.assertContains(self.client.get(reverse("dashboard")), "analyst")

    def test_failed_sign_in_does_not_reveal_which_part_was_wrong(self):
        """AUTH-04 (-) Unknown user and wrong password give the same response."""
        wrong_password = self.sign_in("analyst", "not-the-password")
        unknown_user = self.sign_in("nobody", "not-the-password")
        self.assertEqual(wrong_password.status_code, 200)
        self.assertEqual(unknown_user.status_code, 200)
        message = "Username or password is incorrect."
        self.assertContains(wrong_password, message)
        self.assertContains(unknown_user, message)

    def test_lockout_after_repeated_failures(self):
        """AUTH-05 (-) Five failures lock the account, even for the right password."""
        for _ in range(4):
            self.assertEqual(self.sign_in("analyst", "wrong").status_code, 200)
        self.assertEqual(self.sign_in("analyst", "wrong").status_code, 429)
        locked = self.sign_in("analyst", PASSWORD)
        self.assertEqual(locked.status_code, 429)
        self.assertContains(locked, "Too many attempts", status_code=429)
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 302)

    def test_lockout_is_per_account(self):
        """AUTH-06 (+) Locking one account does not block other users."""
        for _ in range(5):
            self.sign_in("analyst", "wrong")
        self.assertRedirects(self.sign_in("manager", PASSWORD), reverse("dashboard"))

    def test_success_resets_failure_count(self):
        """AUTH-07 (+) A few typos followed by a success do not add up to a lockout."""
        for _ in range(3):
            self.sign_in("analyst", "wrong")
        self.assertRedirects(self.sign_in("analyst", PASSWORD), reverse("dashboard"))
        self.client.post(reverse("logout"))
        for _ in range(3):
            self.assertEqual(self.sign_in("analyst", "wrong").status_code, 200)

    def test_sign_out_ends_session(self):
        """AUTH-08 (+) After signing out the session no longer works."""
        self.login(ANALYST)
        self.client.post(reverse("logout"))
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 302)

    def test_sign_out_requires_post(self):
        """AUTH-09 (-) A link or image cannot sign a user out (GET is refused)."""
        self.login(ANALYST)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)

    def test_weak_new_password_is_refused(self):
        """AUTH-10 (-) The password policy rejects short and common passwords."""
        self.login(OWNER)
        for weak in ("short1", "password12345", "123456789012"):
            response = self.client.post(
                reverse("password_change"),
                {"old_password": PASSWORD, "new_password1": weak, "new_password2": weak},
            )
            self.assertEqual(response.status_code, 200, weak)
        self.users[OWNER].refresh_from_db()
        self.assertTrue(self.users[OWNER].check_password(PASSWORD))

    def test_strong_new_password_is_accepted(self):
        """AUTH-11 (+) A user can change their password to a strong one."""
        self.login(OWNER)
        new = "correct-horse-battery-staple-42"
        response = self.client.post(
            reverse("password_change"),
            {"old_password": PASSWORD, "new_password1": new, "new_password2": new},
        )
        self.assertRedirects(response, reverse("password_change_done"))
        self.users[OWNER].refresh_from_db()
        self.assertTrue(self.users[OWNER].check_password(new))

    def test_passwords_are_stored_hashed(self):
        """AUTH-12 (+) The database never holds the plain-text password."""
        stored = self.users[ANALYST].password
        self.assertNotIn(PASSWORD, stored)
        self.assertTrue(stored.startswith(("pbkdf2_", "argon2", "bcrypt", "scrypt", "md5$")))

    def test_health_check_ignores_host_header(self):
        """AUTH-14 (+) The health probe works with any Host header; pages do not."""
        response = self.client.get("/healthz", HTTP_HOST="10.0.0.7:10000")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/login/", HTTP_HOST="evil.example").status_code, 400)

    def test_health_check_is_public_and_minimal(self):
        """AUTH-13 (+) The health check works unauthenticated and leaks nothing."""
        response = self.client.get(reverse("healthz"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})


# --------------------------------------------------------------------------
# Authorization (US-2, US-4, MS-2, MS-6)
# --------------------------------------------------------------------------
class AuthorizationTests(BaseCase):
    def test_analyst_can_open_forms(self):
        """AUTHZ-01 (+) Analysts can open the create and edit forms."""
        self.login(ANALYST)
        self.assertEqual(self.client.get(reverse("finding-create")).status_code, 200)
        url = reverse("finding-update", args=[self.finding.pk])
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_non_analysts_cannot_create_or_edit(self):
        """AUTHZ-02 (-) Owners, managers and users with no role cannot write findings."""
        edit_url = reverse("finding-update", args=[self.finding.pk])
        for user in (self.users[OWNER], self.users[MANAGER], self.outsider):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("finding-create")).status_code, 403)
            response = self.client.post(reverse("finding-create"), self.finding_payload())
            self.assertEqual(response.status_code, 403)
            response = self.client.post(edit_url, self.finding_payload(severity=1))
            self.assertEqual(response.status_code, 403)
        self.assertFalse(Finding.objects.filter(title="Open bucket").exists())
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.severity, Finding.Severity.CRITICAL)

    def test_owner_can_change_status_of_own_finding(self):
        """AUTHZ-03 (+) The assigned owner can update status; it is audited."""
        self.login(OWNER)
        self.client.post(self.status_url(), {"status": "remediated", "note": "patched"})
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "remediated")
        event = AuditEvent.objects.get(finding=self.finding, action="status")
        self.assertEqual(event.actor, self.users[OWNER])
        self.assertIn("Open -> Remediated: patched", event.detail)

    def test_other_users_cannot_change_status(self):
        """AUTHZ-04 (-) A hand-crafted request for someone else's finding is refused."""
        for user in (self.outsider, self.users[MANAGER]):
            self.client.force_login(user)
            response = self.client.post(self.status_url(), {"status": "remediated"})
            self.assertEqual(response.status_code, 403)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "open")
        self.assertFalse(AuditEvent.objects.filter(action="status").exists())

    def test_status_control_hidden_from_non_owner(self):
        """AUTHZ-05 (-) The status form is not offered on findings you do not own."""
        self.login(MANAGER)
        response = self.client.get(self.finding.get_absolute_url())
        self.assertNotContains(response, "Save status")
        self.assertNotContains(response, ">Edit<")
        self.login(OWNER)
        self.assertContains(self.client.get(self.finding.get_absolute_url()), "Save status")

    def test_engagement_create_is_analyst_only(self):
        """AUTHZ-06 (-) Only analysts can create engagements."""
        data = {"name": "E2", "organization": "Org"}
        self.login(OWNER)
        self.assertEqual(self.client.post(reverse("engagement-create"), data).status_code, 403)
        self.login(ANALYST)
        self.assertRedirects(
            self.client.post(reverse("engagement-create"), data), reverse("engagement-list")
        )

    def test_api_write_is_analyst_only(self):
        """AUTHZ-07 (-) The API enforces the same write rule as the pages."""
        payload = {"engagement": self.engagement.pk, "title": "t", "description": "d"}
        for role in (MANAGER, OWNER):
            self.login(role)
            self.assertEqual(self.client.post("/api/findings/", payload).status_code, 403)
            response = self.client.patch(
                f"/api/findings/{self.finding.pk}/",
                {"severity": 1},
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 403)
        self.login(ANALYST)
        self.assertEqual(self.client.post("/api/findings/", payload).status_code, 201)

    def test_findings_cannot_be_deleted(self):
        """AUTHZ-08 (-) No role can delete a finding through the API or pages."""
        self.login(ANALYST)
        response = self.client.delete(f"/api/findings/{self.finding.pk}/")
        self.assertEqual(response.status_code, 405)
        self.assertEqual(self.client.delete(self.finding.get_absolute_url()).status_code, 405)
        self.assertTrue(Finding.objects.filter(pk=self.finding.pk).exists())

    def test_export_roles(self):
        """AUTHZ-09 (-) Owners and unassigned users cannot export."""
        for user in (self.users[OWNER], self.outsider):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("finding-export")).status_code, 403)
        self.assertFalse(AuditEvent.objects.filter(action="exported").exists())

    def test_audit_trail_is_read_only_in_admin(self):
        """AUTHZ-10 (-) Even a superuser cannot add, change or delete audit events."""
        admin = get_user_model().objects.create_superuser("root", password=PASSWORD)
        model_admin = admin_site._registry[AuditEvent]

        class Request:
            user = admin

        self.assertFalse(model_admin.has_add_permission(Request))
        self.assertFalse(model_admin.has_change_permission(Request))
        self.assertFalse(model_admin.has_delete_permission(Request))

    def test_admin_cannot_delete_and_edits_are_audited(self):
        """AUTHZ-12 (-) The admin site cannot delete findings; its edits are logged."""
        admin = get_user_model().objects.create_superuser("root", password=PASSWORD)
        self.client.force_login(admin)
        base = f"/admin/findings/finding/{self.finding.pk}"
        self.assertEqual(self.client.post(f"{base}/delete/", {"post": "yes"}).status_code, 403)
        response = self.client.post(
            "/admin/findings/engagement/%d/delete/" % self.engagement.pk, {"post": "yes"}
        )
        self.assertEqual(response.status_code, 403)
        self.assertTrue(Finding.objects.filter(pk=self.finding.pk).exists())
        response = self.client.post(
            f"{base}/change/",
            {
                "engagement": self.engagement.pk, "title": self.finding.title,
                "description": "d", "severity": 1, "status": "open",
                "framework": "", "created_by": self.users[ANALYST].pk,
            },
        )
        self.assertEqual(response.status_code, 302)
        event = AuditEvent.objects.get(finding=self.finding, action="updated")
        self.assertEqual(event.actor, admin)
        self.assertIn("via admin", event.detail)

    def test_engagement_with_findings_cannot_be_removed(self):
        """AUTHZ-13 (-) The database itself refuses to cascade-delete findings."""
        from django.db.models import ProtectedError

        with self.assertRaises(ProtectedError):
            self.engagement.delete()

    def test_admin_site_requires_staff(self):
        """AUTHZ-11 (-) Ordinary users cannot open the admin site."""
        self.login(ANALYST)
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login/", response["Location"])


# --------------------------------------------------------------------------
# Input handling (MS-3, MS-4, MS-5)
# --------------------------------------------------------------------------
class InputHandlingTests(BaseCase):
    XSS = "<script>alert(1)</script>"

    def test_required_fields(self):
        """INPUT-01 (-) A finding without required fields is not saved."""
        self.login(ANALYST)
        response = self.client.post(reverse("finding-create"), {"title": ""})
        self.assertEqual(response.status_code, 200)
        for field in ("engagement", "title", "description", "severity"):
            self.assertIn(field, response.context["form"].errors)
        self.assertEqual(Finding.objects.count(), 1)

    def test_tampered_choice_values_are_rejected(self):
        """INPUT-02 (-) Values outside the allowed choices are refused."""
        self.login(ANALYST)
        for field, value in (("severity", 99), ("framework", "made-up"), ("engagement", 9999)):
            response = self.client.post(
                reverse("finding-create"), self.finding_payload(**{field: value})
            )
            self.assertEqual(response.status_code, 200, field)
            self.assertIn(field, response.context["form"].errors)
        self.assertEqual(Finding.objects.count(), 1)

    def test_overlong_title_is_rejected(self):
        """INPUT-03 (-) Input longer than the field allows is refused."""
        self.login(ANALYST)
        response = self.client.post(
            reverse("finding-create"), self.finding_payload(title="x" * 201)
        )
        self.assertIn("title", response.context["form"].errors)

    def test_invalid_date_is_rejected(self):
        """INPUT-04 (-) A malformed due date is refused."""
        self.login(ANALYST)
        response = self.client.post(
            reverse("finding-create"), self.finding_payload(due_date="not-a-date")
        )
        self.assertIn("due_date", response.context["form"].errors)

    def test_reference_requires_framework(self):
        """INPUT-05 (-) A control reference needs its framework (form and API)."""
        self.login(ANALYST)
        payload = self.finding_payload(framework="", control_ref="CIS 1.1")
        response = self.client.post(reverse("finding-create"), payload)
        self.assertIn("framework", response.context["form"].errors)
        response = self.client.post("/api/findings/", payload)
        self.assertEqual(response.status_code, 400)
        self.assertIn("framework", response.json())
        self.assertEqual(Finding.objects.count(), 1)

    def test_disabled_account_cannot_be_owner(self):
        """INPUT-06 (-) A finding cannot be assigned to a disabled account."""
        self.outsider.is_active = False
        self.outsider.save()
        self.login(ANALYST)
        payload = self.finding_payload(owner=self.outsider.pk)
        response = self.client.post(reverse("finding-create"), payload)
        self.assertIn("owner", response.context["form"].errors)
        self.assertEqual(self.client.post("/api/findings/", payload).status_code, 400)

    def test_invalid_status_is_rejected(self):
        """INPUT-07 (-) A status that does not exist is refused."""
        self.login(OWNER)
        self.client.post(self.status_url(), {"status": "deleted"})
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "open")

    def test_closing_without_fix_requires_reason(self):
        """INPUT-08 (-) Risk accepted / False positive need a written note."""
        self.login(OWNER)
        for status in ("accepted", "false_positive"):
            response = self.client.post(self.status_url(), {"status": status}, follow=True)
            self.assertContains(response, "Explain why this finding is being closed")
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "open")

    def test_closing_with_reason_is_accepted(self):
        """INPUT-09 (+) With a note the finding can be closed as risk accepted."""
        self.login(OWNER)
        self.client.post(
            self.status_url(), {"status": "accepted", "note": "Compensating control"}
        )
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "accepted")

    def test_script_in_finding_is_escaped(self):
        """INPUT-10 (-) Stored XSS: markup in any field is shown as text."""
        finding = Finding.objects.create(
            engagement=self.engagement,
            title=self.XSS,
            description=self.XSS,
            remediation=self.XSS,
            affected_asset=self.XSS,
            owner=self.users[OWNER],
            created_by=self.users[ANALYST],
        )
        self.login(OWNER)
        self.client.post(self.status_url(finding), {"status": "in_progress", "note": self.XSS})
        pages = [
            reverse("dashboard"),
            reverse("finding-list"),
            finding.get_absolute_url(),
        ]
        for url in pages:
            response = self.client.get(url)
            self.assertNotContains(response, self.XSS)
            self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_sql_metacharacters_in_search_are_harmless(self):
        """INPUT-11 (-) SQL injection strings are treated as plain search text."""
        self.login(MANAGER)
        for q in ("' OR '1'='1", "'; DROP TABLE findings_finding; --", "%"):
            response = self.client.get(reverse("finding-list"), {"q": q})
            self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.client.get(reverse("finding-list"), {"q": "' OR '1'='1"}).context["findings"]), 0)
        self.assertEqual(Finding.objects.count(), 1)

    def test_invalid_filter_values_are_ignored(self):
        """INPUT-12 (-) Garbage filter parameters do not cause an error."""
        self.login(MANAGER)
        response = self.client.get(
            reverse("finding-list"),
            {"severity": "abc", "status": "nope", "engagement": "x", "page": "1"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/findings/?severity=abc&status=x").status_code, 200)

    def test_unknown_finding_returns_404(self):
        """INPUT-13 (-) Requesting an ID that does not exist returns 404."""
        self.login(MANAGER)
        self.assertEqual(self.client.get("/findings/99999/").status_code, 404)
        self.assertEqual(self.client.get("/api/findings/99999/").status_code, 404)

    def test_csv_safe(self):
        """INPUT-14 (-) Formula-looking cells are neutralised."""
        self.assertEqual(csv_safe("=1+1"), "'=1+1")
        self.assertEqual(csv_safe("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(csv_safe("+1"), "'+1")
        self.assertEqual(csv_safe("-1"), "'-1")
        self.assertEqual(csv_safe("normal"), "normal")
        self.assertEqual(csv_safe(None), "")

    def test_export_neutralises_formulas(self):
        """INPUT-15 (-) A formula saved as a title cannot execute from the export."""
        Finding.objects.create(
            engagement=self.engagement, title="=cmd|' /C calc'!A0",
            description="d", created_by=self.users[ANALYST],
        )
        self.login(MANAGER)
        body = self.client.get(reverse("finding-export")).content.decode()
        self.assertIn("'=cmd", body)
        self.assertNotIn(",=cmd", body)

    def test_status_change_without_csrf_token_is_refused(self):
        """INPUT-16 (-) CSRF: a forged cross-site POST is rejected."""
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.users[ANALYST])
        response = client.post(self.status_url(), {"status": "remediated"})
        self.assertEqual(response.status_code, 403)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, "open")

    def test_status_change_rejects_get(self):
        """INPUT-17 (-) State cannot be changed with a GET request."""
        self.login(ANALYST)
        self.assertEqual(self.client.get(self.status_url()).status_code, 405)

    def test_security_headers(self):
        """INPUT-18 (+) Every page carries the defensive browser headers."""
        self.login(MANAGER)
        for url in (reverse("login"), reverse("dashboard")):
            response = self.client.get(url)
            csp = response["Content-Security-Policy"]
            self.assertIn("default-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertNotIn("unsafe-inline", csp)
            self.assertEqual(response["X-Frame-Options"], "DENY")
            self.assertEqual(response["X-Content-Type-Options"], "nosniff")

    def test_session_cookie_flags(self):
        """INPUT-19 (+) The session cookie is HttpOnly and SameSite=Lax."""
        response = self.client.post(
            reverse("login"), {"username": "analyst", "password": PASSWORD}
        )
        cookie = response.cookies["sessionid"]
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")


# --------------------------------------------------------------------------
# Legitimate workflows (US-2 .. US-8)
# --------------------------------------------------------------------------
class WorkflowTests(BaseCase):
    def test_analyst_records_finding(self):
        """FLOW-01 (+) US-2/US-3: an analyst records a mapped finding."""
        self.login(ANALYST)
        response = self.client.post(reverse("finding-create"), self.finding_payload())
        finding = Finding.objects.get(title="Open bucket")
        self.assertRedirects(response, finding.get_absolute_url())
        self.assertEqual(finding.created_by, self.users[ANALYST])
        self.assertEqual(finding.status, "open")
        self.assertTrue(AuditEvent.objects.filter(finding=finding, action="created").exists())
        listing = self.client.get(reverse("finding-list"))
        self.assertContains(listing, "Open bucket")
        self.assertContains(listing, "A01:2021")

    def test_analyst_edits_finding(self):
        """FLOW-02 (+) US-2/US-8: an edit is saved and the history names the fields."""
        self.login(ANALYST)
        url = reverse("finding-update", args=[self.finding.pk])
        self.client.post(
            url, self.finding_payload(title=self.finding.title, description="d", severity=2)
        )
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.severity, 2)
        event = AuditEvent.objects.get(finding=self.finding, action="updated")
        self.assertIn("severity", event.detail)

    def test_history_shows_on_detail_page(self):
        """FLOW-03 (+) US-4/US-8: status changes appear in the finding history."""
        self.login(OWNER)
        self.client.post(self.status_url(), {"status": "in_progress", "note": "started"})
        response = self.client.get(self.finding.get_absolute_url())
        self.assertContains(response, "status changed")
        self.assertContains(response, "started")

    def test_dashboard_counts(self):
        """FLOW-04 (+) US-5: open counts by severity exclude closed findings."""
        for status in ("remediated", "accepted", "false_positive"):
            Finding.objects.create(
                engagement=self.engagement, title=status, description="d",
                severity=Finding.Severity.CRITICAL, status=status,
                created_by=self.users[ANALYST],
            )
        Finding.objects.create(
            engagement=self.engagement, title="low", description="d",
            severity=Finding.Severity.LOW, status="in_progress",
            created_by=self.users[ANALYST],
        )
        self.login(MANAGER)
        context = self.client.get(reverse("dashboard")).context
        self.assertEqual(context["total"], 5)
        self.assertEqual(context["open_total"], 2)
        counts = {label: count for label, count, _ in context["severity_rows"]}
        self.assertEqual(counts, {"Critical": 1, "High": 0, "Medium": 0, "Low": 1})

    def test_dashboard_overdue_and_mine(self):
        """FLOW-05 (+) US-6: overdue and my-findings lists are correct."""
        today = timezone.localdate()
        self.finding.due_date = today - timedelta(days=3)
        self.finding.save()
        Finding.objects.create(
            engagement=self.engagement, title="closed late", description="d",
            status="remediated", due_date=today - timedelta(days=9),
            owner=self.users[OWNER], created_by=self.users[ANALYST],
        )
        Finding.objects.create(
            engagement=self.engagement, title="future", description="d",
            due_date=today + timedelta(days=9), created_by=self.users[ANALYST],
        )
        self.login(OWNER)
        context = self.client.get(reverse("dashboard")).context
        self.assertEqual([f.title for f in context["overdue"]], [self.finding.title])
        self.assertEqual([f.title for f in context["my_findings"]], [self.finding.title])
        self.assertTrue(self.finding.is_overdue)

    def test_filters(self):
        """FLOW-06 (+) US-7: search and each filter narrow the list."""
        Finding.objects.create(
            engagement=self.engagement, title="Verbose banner", description="d",
            severity=Finding.Severity.LOW, status="in_progress",
            affected_asset="api.example.gov", created_by=self.users[ANALYST],
        )
        self.login(OWNER)

        def titles(**params):
            response = self.client.get(reverse("finding-list"), params)
            return sorted(f.title for f in response.context["findings"])

        both = ["Root account has no MFA", "Verbose banner"]
        self.assertEqual(titles(), both)
        self.assertEqual(titles(severity=1), ["Verbose banner"])
        self.assertEqual(titles(status="open"), ["Root account has no MFA"])
        self.assertEqual(titles(q="example.gov"), ["Verbose banner"])
        self.assertEqual(titles(mine="on"), ["Root account has no MFA"])
        self.assertEqual(titles(engagement=self.engagement.pk), both)
        self.assertEqual(titles(severity=1, status="open"), [])

    def test_export_matches_filters_and_is_audited(self):
        """FLOW-07 (+) US-7: the CSV holds exactly the filtered findings."""
        Finding.objects.create(
            engagement=self.engagement, title="Verbose banner", description="d",
            severity=Finding.Severity.LOW, created_by=self.users[ANALYST],
        )
        self.login(MANAGER)
        response = self.client.get(reverse("finding-export"), {"severity": 1})
        self.assertEqual(response["Content-Type"], "text/csv")
        self.assertIn("attachment", response["Content-Disposition"])
        lines = response.content.decode().strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("Verbose banner", lines[1])
        event = AuditEvent.objects.get(action="exported")
        self.assertEqual(event.actor, self.users[MANAGER])
        self.assertIn("1 findings", event.detail)

    def test_engagement_list_counts(self):
        """FLOW-08 (+) Engagements show total and open finding counts."""
        Finding.objects.create(
            engagement=self.engagement, title="done", description="d",
            status="remediated", created_by=self.users[ANALYST],
        )
        self.login(MANAGER)
        engagement = self.client.get(reverse("engagement-list")).context["engagements"][0]
        self.assertEqual((engagement.finding_count, engagement.open_count), (2, 1))

    def test_api_list_filter_and_create(self):
        """FLOW-09 (+) The API lists, filters and creates findings as JSON."""
        self.login(ANALYST)
        data = self.client.get("/api/findings/").json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["severity_label"], "Critical")
        self.assertEqual(self.client.get("/api/findings/?severity=1").json()["count"], 0)
        self.assertEqual(self.client.get("/api/findings/?status=open").json()["count"], 1)
        created = self.client.post("/api/findings/", self.finding_payload())
        self.assertEqual(created.status_code, 201)
        finding = Finding.objects.get(pk=created.json()["id"])
        self.assertEqual(finding.created_by, self.users[ANALYST])
        self.assertTrue(AuditEvent.objects.filter(finding=finding, detail="via API").exists())

    def test_database_url_is_parsed(self):
        """FLOW-11 (+) A hosting platform's DATABASE_URL becomes database settings."""
        from vulnledger.settings import database_from_url

        config = database_from_url("postgresql://app:p%40ss@db.internal:6543/ledger")
        self.assertEqual(config["NAME"], "ledger")
        self.assertEqual(config["USER"], "app")
        self.assertEqual(config["PASSWORD"], "p@ss")
        self.assertEqual((config["HOST"], config["PORT"]), ("db.internal", "6543"))
        self.assertEqual(database_from_url("postgres://u:p@h/n")["PORT"], "5432")
        with self.assertRaises(ValueError):
            database_from_url("mysql://u:p@h/n")

    def test_seed_demo_is_repeatable(self):
        """FLOW-10 (+) The demo data command can be run more than once safely."""
        call_command("seed_demo", stdout=StringIO())
        count = Finding.objects.count()
        call_command("seed_demo", stdout=StringIO())
        self.assertEqual(Finding.objects.count(), count)
        demo = get_user_model().objects.get(username="analyst")
        self.assertTrue(demo.groups.filter(name=ANALYST).exists())
