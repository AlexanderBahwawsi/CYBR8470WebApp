from django.contrib import admin

from . import audit
from .models import AuditEvent, Engagement, Finding


class NoDeleteMixin:
    """Records are closed, never deleted, so history cannot be erased (MS-6)."""

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Engagement)
class EngagementAdmin(NoDeleteMixin, admin.ModelAdmin):
    list_display = ("name", "organization", "created_by", "created_at")
    search_fields = ("name", "organization")


@admin.register(Finding)
class FindingAdmin(NoDeleteMixin, admin.ModelAdmin):
    list_display = ("title", "engagement", "severity", "status", "owner", "due_date")
    list_filter = ("severity", "status", "framework", "engagement")
    search_fields = ("title", "affected_asset", "control_ref")

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        action = AuditEvent.Action.UPDATED if change else AuditEvent.Action.CREATED
        detail = "via admin"
        if change and form.changed_data:
            detail += ": " + ", ".join(form.changed_data)
        audit.record(request.user, action, obj, detail)


@admin.register(AuditEvent)
class AuditEventAdmin(NoDeleteMixin, admin.ModelAdmin):
    """Read-only: the audit trail cannot be added to or edited by hand."""

    list_display = ("created_at", "actor", "action", "finding", "detail")
    list_filter = ("action",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
