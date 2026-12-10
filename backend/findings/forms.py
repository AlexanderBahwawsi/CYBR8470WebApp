from django import forms
from django.contrib.auth import get_user_model

from .models import Engagement, Finding


class EngagementForm(forms.ModelForm):
    class Meta:
        model = Engagement
        fields = ["name", "organization", "description"]


class FindingForm(forms.ModelForm):
    class Meta:
        model = Finding
        fields = [
            "engagement",
            "title",
            "description",
            "affected_asset",
            "severity",
            "framework",
            "control_ref",
            "remediation",
            "owner",
            "due_date",
        ]
        widgets = {
            "due_date": forms.DateInput(attrs={"type": "date"}),
            "description": forms.Textarea(attrs={"rows": 5}),
            "remediation": forms.Textarea(attrs={"rows": 4}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # A finding can only be assigned to an account that can still sign in.
        self.fields["owner"].queryset = get_user_model().objects.filter(is_active=True)

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("control_ref") and not cleaned.get("framework"):
            self.add_error("framework", "Choose the framework this reference belongs to.")
        return cleaned


class StatusForm(forms.Form):
    """Closing a finding without fixing it must come with a written reason."""

    NOTE_REQUIRED = (Finding.Status.ACCEPTED, Finding.Status.FALSE_POSITIVE)

    status = forms.ChoiceField(choices=Finding.Status.choices)
    note = forms.CharField(
        max_length=300,
        required=False,
        widget=forms.TextInput(attrs={"placeholder": "What changed?"}),
    )

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("status") in self.NOTE_REQUIRED and not cleaned.get("note"):
            self.add_error(
                "note", "Explain why this finding is being closed without a fix."
            )
        return cleaned


class FindingFilterForm(forms.Form):
    q = forms.CharField(required=False, max_length=100, label="Search")
    severity = forms.ChoiceField(
        required=False, choices=[("", "Any severity")] + list(Finding.Severity.choices)
    )
    status = forms.ChoiceField(
        required=False, choices=[("", "Any status")] + list(Finding.Status.choices)
    )
    engagement = forms.ModelChoiceField(
        required=False, queryset=Engagement.objects.all(), empty_label="Any engagement"
    )
    mine = forms.BooleanField(required=False, label="Assigned to me")
