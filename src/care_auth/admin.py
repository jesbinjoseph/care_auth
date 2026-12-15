from django.contrib import admin

from care_auth.models import SSOIdentity


@admin.register(SSOIdentity)
class SSOIdentityAdmin(admin.ModelAdmin):
    list_display = ("user", "provider", "linked_by", "created_date", "last_used_at")
    list_filter = ("provider",)
    list_select_related = ("user",)
    search_fields = ("user__username", "subject", "linked_by")
    readonly_fields = (
        "external_id",
        "user",
        "provider",
        "issuer",
        "subject",
        "linked_by",
        "created_date",
        "last_used_at",
    )

    def has_add_permission(self, request):
        # Identities are only created by a successful sign-in at the provider.
        return False
