import uuid

from django.conf import settings
from django.db import models


class SSOIdentity(models.Model):
    """
    A CARE user's account at an OpenID Connect provider.

    Matched by (issuer, subject), which the provider guarantees stable and
    unique, never by email: an email can be changed or reused at the provider.
    Hard-deleted on purpose, so an unlinked identity stops working at once.
    """

    external_id = models.UUIDField(default=uuid.uuid4, unique=True, db_index=True)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="sso_identities",
    )
    provider = models.CharField(max_length=50)
    issuer = models.CharField(max_length=512)
    subject = models.CharField(max_length=255)
    # The claim value that linked this identity on first sign-in, for audit.
    linked_by = models.CharField(max_length=255, blank=True)
    created_date = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_date"]
        constraints = [
            models.UniqueConstraint(
                fields=["issuer", "subject"], name="care_auth_unique_issuer_subject"
            ),
            models.UniqueConstraint(
                fields=["user", "provider"], name="care_auth_unique_user_provider"
            ),
        ]

    def __str__(self):
        return f"{self.provider}:{self.subject} ({self.user})"
