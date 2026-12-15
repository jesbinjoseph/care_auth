from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _

PLUGIN_NAME = "care_auth"


class CareAuthConfig(AppConfig):
    name = PLUGIN_NAME
    verbose_name = _("Care auth")
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        import care_auth.checks  # noqa F401
