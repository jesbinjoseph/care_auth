from django.core.checks import Error, register

from care_auth.apps import PLUGIN_NAME


@register()
def check_sso_settings(app_configs, **kwargs):
    # No network calls here: discovery is checked on first use, so a provider
    # that is briefly down can't stop CARE from starting.
    from care_auth.providers import ProviderConfigError, get_providers, is_secure_url
    from care_auth.settings import plugin_settings

    hint = f"Set it in the {PLUGIN_NAME} plug configs or as an environment variable."
    errors = []

    try:
        providers = get_providers()
    except ProviderConfigError as e:
        return [
            Error(
                f"SSO_PROVIDERS is invalid: {e}",
                hint="See the care_auth README for the provider keys.",
                id=f"{PLUGIN_NAME}.E101",
            )
        ]
    if not providers:
        return errors

    frontend_url = plugin_settings.SSO_FRONTEND_URL
    if not frontend_url:
        errors.append(
            Error(
                "SSO_FRONTEND_URL is not set. It must be the CARE frontend origin, "
                'e.g. "https://care.example.org".',
                hint=hint,
                id=f"{PLUGIN_NAME}.E102",
            )
        )
    elif not is_secure_url(frontend_url):
        errors.append(
            Error(
                f"SSO_FRONTEND_URL {frontend_url!r} must be an https URL "
                "(http only on localhost).",
                id=f"{PLUGIN_NAME}.E103",
            )
        )

    callback_url = plugin_settings.SSO_CALLBACK_URL
    if callback_url and not is_secure_url(callback_url):
        errors.append(
            Error(
                f"SSO_CALLBACK_URL {callback_url!r} must be an https URL "
                "(http only on localhost).",
                id=f"{PLUGIN_NAME}.E104",
            )
        )

    for provider in providers:
        if provider.client_secret_env and not provider.client_secret:
            errors.append(
                Error(
                    f"Provider {provider.slug!r}: environment variable "
                    f"{provider.client_secret_env!r} (client_secret_env) is empty.",
                    id=f"{PLUGIN_NAME}.E105",
                )
            )

    return errors
