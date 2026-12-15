from rest_framework.routers import SimpleRouter

from care_auth.api.viewsets import SSOIdentityViewSet, SSOViewSet

router = SimpleRouter()
router.register("sso", SSOViewSet, basename="sso")
router.register("identities", SSOIdentityViewSet, basename="sso-identity")

urlpatterns = router.urls
