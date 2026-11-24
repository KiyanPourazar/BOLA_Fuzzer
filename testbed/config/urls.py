from django.urls import include, path
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularJSONAPIView,
    SpectacularSwaggerView,
)

urlpatterns = [
    path("api/", include("shop.urls")),
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    # AuthProbe's `spec: "auto"` fetches {base_url}/openapi.json
    path("openapi.json", SpectacularJSONAPIView.as_view(), name="openapi-json"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="docs"),
]
