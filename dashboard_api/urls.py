from django.urls import path

from .views import NetworkGuardianDashboardView


urlpatterns = [
    path("", NetworkGuardianDashboardView.as_view(), name="network-guardian-dashboard"),
]
