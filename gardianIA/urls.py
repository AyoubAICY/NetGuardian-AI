"""
URL configuration for gardianIA project.
"""

from django.contrib import admin
from django.urls import include, path


urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("dashboard_api.urls")),
    path("edge-agent/", include("edge_agent.urls")),
    path("network-monitor/", include("network_monitor.urls")),
    path("anomaly-detector/", include("anomaly_detector.urls")),
    path("alerting/", include("alerting.urls")),
    path("decision-engine/", include("decision_engine.urls")),
]
