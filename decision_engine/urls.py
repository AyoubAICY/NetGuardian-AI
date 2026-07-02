from django.urls import path

from .views import DecisionEngineIngressView


urlpatterns = [
    path("ingest/", DecisionEngineIngressView.as_view(), name="decision-engine-ingest"),
]
