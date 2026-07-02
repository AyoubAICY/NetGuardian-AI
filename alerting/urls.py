from django.urls import path

from .views import AlertingIngressView


urlpatterns = [
    path("ingest/", AlertingIngressView.as_view(), name="alerting-ingest"),
]
