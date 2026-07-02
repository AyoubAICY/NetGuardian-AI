from django.urls import path

from .views import DetectAnomalyView


urlpatterns = [
    path("detect/", DetectAnomalyView.as_view(), name="detect-anomaly"),
]
