from django.urls import path

from .views import EncryptDataView


urlpatterns = [
    path("encrypt/", EncryptDataView.as_view(), name="encrypt-data"),
]
