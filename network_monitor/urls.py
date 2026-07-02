from django.urls import path

from .views import GetEncryptDataView, GetNetworkDataView

urlpatterns = [
    path("get_network_data/", GetNetworkDataView.as_view(), name="get_network_data"),
    path("collect_encrypted/", GetEncryptDataView.as_view(), name="collect_encrypted"),
]
