from rest_framework import serializers
from .models import NetworkData

class NetworkDataSerializer(serializers.ModelSerializer):
    class Meta:
        model = NetworkData
        fields = ["encrypted_data", "signature", "encrypted_key"]
        read_only_fields = ["encrypted_data", "signature", "encrypted_key"]