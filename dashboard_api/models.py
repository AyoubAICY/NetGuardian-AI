import hashlib

from cryptography.fernet import Fernet
from django.db import models

from .secrets import get_whatsapp_crypto_key
from gardianIA.worker import normalize_whatsapp_number

# Create your models here.
class UserProfile(models.Model):
    id = models.AutoField(primary_key=True)
    raw_phone_hash = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    raw_phone_encrypted = models.BinaryField(blank=True, null=True)
    token_encrypted = models.BinaryField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"UserProfile {self.id}"

    @classmethod
    def _get_fernet(cls):
        return Fernet(get_whatsapp_crypto_key())

    @classmethod
    def create_secure(cls, raw_phone, token):
        normalized_phone = normalize_whatsapp_number(raw_phone)
        instance = cls(
            raw_phone_hash=_hash_value(normalized_phone),
            raw_phone_encrypted=cls._get_fernet().encrypt(normalized_phone.encode("utf-8")),
            token_encrypted=cls._get_fernet().encrypt(token.encode("utf-8")),
        )
        instance.save()
        return instance

    @classmethod
    def get_by_raw_phone(cls, raw_phone):
        normalized_phone = normalize_whatsapp_number(raw_phone)
        raw_phone_hash = _hash_value(normalized_phone)
        return cls.objects.filter(raw_phone_hash=raw_phone_hash).first()

    @classmethod
    def _decrypt_value(cls, encrypted_value):
        if encrypted_value is None:
            return None
        return cls._get_fernet().decrypt(encrypted_value).decode("utf-8")

    @property
    def raw_phone(self):
        return self._decrypt_value(self.raw_phone_encrypted)

    @property
    def token(self):
        return self._decrypt_value(self.token_encrypted)

    def update_token(self, token):
        self.token_encrypted = self._get_fernet().encrypt(token.encode("utf-8"))
        self.save(update_fields=["token_encrypted"])
