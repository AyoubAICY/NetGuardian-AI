from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
import hmac


class Decryptor:
    __slots__ = ("_private_key",)

    def __init__(self, private_key):
        self._private_key = private_key

    def decrypt_key(self, encrypted_key: bytes) -> bytes:
        """Decrypt AES/Fernet key using RSA private key"""
        return self._private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    def decrypt_data(self, encrypted_data: bytes, aes_key: bytes) -> bytes:
        """Decrypt payload using Fernet symmetric key"""
        cipher = Fernet(aes_key)
        return cipher.decrypt(encrypted_data)

    def verify_signature(self, data: bytes, key: bytes, signature: bytes) -> bool:
        """Verify HMAC-SHA256 signature"""
        expected = hmac.new(key, data, digestmod="sha256").digest()
        return hmac.compare_digest(expected, signature)
