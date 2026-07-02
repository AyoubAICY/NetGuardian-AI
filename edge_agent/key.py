from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


class KeyManager:
    __slots__ = ("_public_key",)

    def __init__(self, public_key):
        self._public_key = public_key

    def encrypt_key(self, aes_key):
        return self._public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

