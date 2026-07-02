from cryptography.fernet import Fernet


class DataEncryptor:
    __slots__ = ()

    def generate_key(self):
        return Fernet.generate_key()

    def encrypt(self, data: bytes, key: bytes):
        cipher = Fernet(key)
        return cipher.encrypt(data)
