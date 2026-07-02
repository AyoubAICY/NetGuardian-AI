import hmac


class Signer:
    __slots__ = ()

    def sign(self, data, key):
        return hmac.new(key, data, digestmod="sha256").digest()

    

