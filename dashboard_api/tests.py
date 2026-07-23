import hashlib

from django.test import TestCase

from .models import _hash_value


class UserProfileModelTests(TestCase):
    def test_hash_value_is_available_and_consistent(self):
        value = "+212600000000"
        expected = hashlib.sha256(value.encode("utf-8")).hexdigest()

        self.assertEqual(_hash_value(value), expected)
