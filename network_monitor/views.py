import base64
import json
import secrets
import struct
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import NetworkData
from .secrets import (
    get_anomaly_public_signing_key_pem,
    get_edge_agent_encrypt_url,
    get_network_monitor_public_key_pem,
    get_network_monitor_role,
    get_network_monitor_signing_private_key_path,
)
from .serializers import NetworkDataSerializer


class GetNetworkDataView(APIView):
    http_method_names = ["get"]

    def _load_anomaly_public_key(self):
        public_key_pem = get_anomaly_public_signing_key_pem()
        if not public_key_pem:
            raise ValueError("Missing anomaly detector public signing key.")
        return serialization.load_pem_public_key(public_key_pem.encode("utf-8"))

    def _build_signed_message(self, request, app_role, timestamp, nonce):
        return (
            app_role.encode("utf-8")
            + b"."
            + request.method.upper().encode("utf-8")
            + b"."
            + request.path.encode("utf-8")
            + b"."
            + str(timestamp).encode("utf-8")
            + b"."
            + nonce.encode("utf-8")
            + b"."
            + request.body
        )

    def _is_anomaly_detector_request(self, request, timestamp_value, nonce):
        app_role = request.headers.get("X-App-Role", "")
        provided_signature = request.headers.get("X-App-Signature", "")
        if app_role != "anomaly_detector" or not provided_signature:
            return False

        try:
            public_key = self._load_anomaly_public_key()
            signature = base64.b64decode(provided_signature)
            public_key.verify(
                signature,
                self._build_signed_message(request, app_role, timestamp_value, nonce),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        except Exception:
            return False

        return True

    def _parse_timestamp(self, request):
        timestamp_header = request.headers.get("X-Request-Timestamp")
        if not timestamp_header:
            return None
        try:
            return int(timestamp_header)
        except (TypeError, ValueError):
            return None

    def _is_timestamp_valid(self, timestamp_value):
        if timestamp_value is None:
            return False
        return abs(int(time.time()) - timestamp_value) <= 300

    def _get_request_nonce(self, request):
        return request.headers.get("X-Request-Nonce", "").strip()

    def get(self, request):
        timestamp_value = self._parse_timestamp(request)
        nonce = self._get_request_nonce(request)
        if not self._is_timestamp_valid(timestamp_value) or len(nonce) < 16:
            return Response(
                {"detail": "Invalid signed request metadata"},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        if not self._is_anomaly_detector_request(request, timestamp_value, nonce):
            return Response(
                {"detail": "Unauthorized"},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        encrypted_rows = NetworkData.objects.for_anomaly_detector()
        serializer = NetworkDataSerializer(encrypted_rows, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)


class GetEncryptDataView(APIView):
    http_method_names = ["post"]
    envelope_magic = b"EGA1"

    def _get_edge_agent_url(self):
        return get_edge_agent_encrypt_url()

    def _get_public_key_pem(self):
        return get_network_monitor_public_key_pem()

    def _load_signing_private_key(self):
        private_key_path = get_network_monitor_signing_private_key_path()
        if not private_key_path:
            raise ValueError("Missing network monitor signing private key configuration.")

        private_key_pem = private_key_path.read_bytes()
        return serialization.load_pem_private_key(private_key_pem, password=None)

    def _build_signed_message(self, app_role, method, path, timestamp, nonce, body_bytes):
        return (
            app_role.encode("utf-8")
            + b"."
            + method.upper().encode("utf-8")
            + b"."
            + path.encode("utf-8")
            + b"."
            + str(timestamp).encode("utf-8")
            + b"."
            + nonce.encode("utf-8")
            + b"."
            + body_bytes
        )

    def _build_signed_headers(self, body_bytes):
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        app_role = get_network_monitor_role()
        edge_agent_path = urlparse(self._get_edge_agent_url()).path or "/"
        private_key = self._load_signing_private_key()
        signature = private_key.sign(
            self._build_signed_message(
                app_role=app_role,
                method="POST",
                path=edge_agent_path,
                timestamp=timestamp,
                nonce=nonce,
                body_bytes=body_bytes,
            ),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        return {
            "Content-Type": "application/json",
            "X-App-Role": app_role,
            "X-Request-Timestamp": timestamp,
            "X-Request-Nonce": nonce,
            "X-App-Signature": base64.b64encode(signature).decode("ascii"),
        }

    def _fetch_encrypted_payload(self):
        public_key_pem = self._get_public_key_pem()
        if not public_key_pem:
            raise ValueError("Missing network monitor public key configuration.")

        body_bytes = json.dumps({"public_key": public_key_pem}).encode("utf-8")
        request_headers = self._build_signed_headers(body_bytes)
        outbound_request = urllib.request.Request(
            url=self._get_edge_agent_url(),
            data=body_bytes,
            headers=request_headers,
            method="POST",
        )

        with urllib.request.urlopen(outbound_request, timeout=30) as upstream_response:
            envelope_format = upstream_response.headers.get("X-Envelope-Format", "")
            response_body = upstream_response.read()

        return envelope_format, response_body

    def _unpack_binary_envelope(self, response_body):
        if len(response_body) < 16:
            raise ValueError("Encrypted response is too short.")

        magic = response_body[:4]
        if magic != self.envelope_magic:
            raise ValueError("Unexpected encrypted envelope format.")

        key_length, signature_length, data_length = struct.unpack("!III", response_body[4:16])
        expected_length = 16 + key_length + signature_length + data_length
        if len(response_body) != expected_length:
            raise ValueError("Encrypted response length mismatch.")

        cursor = 16
        encrypted_key = response_body[cursor : cursor + key_length]
        cursor += key_length
        signature = response_body[cursor : cursor + signature_length]
        cursor += signature_length
        encrypted_data = response_body[cursor : cursor + data_length]

        return encrypted_data, signature, encrypted_key

    def post(self, request):
        try:
            envelope_format, response_body = self._fetch_encrypted_payload()
            if envelope_format != "EGA1":
                raise ValueError("Edge agent returned an unknown envelope format.")

            encrypted_data, signature, encrypted_key = self._unpack_binary_envelope(response_body)
            stored_row = NetworkData.objects.store_from_network_monitor(
                encrypted_data=encrypted_data,
                signature=signature,
                encrypted_key=encrypted_key,
            )
        except urllib.error.HTTPError as exc:
            upstream_error = exc.read().decode("utf-8", errors="ignore")
            return Response(
                {
                    "detail": "Edge agent request failed",
                    "status_code": exc.code,
                    "upstream_error": upstream_error,
                },
                status=status.HTTP_502_BAD_GATEWAY,
            )
        except urllib.error.URLError as exc:
            return Response(
                {"detail": f"Could not reach edge agent: {exc.reason}"},
                status=status.HTTP_502_BAD_GATEWAY,
            )
        except ValueError as exc:
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        return Response(
            {
                "id": str(stored_row.id),
                "timestamp": stored_row.timestamp,
                "detail": "Encrypted network data stored successfully",
            },
            status=status.HTTP_201_CREATED,
        )
