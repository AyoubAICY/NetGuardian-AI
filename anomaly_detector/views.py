import base64
import json
import secrets
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from .detect_anomaly import detect_anomalies
from .secrets import (
    get_alerting_url,
    get_alerting_transport_key,
    get_anomaly_role,
    get_anomaly_signing_private_key_path,
)


class DetectAnomalyView(APIView):
    http_method_names = ["get"]

    def _build_alerting_payload(self, results):
        alerts = []
        for result in results:
            alerts.append(
                {
                    "alert_text": result.get("alerting_text"),
                    "alerting_record": result.get("alerting_record"),
                    "predicted_class_index": result.get("predicted_class_index"),
                    "predicted_class_label": result.get("predicted_class_label"),
                    "probabilities": result.get("probabilities"),
                    "payload_status": result.get("payload_status"),
                    "resilience_assessment": result.get("resilience_assessment"),
                }
            )
        return {"alerts": alerts}

    def _load_signing_private_key(self):
        private_key_path = get_anomaly_signing_private_key_path()
        if not private_key_path or not private_key_path.exists():
            raise ValueError("Missing anomaly detector signing private key file.")
        return serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)

    def _sign_request(self, private_key, app_role, method, path, timestamp, nonce, body_bytes):
        message = (
            app_role.encode("utf-8")
            + b"."
            + method.upper().encode("utf-8")
            + b"."
            + path.encode("utf-8")
            + b"."
            + timestamp.encode("utf-8")
            + b"."
            + nonce.encode("utf-8")
            + b"."
            + body_bytes
        )
        signature = private_key.sign(
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode("ascii")

    def _build_signed_headers(self, body_bytes, path):
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        app_role = get_anomaly_role()
        private_key = self._load_signing_private_key()
        signature = self._sign_request(
            private_key=private_key,
            app_role=app_role,
            method="POST",
            path=path,
            timestamp=timestamp,
            nonce=nonce,
            body_bytes=body_bytes,
        )

        return {
            "Content-Type": "application/json",
            "X-App-Role": app_role,
            "X-Request-Timestamp": timestamp,
            "X-Request-Nonce": nonce,
            "X-App-Signature": signature,
        }

    def _encrypt_alerting_payload(self, body_bytes):
        transport_key = get_alerting_transport_key()
        if not transport_key:
            raise ValueError("Missing ALERTING_TRANSPORT_KEY.")
        return Fernet(transport_key.encode("utf-8")).encrypt(body_bytes)

    def _send_to_alerting(self, results):
        plaintext_body = json.dumps(self._build_alerting_payload(results)).encode("utf-8")
        encrypted_body = self._encrypt_alerting_payload(plaintext_body)
        path = urlparse(get_alerting_url()).path or "/"
        headers = self._build_signed_headers(encrypted_body, path=path)
        headers["Content-Type"] = "application/octet-stream"
        headers["X-Content-Encryption"] = "fernet"
        outbound_request = urllib.request.Request(
            url=get_alerting_url(),
            data=encrypted_body,
            headers=headers,
            method="POST",
        )

        with urllib.request.urlopen(outbound_request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def get(self, request):
        try:
            results = detect_anomalies()
            alerting_response = self._send_to_alerting(results)
        except urllib.error.HTTPError as exc:
            upstream_error = exc.read().decode("utf-8", errors="ignore")
            return Response(
                {
                    "detail": "Alerting request failed",
                    "status_code": exc.code,
                    "upstream_error": upstream_error,
                },
                status=status.HTTP_502_BAD_GATEWAY,
            )
        except urllib.error.URLError as exc:
            return Response(
                {"detail": f"Could not reach alerting app: {exc.reason}"},
                status=status.HTTP_502_BAD_GATEWAY,
            )
        except Exception as exc:
            return Response(
                {"detail": str(exc)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        return Response(
            {
                "results": results,
                "alerting_response": alerting_response,
            },
            status=status.HTTP_200_OK,
        )
