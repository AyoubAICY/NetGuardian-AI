import base64
import json
import secrets
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from django.core.cache import cache
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from .secrets import (
    get_alerting_allowed_role,
    get_alerting_role,
    get_alerting_signing_private_key_path,
    get_alerting_transport_key,
    get_anomaly_public_signing_key_pem,
    get_decision_engine_transport_key,
    get_decision_engine_url,
)


class AlertingIngressView(APIView):
    http_method_names = ["post"]
    rate_limit_max_requests = 20
    rate_limit_window_seconds = 60
    nonce_ttl_seconds = 300
    timestamp_tolerance_seconds = 300

    def _get_client_ip(self, request):
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "unknown")

    def _rate_limit_cache_key(self, request):
        return f"alerting:rate:{self._get_client_ip(request)}"

    def _nonce_cache_key(self, nonce):
        return f"alerting:nonce:{nonce}"

    def _is_rate_limited(self, request):
        cache_key = self._rate_limit_cache_key(request)
        current_count = cache.get(cache_key, 0)
        if current_count >= self.rate_limit_max_requests:
            return True
        cache.set(cache_key, current_count + 1, timeout=self.rate_limit_window_seconds)
        return False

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
        return abs(int(time.time()) - timestamp_value) <= self.timestamp_tolerance_seconds

    def _get_request_nonce(self, request):
        return request.headers.get("X-Request-Nonce", "").strip()

    def _reserve_nonce(self, nonce):
        if not nonce:
            return False
        return cache.add(self._nonce_cache_key(nonce), True, timeout=self.nonce_ttl_seconds)

    def _load_anomaly_public_key(self):
        public_key_pem = get_anomaly_public_signing_key_pem()
        if not public_key_pem:
            raise ValueError("Missing anomaly detector public signing key.")
        return serialization.load_pem_public_key(public_key_pem.encode("utf-8"))

    def _load_alerting_private_key(self):
        private_key_path = get_alerting_signing_private_key_path()
        if not private_key_path or not private_key_path.exists():
            raise ValueError("Missing alerting signing private key file.")
        return serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)

    def _build_signed_message(self, method, path, app_role, timestamp_value, nonce, body_bytes):
        return (
            app_role.encode("utf-8")
            + b"."
            + method.upper().encode("utf-8")
            + b"."
            + path.encode("utf-8")
            + b"."
            + str(timestamp_value).encode("utf-8")
            + b"."
            + nonce.encode("utf-8")
            + b"."
            + body_bytes
        )

    def _decrypt_request_body(self, request):
        transport_key = get_alerting_transport_key()
        if not transport_key:
            raise ValueError("Alerting transport key is not configured.")

        if request.headers.get("X-Content-Encryption") != "fernet":
            raise ValueError("Unsupported content encryption.")

        try:
            plaintext = Fernet(transport_key.encode("utf-8")).decrypt(request.body)
        except InvalidToken as exc:
            raise ValueError("Invalid encrypted alert payload.") from exc

        try:
            return json.loads(plaintext.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError("Decrypted alert payload is not valid JSON.") from exc

    def _validate_request_security(self, request):
        if self._is_rate_limited(request):
            return Response({"detail": "Too many requests"}, status=status.HTTP_429_TOO_MANY_REQUESTS)

        app_role = request.headers.get("X-App-Role", "")
        if app_role != get_alerting_allowed_role():
            return Response({"detail": "Unauthorized role"}, status=status.HTTP_401_UNAUTHORIZED)

        timestamp_value = self._parse_timestamp(request)
        if not self._is_timestamp_valid(timestamp_value):
            return Response({"detail": "Invalid or expired timestamp"}, status=status.HTTP_400_BAD_REQUEST)

        nonce = self._get_request_nonce(request)
        if len(nonce) < 16:
            return Response({"detail": "Invalid nonce"}, status=status.HTTP_400_BAD_REQUEST)

        provided_signature = request.headers.get("X-App-Signature", "")
        if not provided_signature:
            return Response({"detail": "Invalid request signature"}, status=status.HTTP_401_UNAUTHORIZED)

        try:
            public_key = self._load_anomaly_public_key()
            public_key.verify(
                base64.b64decode(provided_signature),
                self._build_signed_message(
                    method=request.method,
                    path=request.path,
                    app_role=app_role,
                    timestamp_value=timestamp_value,
                    nonce=nonce,
                    body_bytes=request.body,
                ),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        except Exception:
            return Response({"detail": "Invalid request signature"}, status=status.HTTP_401_UNAUTHORIZED)

        if not self._reserve_nonce(nonce):
            return Response({"detail": "Replay attack detected"}, status=status.HTTP_409_CONFLICT)

        return None

    def _extract_anomaly_features(self, alert):
        return {
            "alert_text": alert.get("alert_text"),
            "predicted_class_index": alert.get("predicted_class_index"),
            "predicted_class_label": alert.get("predicted_class_label"),
            "probabilities": alert.get("probabilities", []),
            "payload_status": alert.get("payload_status", {}),
            "alerting_record": alert.get("alerting_record", {}),
        }

    def _extract_telemetry_trust_features(self, alert):
        resilience_assessment = alert.get("resilience_assessment", {}) or {}
        alerting_record = alert.get("alerting_record", {}) or {}

        return {
            "resilience_assessment": resilience_assessment,
            "source_metadata": resilience_assessment.get("source_metadata", {}),
            "collector_health": resilience_assessment.get("collector_health", {}),
            "telemetry_tampering_assessment": resilience_assessment.get(
                "telemetry_tampering_assessment",
                {},
            ),
            "payload_complete": resilience_assessment.get("payload_complete"),
            "collection_health_score": resilience_assessment.get("collection_health_score"),
            "telemetry_tampering_suspected": resilience_assessment.get(
                "telemetry_tampering_suspected",
            ),
            "stealth_access_suspected": resilience_assessment.get(
                "stealth_access_suspected",
            ),
            "missing_sections": resilience_assessment.get("missing_sections", []),
            "edge_agent_source_metadata": alerting_record.get(
                "Edge Agent Source Metadata",
                {},
            ),
        }

    def _normalize_alert_for_decision(self, alert):
        return {
            "anomaly_features": self._extract_anomaly_features(alert),
            "telemetry_trust_features": self._extract_telemetry_trust_features(alert),
        }

    def _build_decision_text(self, normalized_alerts):
        return " ".join(
            json.dumps(alert, sort_keys=True, default=str)
            for alert in normalized_alerts
        )

    def _predict_decision(self, normalized_alerts):
        text = self._build_decision_text(normalized_alerts)
        if not text.strip():
            return {"predicted_label": "no_alerts", "confidence": 0.0, "model_status": "skipped"}

        try:
            from .detect_alert import load_model, predict

            tokenizer, model = load_model("bert-base-uncased")
            predicted_label, confidence = predict(model, tokenizer, text)
            return {
                "predicted_label": predicted_label,
                "confidence": confidence,
                "model_status": "ok",
            }
        except Exception as exc:
            return {
                "predicted_label": "manual_review",
                "confidence": 0.0,
                "model_status": "fallback",
                "model_error": str(exc),
            }

    def _build_decision_payload(self, normalized_alerts):
        decision_prediction = self._predict_decision(normalized_alerts)
        return {
            "source": get_alerting_role(),
            "generated_at": int(time.time()),
            "decisions": [
                {
                    "decision_prediction": decision_prediction,
                    "normalized_alerts": normalized_alerts,
                }
            ],
        }

    def _encrypt_decision_payload(self, payload):
        transport_key = get_decision_engine_transport_key()
        if not transport_key:
            raise ValueError("Missing DECISION_ENGINE_TRANSPORT_KEY.")

        body_bytes = json.dumps(payload, default=str).encode("utf-8")
        return Fernet(transport_key.encode("utf-8")).encrypt(body_bytes)

    def _build_decision_headers(self, encrypted_body, path):
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        app_role = get_alerting_role()
        private_key = self._load_alerting_private_key()
        signature = private_key.sign(
            self._build_signed_message(
                method="POST",
                path=path,
                app_role=app_role,
                timestamp_value=timestamp,
                nonce=nonce,
                body_bytes=encrypted_body,
            ),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        return {
            "Content-Type": "application/octet-stream",
            "X-Content-Encryption": "fernet",
            "X-App-Role": app_role,
            "X-Request-Timestamp": timestamp,
            "X-Request-Nonce": nonce,
            "X-App-Signature": base64.b64encode(signature).decode("ascii"),
        }

    def _send_to_decision_engine(self, decision_payload):
        encrypted_body = self._encrypt_decision_payload(decision_payload)
        decision_url = get_decision_engine_url()
        path = urlparse(decision_url).path or "/"
        headers = self._build_decision_headers(encrypted_body, path=path)
        outbound_request = urllib.request.Request(
            url=decision_url,
            data=encrypted_body,
            headers=headers,
            method="POST",
        )

        with urllib.request.urlopen(outbound_request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def post(self, request):
        security_error = self._validate_request_security(request)
        if security_error is not None:
            return security_error

        try:
            payload = self._decrypt_request_body(request)
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        alerts = payload.get("alerts", [])
        if not isinstance(alerts, list):
            return Response({"detail": "alerts must be a list"}, status=status.HTTP_400_BAD_REQUEST)

        normalized_alerts = [self._normalize_alert_for_decision(alert) for alert in alerts]
        decision_payload = self._build_decision_payload(normalized_alerts)

        try:
            decision_response = self._send_to_decision_engine(decision_payload)
        except urllib.error.HTTPError as exc:
            upstream_error = exc.read().decode("utf-8", errors="ignore")
            return Response(
                {
                    "detail": "Decision engine request failed",
                    "status_code": exc.code,
                    "upstream_error": upstream_error,
                },
                status=status.HTTP_502_BAD_GATEWAY,
            )
        except urllib.error.URLError as exc:
            return Response(
                {"detail": f"Could not reach decision engine: {exc.reason}"},
                status=status.HTTP_502_BAD_GATEWAY,
            )
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        return Response(
            {
                "detail": "Alert processed and sent to decision engine",
                "accepted_alert_count": len(alerts),
                "decision_engine_response": decision_response,
            },
            status=status.HTTP_200_OK,
        )
