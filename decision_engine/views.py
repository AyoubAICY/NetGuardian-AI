import base64
import json
import time
import uuid

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from django.core.cache import cache
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from django.apps import apps

from .secrets import (
    get_alerting_public_signing_key_pem,
    get_decision_engine_allowed_role,
    get_decision_snapshot_encryption_key,
    get_decision_engine_transport_key,
)

from .models import Snapshot


class DecisionEngineIngressView(APIView):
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
        return f"decision_engine:rate:{self._get_client_ip(request)}"

    def _nonce_cache_key(self, nonce):
        return f"decision_engine:nonce:{nonce}"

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

    def _load_alerting_public_key(self):
        public_key_pem = get_alerting_public_signing_key_pem()
        if not public_key_pem:
            raise ValueError("Missing alerting public signing key.")
        return serialization.load_pem_public_key(public_key_pem.encode("utf-8"))

    def _build_signed_message(self, request, app_role, timestamp_value, nonce):
        return (
            app_role.encode("utf-8")
            + b"."
            + request.method.upper().encode("utf-8")
            + b"."
            + request.path.encode("utf-8")
            + b"."
            + str(timestamp_value).encode("utf-8")
            + b"."
            + nonce.encode("utf-8")
            + b"."
            + request.body
        )

    def _validate_request_security(self, request):
        if self._is_rate_limited(request):
            return Response({"detail": "Too many requests"}, status=status.HTTP_429_TOO_MANY_REQUESTS)

        app_role = request.headers.get("X-App-Role", "")
        if app_role != get_decision_engine_allowed_role():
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
            public_key = self._load_alerting_public_key()
            public_key.verify(
                base64.b64decode(provided_signature),
                self._build_signed_message(request, app_role, timestamp_value, nonce),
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

    def _decrypt_request_body(self, request):
        transport_key = get_decision_engine_transport_key()
        if not transport_key:
            raise ValueError("Decision engine transport key is not configured.")

        if request.headers.get("X-Content-Encryption") != "fernet":
            raise ValueError("Unsupported content encryption.")

        try:
            plaintext = Fernet(transport_key.encode("utf-8")).decrypt(request.body)
        except InvalidToken as exc:
            raise ValueError("Invalid encrypted decision payload.") from exc

        try:
            return json.loads(plaintext.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError("Decrypted decision payload is not valid JSON.") from exc

    def _encrypt_snapshot_value(self, value):
        encryption_key = get_decision_snapshot_encryption_key()
        if not encryption_key:
            raise ValueError("Decision snapshot encryption key is not configured.")

        plaintext = json.dumps(value, default=str).encode("utf-8")
        return Fernet(encryption_key.encode("utf-8")).encrypt(plaintext).decode("utf-8")

    def _build_llm_decision(self, alert_prediction, telemetry_trust_features, anomaly_alerts):
        try:
            from langchain.chains import LLMChain
            from langchain_huggingface import HuggingFaceEndpoint
            from langchain.prompts import PromptTemplate

            llm = HuggingFaceEndpoint(
                repo_id="ZySec-AI/SecurityLLM",
                task="text-generation",
                max_new_tokens=512,
                temperature=0.1,
                do_sample=False
            )
            prompt_template = PromptTemplate(
                input_variables=["prediction", "telemetry_trust_features", "anomaly_alerts"],
                template=(
                    "Given the following prediction: {prediction}, telemetry trust features: "
                    "{telemetry_trust_features}, and anomaly alerts: {anomaly_alerts}, determine "
                    "the risk score (between 0 and 1) and provide a brief explanation for the decision."
                ),
            )
            llm_chain = LLMChain(llm=llm, prompt=prompt_template)
            llm_response = llm_chain.run(
                prediction=alert_prediction,
                telemetry_trust_features=telemetry_trust_features,
                anomaly_alerts=anomaly_alerts,
            )
            risk_score_text, explanation = llm_response.split("\n", 1)
            return float(risk_score_text.strip()), explanation.strip()
        except Exception as exc:
            return 0.0, f"Decision model unavailable or invalid response: {exc}"

    def _extract_decision_context(self, decision):
        normalized_alerts = decision.get("normalized_alerts") or []
        if isinstance(normalized_alerts, dict):
            normalized_alerts = [normalized_alerts]

        telemetry_trust_features = []
        anomaly_alerts = []
        for alert in normalized_alerts:
            if not isinstance(alert, dict):
                continue
            telemetry_trust_features.append(alert.get("telemetry_trust_features", {}))
            anomaly_alerts.append(alert.get("anomaly_features", {}))

        return telemetry_trust_features, anomaly_alerts

    def _get_active_whatsapp_user(self):
        UserProfile = apps.get_model("dashboard_api", "UserProfile")
        user_id = cache.get("network_guardian:worker:user_id")
        if user_id is not None:
            try:
                return UserProfile.objects.get(pk=user_id)
            except UserProfile.DoesNotExist:
                pass
        return UserProfile.objects.order_by("-created_at").first()

    def post(self, request):
        security_error = self._validate_request_security(request)
        if security_error is not None:
            return security_error

        try:
            payload = self._decrypt_request_body(request)
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        decisions = payload.get("decisions", [])
        if not isinstance(decisions, list):
            return Response({"detail": "decisions must be a list"}, status=status.HTTP_400_BAD_REQUEST)
        else:
            user = self._get_active_whatsapp_user()
            for decision in decisions:
                if not isinstance(decision, dict):
                    return Response({"detail": "Each decision must be a dictionary"}, status=status.HTTP_400_BAD_REQUEST)

                incidence_id = str(decision.get("incidence_id") or uuid.uuid4().hex)
                alert_prediction = decision.get("decision_prediction")
                telemetry_trust_features, anomaly_alerts = self._extract_decision_context(decision)

                if alert_prediction is None:
                    Snapshot.objects.create(
                        user=user,
                        incidence_id=incidence_id,
                        risk_score=self._encrypt_snapshot_value(0.0),
                        explanation=self._encrypt_snapshot_value("Missing decision prediction."),
                        status="missing_prediction",
                    )
                else:
                    risk_score, explanation = self._build_llm_decision(
                        alert_prediction=alert_prediction,
                        telemetry_trust_features=telemetry_trust_features,
                        anomaly_alerts=anomaly_alerts,
                    )
                    Snapshot.objects.create(
                        user=user,
                        incidence_id=incidence_id,
                        risk_score=self._encrypt_snapshot_value(risk_score),
                        explanation=self._encrypt_snapshot_value(explanation.strip()),
                        status="prediction_received",
                    )

            return Response(
                {
                    "detail": "Decision payload accepted",
                    "accepted_count": len(decisions),
                    "decisions_preview": decisions[:3],
                },
                status=status.HTTP_202_ACCEPTED,
        )
