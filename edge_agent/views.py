import base64
import json
import platform
import struct
import time
from importlib import import_module

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from django.core.cache import cache
from django.http import HttpResponse
from rest_framework.response import Response
from rest_framework.views import APIView

from .encryptor import DataEncryptor
from .key import KeyManager
from .secrets import (
    get_edge_agent_allowed_role,
    get_edge_agent_id,
    get_network_monitor_public_signing_key_pem,
)
from .signer import Signer


class EncryptDataView(APIView):
    http_method_names = ["post"]
    rate_limit_max_requests = 10
    rate_limit_window_seconds = 60
    nonce_ttl_seconds = 300
    timestamp_tolerance_seconds = 300

    def _get_client_ip(self, request):
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "unknown")

    def _rate_limit_cache_key(self, request):
        return f"edge_agent:rate:{self._get_client_ip(request)}"

    def _nonce_cache_key(self, nonce):
        return f"edge_agent:nonce:{nonce}"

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
        current_time = int(time.time())
        return abs(current_time - timestamp_value) <= self.timestamp_tolerance_seconds

    def _get_request_nonce(self, request):
        nonce = request.headers.get("X-Request-Nonce", "")
        return nonce.strip()

    def _reserve_nonce(self, nonce):
        if not nonce:
            return False
        return cache.add(self._nonce_cache_key(nonce), True, timeout=self.nonce_ttl_seconds)

    def _load_network_monitor_public_key(self):
        public_key_pem = get_network_monitor_public_signing_key_pem()
        if not public_key_pem:
            raise ValueError("Missing network monitor public signing key.")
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

    def _has_valid_request_signature(self, request, app_role, timestamp_value, nonce):
        provided_signature = request.headers.get("X-App-Signature", "")
        if not provided_signature:
            return False

        try:
            public_key = self._load_network_monitor_public_key()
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

    def _validate_request_security(self, request):
        if self._is_rate_limited(request):
            return Response({"error": "Too many requests"}, status=429)

        app_role = request.headers.get("X-App-Role", "")
        if app_role != get_edge_agent_allowed_role():
            return Response({"error": "Unauthorized"}, status=401)

        timestamp_value = self._parse_timestamp(request)
        if not self._is_timestamp_valid(timestamp_value):
            return Response({"error": "Invalid or expired timestamp"}, status=400)

        nonce = self._get_request_nonce(request)
        if len(nonce) < 16:
            return Response({"error": "Invalid nonce"}, status=400)

        if not self._has_valid_request_signature(request, app_role, timestamp_value, nonce):
            return Response({"error": "Invalid request signature"}, status=401)

        if not self._reserve_nonce(nonce):
            return Response({"error": "Replay attack detected"}, status=409)

        return None

    def _safe_collect(self, source_name, collector_factory, method_name):
        started_at = time.time()
        try:
            collector = collector_factory()
            method = getattr(collector, method_name)
            data = method()
            return {
                "status": "ok",
                "data": data,
                "error_type": None,
                "error_message": None,
                "duration_ms": round((time.time() - started_at) * 1000, 2),
            }
        except Exception as exc:
            return {
                "status": "error",
                "data": None,
                "error_type": type(exc).__name__,
                "error_message": str(exc),
                "duration_ms": round((time.time() - started_at) * 1000, 2),
            }

    def _collector_factory(self, module_name, class_name, *args, **kwargs):
        module = import_module(f".{module_name}", package="edge_agent")
        collector_class = getattr(module, class_name)
        return collector_class(*args, **kwargs)

    def _build_payload(self):
        payload = {
            "network": self._safe_collect(
                "network",
                lambda: self._collector_factory("network", "Network_Features"),
                "sniffNet",
            ),
            "arp": self._safe_collect(
                "arp",
                lambda: self._collector_factory("arp", "ARPMonitor"),
                "sniff_arp",
            ),
            "router": self._safe_collect(
                "router",
                lambda: self._collector_factory("router", "RouterInfo"),
                "sniff_packets",
            ),
            "devices": self._safe_collect(
                "devices",
                lambda: self._collector_factory("devices", "DeviceMonitor"),
                "sniffDevices",
            ),
        }

        try:
            wifi_module = import_module(".wifi", package="edge_agent")
            wifi_interface = getattr(wifi_module, "interface", None)
            wifi_collector = getattr(wifi_module, "WifiSniffer")
        except Exception:
            wifi_interface = None
            wifi_collector = None

        if wifi_interface and wifi_collector:
            payload["wifi"] = self._safe_collect(
                "wifi",
                lambda: wifi_collector(wifi_interface),
                "sniff_wifi",
            )
        else:
            payload["wifi"] = {
                "status": "error",
                "data": None,
                "error_type": "CollectorUnavailable",
                "error_message": "Wifi interface or sniffer is unavailable.",
                "duration_ms": 0.0,
            }

        payload["source_metadata"] = self._build_source_metadata()
        payload["collector_health"] = self._build_collector_health(payload)
        payload["telemetry_tampering_assessment"] = self._build_tampering_assessment(payload)

        return payload

    def _build_source_metadata(self):
        sequence_key = "edge_agent:sequence"
        current_sequence = cache.get(sequence_key, 0) + 1
        cache.set(sequence_key, current_sequence, timeout=None)
        return {
            "agent_id": get_edge_agent_id(),
            "hostname": platform.node() or "unknown-host",
            "platform": platform.platform(),
            "generated_at": int(time.time()),
            "sequence_number": current_sequence,
        }

    def _build_collector_health(self, payload):
        collector_names = ["network", "arp", "wifi", "router", "devices"]
        collector_status = {
            name: payload.get(name, {}).get("status", "unknown")
            for name in collector_names
        }
        missing_sections = [
            name for name, status_value in collector_status.items() if status_value != "ok"
        ]
        duration_ms = {
            name: payload.get(name, {}).get("duration_ms", 0.0)
            for name in collector_names
        }
        error_details = {
            name: {
                "error_type": payload.get(name, {}).get("error_type"),
                "error_message": payload.get(name, {}).get("error_message"),
            }
            for name in missing_sections
        }
        return {
            "collector_status": collector_status,
            "missing_sections": missing_sections,
            "payload_complete": len(missing_sections) == 0,
            "collection_health_score": (
                sum(1 for status_value in collector_status.values() if status_value == "ok")
                / max(len(collector_names), 1)
            ),
            "collector_duration_ms": duration_ms,
            "collector_errors": error_details,
        }

    def _build_tampering_assessment(self, payload):
        health = self._build_collector_health(payload)
        missing_sections = set(health["missing_sections"])
        telemetry_tampering_suspected = len(missing_sections) >= 2

        if {"arp", "router", "devices"}.issubset(missing_sections):
            telemetry_tampering_suspected = True
        if len(missing_sections) == 5:
            telemetry_tampering_suspected = True

        return {
            "telemetry_tampering_suspected": telemetry_tampering_suspected,
            "collector_disruption_detected": len(missing_sections) > 0,
            "high_risk_missing_sections": sorted(
                list(missing_sections.intersection({"arp", "router", "devices", "network"}))
            ),
        }

    def _serialize_payload(self, payload):
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def _pack_binary_envelope(self, encrypted_key, signature, encrypted_data):
        header = b"EGA1"
        lengths = struct.pack(
            "!III",
            len(encrypted_key),
            len(signature),
            len(encrypted_data),
        )
        return header + lengths + encrypted_key + signature + encrypted_data

    def post(self, request):
        security_error = self._validate_request_security(request)
        if security_error is not None:
            return security_error

        public_key_text = request.data.get("public_key")
        if not public_key_text or not isinstance(public_key_text, str):
            return Response({"error": "Public key is required"}, status=400)

        try:
            public_key = serialization.load_pem_public_key(public_key_text.encode("utf-8"))
        except Exception:
            return Response({"error": "Invalid public key"}, status=400)

        payload = self._build_payload()
        serialized_payload = self._serialize_payload(payload)

        encryptor = DataEncryptor()
        aes_key = encryptor.generate_key()
        encrypted_data = encryptor.encrypt(serialized_payload, aes_key)

        key_manager = KeyManager(public_key)
        encrypted_key = key_manager.encrypt_key(aes_key)

        signer = Signer()
        signature = signer.sign(encrypted_data, aes_key)
        binary_response = self._pack_binary_envelope(
            encrypted_key=encrypted_key,
            signature=signature,
            encrypted_data=encrypted_data,
        )

        response = HttpResponse(
            binary_response,
            status=200,
            content_type="application/octet-stream",
        )
        response["Content-Disposition"] = 'attachment; filename="edge_agent_response.bin"'
        response["X-Envelope-Format"] = "EGA1"
        return response
