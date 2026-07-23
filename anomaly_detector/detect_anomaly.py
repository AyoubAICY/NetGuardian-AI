import base64
import json
import secrets
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

import torch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .decryptor import Decryptor
from .secrets import (
    get_anomaly_role,
    get_anomaly_class_labels,
    get_anomaly_signing_private_key_path,
    get_network_monitor_url,
    get_private_key_path,
    get_hf_token,
)
from .utils import DETECTANOMALY, Data, build_feature_frame, normalize_edge_agent_payload

import warnings
warnings.filterwarnings("ignore", category=UserWarning, message=".*nested tensors.*")

MODEL_PATH = Path(__file__).resolve().parent / "models" / "model.pt"
TOKENIZER_NAME = "bert-base-uncased"
get_hf_token()


def _get_class_label(class_index):
    class_labels = get_anomaly_class_labels()
    if 0 <= class_index < len(class_labels):
        return class_labels[class_index]
    return f"predicted_class_{class_index}"


def _fetch_network_monitor_rows():
    url = get_network_monitor_url()
    signing_key = _load_anomaly_signing_private_key()
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    path = urlparse(url).path or "/"
    body_bytes = b""
    signature = _sign_request(
        private_key=signing_key,
        app_role=get_anomaly_role(),
        method="GET",
        path=path,
        timestamp=timestamp,
        nonce=nonce,
        body_bytes=body_bytes,
    )

    request_headers = {
        "X-App-Role": get_anomaly_role(),
        "X-Request-Timestamp": timestamp,
        "X-Request-Nonce": nonce,
        "X-App-Signature": signature,
    }
    outbound_request = urllib.request.Request(
        url=url,
        headers=request_headers,
        method="GET",
    )

    with urllib.request.urlopen(outbound_request, timeout=30) as response:
        payload = response.read().decode("utf-8")
    return json.loads(payload)


def _load_anomaly_signing_private_key():
    private_key_path = get_anomaly_signing_private_key_path()
    if not private_key_path or not private_key_path.exists():
        raise ValueError("Missing anomaly detector signing private key file.")

    return serialization.load_pem_private_key(
        private_key_path.read_bytes(),
        password=None,
    )


def _sign_request(private_key, app_role, method, path, timestamp, nonce, body_bytes):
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


def _load_private_key():
    private_key_path = get_private_key_path()
    if not private_key_path or not private_key_path.exists():
        raise ValueError("Missing anomaly detector private key file.")

    return serialization.load_pem_private_key(
        private_key_path.read_bytes(),
        password=None,
    )


def _load_model():
    from transformers import AutoTokenizer

    state_dict = torch.load(MODEL_PATH, map_location="cpu")
    tokenizer = AutoTokenizer.from_pretrained(TOKENIZER_NAME)

    vocab_size, d_model = state_dict["embed.weight"].shape
    num_classes = state_dict["linear_4.weight"].shape[0]

    model = DETECTANOMALY(
        vocab_size=vocab_size,
        d_model=d_model,
        num_classes=num_classes,
        nhead=2,
        num_encoder_layers=3,
    )
    model.load_state_dict(state_dict)
    model.eval()
    return model, tokenizer


def _decode_binary_field(value):
    if value is None:
        return b""
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, bytes):
        return value

    if isinstance(value, str):
        # Clean quotes and whitespace
        cleaned = value.strip().strip('"\'')
        
        # Strip literal python byte prefixes if stringified (e.g., "b'...'")
        if cleaned.startswith("b'") or cleaned.startswith('b"'):
            cleaned = cleaned[2:-1]

        # 1. Try standard Base64 with padding adjustment
        try:
            missing_padding = len(cleaned) % 4
            if missing_padding:
                cleaned += '=' * (4 - missing_padding)
            return base64.b64decode(cleaned)
        except Exception:
            pass

        # 2. Try Hex decoding (if data was transmitted in hex)
        try:
            return bytes.fromhex(cleaned)
        except Exception:
            pass

        # 3. Fallback to raw utf-8 encoding if already raw text
        return cleaned.encode("utf-8")

    raise TypeError(f"Unsupported binary field type: {type(value)}")

def _decrypt_row(row, decryptor: Decryptor):
    if len(row["encrypted_key"]) == 256 and len(row["encrypted_data"]) == 256 and len(row["signature"]) == 256:
        encrypted_key = _decode_binary_field(row["encrypted_key"])
        encrypted_data = _decode_binary_field(row["encrypted_data"])
        signature = _decode_binary_field(row["signature"])

        aes_key = decryptor.decrypt_key(encrypted_key)
        if not decryptor.verify_signature(encrypted_data, aes_key, signature):
                raise ValueError("Invalid signature on encrypted payload.")

        plaintext = decryptor.decrypt_data(encrypted_data, aes_key)
        return json.loads(plaintext.decode("utf-8"))
    else:
        pass


def _build_normalized_payload_preview(normalized_payload):
    preview = {}
    for section_name, section_data in normalized_payload.items():
        if not isinstance(section_data, dict):
            preview[section_name] = {"type": type(section_data).__name__}
            continue

        security_block = section_data.get("security", {})
        preview[section_name] = {
            "field_count": len(section_data),
            "top_level_keys": list(section_data.keys())[:10],
            "security_keys": list(security_block.keys())[:10] if isinstance(security_block, dict) else [],
        }
    return preview


def _build_payload_status(payload):
    return {
        "network": payload.get("network", {}).get("status", "unknown"),
        "arp": payload.get("arp", {}).get("status", "unknown"),
        "wifi": payload.get("wifi", {}).get("status", "unknown"),
        "router": payload.get("router", {}).get("status", "unknown"),
        "devices": payload.get("devices", {}).get("status", "unknown"),
    }


def _build_resilience_assessment(payload_status, normalized_payload):
    collector_health = normalized_payload.get("collector_health", {})
    source_tampering = normalized_payload.get("telemetry_tampering_assessment", {})
    missing_sections = [
        section_name
        for section_name, status_value in payload_status.items()
        if status_value != "ok"
    ]
    ok_count = sum(1 for status_value in payload_status.values() if status_value == "ok")
    collection_health_score = collector_health.get(
        "collection_health_score",
        ok_count / max(len(payload_status), 1),
    )

    telemetry_tampering_suspected = len(missing_sections) >= 2
    stealth_access_suspected = _is_stealth_access_suspected(normalized_payload)

    if {"arp", "router", "devices"}.issubset(set(missing_sections)):
        telemetry_tampering_suspected = True

    if all(status_value != "ok" for status_value in payload_status.values()):
        telemetry_tampering_suspected = True
    if source_tampering.get("telemetry_tampering_suspected", False):
        telemetry_tampering_suspected = True

    return {
        "missing_sections": missing_sections,
        "collection_health_score": collection_health_score,
        "telemetry_tampering_suspected": telemetry_tampering_suspected,
        "stealth_access_suspected": stealth_access_suspected,
        "payload_complete": len(missing_sections) == 0,
        "source_metadata": normalized_payload.get("source_metadata", {}),
        "collector_health": collector_health,
        "telemetry_tampering_assessment": source_tampering,
    }


def _build_alerting_record(result_payload_status, normalized_payload, class_index, probabilities):
    threat_highlights = _extract_threat_highlights(normalized_payload)
    top_probability = max(probabilities) if probabilities else 0.0
    class_label = _get_class_label(class_index)
    resilience_assessment = _build_resilience_assessment(result_payload_status, normalized_payload)
    scenario_description = (
        "Combined anomaly detected from network, arp, wifi, router, and devices "
        "telemetry after decrypting one network monitor payload."
    )
    if resilience_assessment["missing_sections"]:
        scenario_description += (
            " Missing or degraded telemetry sections detected: "
            + ", ".join(resilience_assessment["missing_sections"])
            + "."
        )
    impact = (
        "Potential network attack pattern observed. "
        f"Model confidence peak: {top_probability:.4f}."
    )
    if resilience_assessment["telemetry_tampering_suspected"]:
        impact += " Telemetry tampering or collection disruption is suspected."
    if resilience_assessment["stealth_access_suspected"]:
        impact += " Stealthy LAN access indicators are present."

    return {
        "Title": "Detected network anomaly",
        "Category": "Network Security",
        "Attack Type": class_label,
        "Scenario Description": scenario_description,
        "Tools Used": "edge_agent, network_monitor, anomaly_detector",
        "Attack Steps": "; ".join(threat_highlights) if threat_highlights else "No explicit threat flags were extracted.",
        "Target Type": "local network",
        "Vulnerability": _infer_vulnerability(threat_highlights),
        "MITRE Technique": "TBD",
        "Impact": impact,
        "Detection Method": "Transformer-based anomaly detection over decrypted multi-source payload telemetry.",
        "Solution": _recommend_solution(threat_highlights),
        "Tags": "network, anomaly, detection, alerting",
        "Source": "gardianIA",
        "Edge Agent Source Metadata": resilience_assessment["source_metadata"],
        "Payload Status": result_payload_status,
        "Resilience Assessment": resilience_assessment,
    }


def _build_alerting_text(alerting_record):
    ordered_fields = [
        "Title",
        "Category",
        "Attack Type",
        "Scenario Description",
        "Tools Used",
        "Attack Steps",
        "Target Type",
        "Vulnerability",
        "MITRE Technique",
        "Impact",
        "Detection Method",
        "Solution",
        "Tags",
        "Source",
    ]
    parts = []
    for field in ordered_fields:
        value = alerting_record.get(field)
        if value:
            parts.append(f"{field}: {value}")
    return " ".join(parts)


def _extract_threat_highlights(normalized_payload):
    highlights = []
    for section_name, section_data in normalized_payload.items():
        if not isinstance(section_data, dict):
            continue
        security_block = section_data.get("security", {})
        if not isinstance(security_block, dict):
            continue

        for key, value in security_block.items():
            if isinstance(value, bool) and value:
                highlights.append(f"{section_name}.{key}=true")
            elif isinstance(value, (int, float)) and "threat_level" in key and value > 0:
                highlights.append(f"{section_name}.{key}={value}")

    collector_health = normalized_payload.get("collector_health", {})
    if isinstance(collector_health, dict):
        for section_name in collector_health.get("missing_sections", []):
            highlights.append(f"collector_health.missing_{section_name}=true")

    tampering_assessment = normalized_payload.get("telemetry_tampering_assessment", {})
    if isinstance(tampering_assessment, dict):
        for key, value in tampering_assessment.items():
            if isinstance(value, bool) and value:
                highlights.append(f"telemetry_tampering_assessment.{key}=true")
    return highlights[:20]


def _is_stealth_access_suspected(normalized_payload):
    arp_section = normalized_payload.get("arp", {})
    router_section = normalized_payload.get("router", {})
    devices_section = normalized_payload.get("devices", {})
    network_section = normalized_payload.get("network", {})

    arp_security = arp_section.get("security", {}) if isinstance(arp_section, dict) else {}
    router_security = router_section.get("security", {}) if isinstance(router_section, dict) else {}
    devices_security = devices_section.get("security", {}) if isinstance(devices_section, dict) else {}
    network_security = network_section.get("security", {}) if isinstance(network_section, dict) else {}

    suspicious_flags = [
        arp_security.get("arp_spoofing_detected", False),
        arp_security.get("arp_cache_poisoning_detected", False),
        router_security.get("arp_spoofing_detected", False),
        router_security.get("dns_tunneling_detected", False),
        devices_security.get("unknown_devices_detected", False),
        devices_security.get("duplicate_mac_usage_detected", False),
        network_security.get("ip_reputation_anomalies_detected", False),
        network_security.get("network_scan_patterns_detected", False),
    ]
    return any(suspicious_flags)


def _infer_vulnerability(threat_highlights):
    if not threat_highlights:
        return "No specific vulnerability inferred."
    return "Potential exposure inferred from: " + ", ".join(threat_highlights[:5])


def _recommend_solution(threat_highlights):
    if not threat_highlights:
        return "Continue monitoring and validate telemetry health."
    return (
        "Investigate the highlighted threat indicators, isolate suspicious hosts if needed, "
        "and review router, ARP, WiFi, and endpoint telemetry for containment actions."
    )


def detect_anomalies():
    rows = _fetch_network_monitor_rows()
    private_key = _load_private_key()
    decryptor = Decryptor(private_key)
    model, tokenizer = _load_model()

    results = []
    for row in rows:
        if len(row["encrypted_key"]) == 256 and len(row["encrypted_data"]) == 256 and len(row["signature"]) == 256:
            payload = _decrypt_row(row, decryptor)
            normalized_payload = normalize_edge_agent_payload(payload)
            feature_frame = build_feature_frame(normalized_payload)
            normalized_payload_preview = _build_normalized_payload_preview(normalized_payload)
            dataset = Data(feature_frame, tokenizer=tokenizer)
            input_ids, attention_mask, _ = dataset[0]
            with torch.no_grad():
                import traceback

                try:
                    class_index, probabilities = model.predict(
                        input_ids.unsqueeze(0),
                        attention_mask.unsqueeze(0),
                    )
                except Exception as e:
                    print("--- MODEL CRASHED HERE ---")
                    traceback.print_exc()

            payload_status = _build_payload_status(payload)
            resilience_assessment = _build_resilience_assessment(payload_status, normalized_payload)
            alerting_record = _build_alerting_record(
                result_payload_status=payload_status,
                normalized_payload=normalized_payload,
                class_index=class_index,
                probabilities=probabilities,
            )

            results.append(
              {
                "payload_status": payload_status,
                "predicted_class_label": _get_class_label(class_index),
                "predicted_class_index": class_index,
                "probabilities": probabilities,
                "resilience_assessment": resilience_assessment,
                "normalized_payload_preview": normalized_payload_preview,
                "alerting_record": alerting_record,
                "alerting_text": _build_alerting_text(alerting_record),
              }
            )

    return results


def DetectAnomaly():
    return detect_anomalies()
