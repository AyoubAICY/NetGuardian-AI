import os
import json
from pathlib import Path

from dotenv import load_dotenv


ENV_FILE = Path(__file__).resolve().with_name(".env")


def _load_env_file():
    if ENV_FILE.exists() and not os.access(ENV_FILE, os.R_OK):
        raise PermissionError(f"Anomaly detector .env is not readable: {ENV_FILE}")
    load_dotenv(ENV_FILE)


_load_env_file()


def get_network_monitor_url():
    return os.getenv("URL", "http://127.0.0.1:8000/network-monitor/get_network_data/")


def get_anomaly_role():
    return os.getenv("ROLE", "anomaly_detector")


def get_anomaly_signing_private_key_path():
    private_key_path = os.getenv("ANOMALY_SIGNING_PRIVATE_KEY_PATH")
    if not private_key_path:
        return None

    path = Path(private_key_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent / private_key_path
    return path


def get_private_key_path():
    private_key_path = os.getenv("PATH_PRIVATE_KEY")
    if not private_key_path:
        return None

    path = Path(private_key_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent / private_key_path
    return path


def get_alerting_url():
    return os.getenv("ALERTING_URL", "http://127.0.0.1:8000/alerting/ingest/")


def get_alerting_transport_key():
    return os.getenv("ALERTING_TRANSPORT_KEY")


def get_anomaly_class_labels():
    raw_labels = os.getenv("ANOMALY_CLASS_LABELS", "")
    if not raw_labels:
        return []

    try:
        parsed = json.loads(raw_labels)
        if isinstance(parsed, list):
            return [str(item) for item in parsed]
    except json.JSONDecodeError:
        pass

    return [label.strip() for label in raw_labels.split(",") if label.strip()]
