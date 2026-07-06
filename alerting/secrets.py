import os
from pathlib import Path

from dotenv import load_dotenv


ENV_FILE = Path(__file__).resolve().with_name(".env")


def _load_env_file():
    if ENV_FILE.exists() and not os.access(ENV_FILE, os.R_OK):
        raise PermissionError(f"Alerting .env is not readable: {ENV_FILE}")
    load_dotenv(ENV_FILE)


_load_env_file()


def get_alerting_allowed_role():
    return os.getenv("ALERTING_ALLOWED_ROLE", "anomaly_detector")


def get_alerting_transport_key():
    return os.getenv("ALERTING_TRANSPORT_KEY")


def get_alerting_role():
    return os.getenv("ALERTING_ROLE", "alerting")


def get_alerting_signing_private_key_path():
    private_key_path = os.getenv("ALERTING_SIGNING_PRIVATE_KEY_PATH")
    if not private_key_path:
        return None

    key_file = Path(private_key_path)
    if key_file.is_absolute():
        return key_file
    return ENV_FILE.resolve().parent / private_key_path


def get_decision_engine_url():
    return os.getenv("DECISION_ENGINE_URL", "http://127.0.0.1:8000/decision-engine/ingest/")


def get_decision_engine_transport_key():
    return os.getenv("DECISION_ENGINE_TRANSPORT_KEY")


def get_anomaly_public_signing_key_pem():
    public_key_path = os.getenv("ANOMALY_DETECTOR_PUBLIC_SIGNING_KEY_PATH")
    if public_key_path:
        key_file = Path(public_key_path)
        if not key_file.is_absolute():
            key_file = ENV_FILE.resolve().parent / public_key_path
        return key_file.read_text(encoding="utf-8")

    return os.getenv("ANOMALY_DETECTOR_PUBLIC_SIGNING_KEY_PEM")
