import os
from pathlib import Path

from dotenv import load_dotenv


ENV_FILE = Path(__file__).resolve().with_name(".env")


def _load_env_file():
    if ENV_FILE.exists() and not os.access(ENV_FILE, os.R_OK):
        raise PermissionError(f"Decision engine .env is not readable: {ENV_FILE}")
    load_dotenv(ENV_FILE)


_load_env_file()


def get_decision_engine_allowed_role():
    return os.getenv("DECISION_ENGINE_ALLOWED_ROLE", "alerting")


def get_decision_engine_transport_key():
    return os.getenv("DECISION_ENGINE_TRANSPORT_KEY")


def get_decision_snapshot_encryption_key():
    return os.getenv("DECISION_SNAPSHOT_ENCRYPTION_KEY")


def get_alerting_public_signing_key_pem():
    public_key_path = os.getenv("ALERTING_PUBLIC_SIGNING_KEY_PATH")
    if public_key_path:
        key_file = Path(public_key_path)
        if not key_file.is_absolute():
            key_file = ENV_FILE.resolve().parent / public_key_path
        return key_file.read_text(encoding="utf-8")

    return os.getenv("ALERTING_PUBLIC_SIGNING_KEY_PEM")
