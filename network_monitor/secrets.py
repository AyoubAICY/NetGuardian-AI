import os
from pathlib import Path

from dotenv import load_dotenv


ENV_FILE = Path(__file__).resolve().with_name(".env")


def _load_env_file():
    if ENV_FILE.exists() and not os.access(ENV_FILE, os.R_OK):
        raise PermissionError(f"Network monitor .env is not readable: {ENV_FILE}")
    load_dotenv(ENV_FILE)


_load_env_file()


def get_anomaly_public_signing_key_pem():
    public_key_path = os.getenv("ANOMALY_DETECTOR_PUBLIC_SIGNING_KEY_PATH")
    if public_key_path:
        key_file = Path(public_key_path)
        if not key_file.is_absolute():
            key_file = ENV_FILE.resolve().parent / public_key_path
        return key_file.read_text(encoding="utf-8")

    return os.getenv("ANOMALY_DETECTOR_PUBLIC_SIGNING_KEY_PEM")


def get_edge_agent_encrypt_url():
    return os.getenv("EDGE_AGENT_ENCRYPT_URL", "http://127.0.0.1:8000/edge-agent/encrypt/")


def get_network_monitor_role():
    return os.getenv("NETWORK_MONITOR_ROLE", "network_monitor")


def get_network_monitor_signing_private_key_path():
    private_key_path = os.getenv("NETWORK_MONITOR_SIGNING_PRIVATE_KEY_PATH")
    if not private_key_path:
        return None

    key_file = Path(private_key_path)
    if key_file.is_absolute():
        return key_file
    return ENV_FILE.resolve().parent / private_key_path


def get_network_monitor_public_key_pem():
    public_key_path = os.getenv("NETWORK_MONITOR_PUBLIC_KEY_PATH")
    if public_key_path:
        key_file = Path(public_key_path)
        if not key_file.is_absolute():
            key_file = ENV_FILE.resolve().parent / public_key_path
        return key_file.read_text(encoding="utf-8")

    return os.getenv("NETWORK_MONITOR_PUBLIC_KEY_PEM")
