import os
from pathlib import Path

from dotenv import load_dotenv


ENV_FILE = Path(__file__).resolve().with_name(".env")


load_dotenv(ENV_FILE)


def _resolve_app_path(configured_path):
    path = Path(configured_path)
    if path.is_absolute():
        return path
    return ENV_FILE.resolve().parent / path


def get_edge_agent_id():
    return os.getenv("EDGE_AGENT_ID", "edge-agent-01")


def get_edge_agent_allowed_role():
    return os.getenv("EDGE_AGENT_ALLOWED_ROLE", "network_monitor")


def get_network_monitor_public_signing_key_pem():
    public_key_path = os.getenv("NETWORK_MONITOR_PUBLIC_SIGNING_KEY_PATH")
    if public_key_path:
        return _resolve_app_path(public_key_path).read_text(encoding="utf-8")

    return os.getenv("NETWORK_MONITOR_PUBLIC_SIGNING_KEY_PEM")
