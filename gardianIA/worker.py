import re
import threading
import time

from django.core.cache import cache
from django.test import Client
from django.utils import timezone


WORKER_RUNNING_KEY = "network_guardian:worker:running"
WORKER_STATUS_KEY = "network_guardian:worker:status"
WORKER_PHONE_KEY = "network_guardian:worker:whatsapp_phone"
WORKER_USER_KEY = "network_guardian:worker:user_id"
WORKER_HEARTBEAT_KEY = "network_guardian:worker:heartbeat"
WORKER_STOP_REQUESTED_KEY = "network_guardian:worker:stop_requested"
PHONE_PATTERN = re.compile(r"^\+?[1-9]\d{7,14}$")

_thread_lock = threading.Lock()
_worker_thread = None
_watchdog_thread = None

def INTERVAL_SECONDS(DEFAULT_INTERVAL_SECONDS = 300):
    return DEFAULT_INTERVAL_SECONDS


class NetworkGuardianWorkerError(ValueError):
    pass


def normalize_whatsapp_number(raw_phone):
    phone = (raw_phone or "").strip()
    phone = re.sub(r"[\s().-]+", "", phone)
    if phone.startswith("00"):
        phone = "+" + phone[2:]

    if not PHONE_PATTERN.fullmatch(phone):
        raise NetworkGuardianWorkerError(
            "Enter a valid WhatsApp number with country code, for example +212600000000."
        )

    return phone


def get_network_guardian_status():
    status_payload = cache.get(WORKER_STATUS_KEY, {})
    return {
        "running": bool(cache.get(WORKER_RUNNING_KEY, False)),
        "whatsapp_phone": cache.get(WORKER_PHONE_KEY, ""),
        "status": status_payload.get("status", "idle"),
        "started_at": status_payload.get("started_at"),
        "last_cycle_at": status_payload.get("last_cycle_at"),
        "last_success_at": status_payload.get("last_success_at"),
        "last_error": status_payload.get("last_error", ""),
        "cycle_count": status_payload.get("cycle_count", 0),
    }


def start_network_guardian(raw_phone, interval_seconds=INTERVAL_SECONDS(), active_user_id=None):
    global _worker_thread, _watchdog_thread

    whatsapp_phone = normalize_whatsapp_number(raw_phone)
    interval_seconds = max(int(interval_seconds), 60)

    with _thread_lock:
        if cache.get(WORKER_RUNNING_KEY, False) and _worker_thread and _worker_thread.is_alive():
            return {"started": False, **get_network_guardian_status()}

        cache.set(WORKER_RUNNING_KEY, True, timeout=None)
        cache.delete(WORKER_STOP_REQUESTED_KEY)
        cache.set(WORKER_PHONE_KEY, whatsapp_phone, timeout=None)
        if active_user_id is not None:
            cache.set(WORKER_USER_KEY, active_user_id, timeout=None)
        cache.set(
            WORKER_STATUS_KEY,
            {
                "status": "starting",
                "started_at": timezone.now().isoformat(),
                "cycle_count": 0,
            },
            timeout=None,
        )

        _worker_thread = threading.Thread(
            target=_network_guardian_loop,
            args=(interval_seconds,),
            name="network-guardian-worker",
            daemon=True,
        )
        _worker_thread.start()

        if _watchdog_thread is None or not _watchdog_thread.is_alive():
            _watchdog_thread = threading.Thread(
                target=_watchdog_loop,
                name="network-guardian-watchdog",
                daemon=True,
            )
            _watchdog_thread.start()

    return {"started": True, **get_network_guardian_status()}


def stop_network_guardian():
    with _thread_lock:
        cache.set(WORKER_RUNNING_KEY, False, timeout=None)
        cache.set(WORKER_STOP_REQUESTED_KEY, True, timeout=None)
        cache.set(
            WORKER_STATUS_KEY,
            {
                **cache.get(WORKER_STATUS_KEY, {}),
                "status": "stopped",
                "last_error": "",
            },
            timeout=None,
        )

    return {"stopped": True, **get_network_guardian_status()}


def _network_guardian_loop(interval_seconds):
    while cache.get(WORKER_RUNNING_KEY, False):
        cache.set(WORKER_HEARTBEAT_KEY, timezone.now().isoformat(), timeout=None)
        _run_guardian_cycle()
        _sleep_until_next_cycle(interval_seconds)


def _watchdog_loop():
    while True:
        time.sleep(30)
        if not cache.get(WORKER_RUNNING_KEY, False):
            continue

        if cache.get(WORKER_STOP_REQUESTED_KEY, False):
            continue

        last_heartbeat = cache.get(WORKER_HEARTBEAT_KEY)
        if not last_heartbeat:
            _restart_worker_from_cache()
            continue

        try:
            last_seen = timezone.datetime.fromisoformat(last_heartbeat)
        except (TypeError, ValueError):
            _restart_worker_from_cache()
            continue

        if (timezone.now() - last_seen).total_seconds() > 90:
            _restart_worker_from_cache()


def _restart_worker_from_cache():
    whatsapp_phone = cache.get(WORKER_PHONE_KEY, "")
    user_id = cache.get(WORKER_USER_KEY)
    if whatsapp_phone:
        start_network_guardian(whatsapp_phone, active_user_id=user_id)


def _sleep_until_next_cycle(interval_seconds):
    slept = 0
    while slept < interval_seconds and cache.get(WORKER_RUNNING_KEY, False):
        time.sleep(min(5, interval_seconds - slept))
        slept += 5


def _run_guardian_cycle():
    status_payload = cache.get(WORKER_STATUS_KEY, {})
    cycle_count = int(status_payload.get("cycle_count", 0)) + 1
    cache.set(
        WORKER_STATUS_KEY,
        {
            **status_payload,
            "status": "running",
            "cycle_count": cycle_count,
            "last_cycle_at": timezone.now().isoformat(),
            "last_error": "",
        },
        timeout=None,
    )

    try:
        _call_pipeline_endpoint("post", "/network-monitor/collect_encrypted/")
        _call_pipeline_endpoint("get", "/anomaly-detector/detect/")
    except Exception as exc:
        cache.set(
            WORKER_STATUS_KEY,
            {
                **cache.get(WORKER_STATUS_KEY, {}),
                "status": "error",
                "last_error": str(exc),
            },
            timeout=None,
        )
        return

    cache.set(
        WORKER_STATUS_KEY,
        {
            **cache.get(WORKER_STATUS_KEY, {}),
            "status": "running",
            "last_success_at": timezone.now().isoformat(),
            "last_error": "",
        },
        timeout=None,
    )


def _call_pipeline_endpoint(method, path):
    client = Client(HTTP_HOST="127.0.0.1")
    if method == "post":
        response = client.post(path)
    elif method == "get":
        response = client.get(path)
    else:
        raise NetworkGuardianWorkerError("Unsupported worker method.")

    if response.status_code >= 400:
        response_text = response.content.decode("utf-8", errors="ignore")
        raise NetworkGuardianWorkerError(
            f"{path} returned HTTP {response.status_code}: {response_text[:500]}"
        )

    return response
