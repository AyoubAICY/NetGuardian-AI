import json

from cryptography.fernet import Fernet, InvalidToken
from django.apps import apps
from django.core.cache import cache

from .models import Snapshot
from .secrets import get_decision_snapshot_encryption_key
from gardianIA.worker import start_network_guardian

def decrypt_snapshot_value(encrypted_value):
    encryption_key = get_decision_snapshot_encryption_key()
    if not encryption_key:
        raise ValueError("Decision snapshot encryption key is not configured.")

    try:
        plaintext = Fernet(encryption_key.encode("utf-8")).decrypt(
            encrypted_value.encode("utf-8")
        )
    except InvalidToken as exc:
        raise ValueError("Snapshot value could not be decrypted.") from exc

    return json.loads(plaintext.decode("utf-8"))


def _get_active_whatsapp_user():
    UserProfile = apps.get_model("dashboard_api", "UserProfile")
    user_id = cache.get("network_guardian:worker:user_id")
    if user_id is not None:
        try:
            return UserProfile.objects.get(pk=user_id)
        except UserProfile.DoesNotExist:
            pass
    return UserProfile.objects.order_by("-created_at").first()


def make_decision(incidence):
    risk_score = float(incidence.get("risk_score", 0.0))
    user = _get_active_whatsapp_user()

    if risk_score >= 0.6 and user and user.raw_phone and user.token:
        try:
            from pywa import WhatsApp

            wa = WhatsApp(
                phone_number_id=user.raw_phone,
                token=user.token,
            )
            wa.send_message(
                to=user.raw_phone,
                text=(
                    f"Hello, the system has detected a risk of {risk_score:.1f}. "
                    f"Read the explanation: {incidence.get('explanation', 'No explanation provided.')}"
                ),
            )
        except Exception:
            pass

    if risk_score >= 0.4 and user and user.raw_phone:
        start_network_guardian(user.raw_phone, interval_seconds=900)


def iter_decrypted_snapshots():
    for snapshot in Snapshot.objects.all():
        incidence = {
            "incidence_id": snapshot.incidence_id,
            "risk_score": decrypt_snapshot_value(snapshot.risk_score),
            "explanation": decrypt_snapshot_value(snapshot.explanation),
            "status": snapshot.status,
            "created_at": snapshot.created_at,
        }
        if incidence["risk_score"] is not None:
            make_decision(incidence)
