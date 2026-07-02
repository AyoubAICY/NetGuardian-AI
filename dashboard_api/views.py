from django.core.cache import cache
from django.shortcuts import render
from django.views import View
from .models import UserProfile
from gardianIA.worker import (
    NetworkGuardianWorkerError,
    get_network_guardian_status,
    start_network_guardian,
    stop_network_guardian,
)


class NetworkGuardianDashboardView(View):
    template_name = "dashboard_api/network_guardian.html"
    rate_limit_window_seconds = 60
    rate_limit_max_requests = 5

    def _get_client_ip(self, request):
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR", "unknown")

    def _is_rate_limited(self, request):
        cache_key = f"dashboard:start:{self._get_client_ip(request)}"
        current_count = cache.get(cache_key, 0)
        if current_count >= self.rate_limit_max_requests:
            return True
        cache.set(cache_key, current_count + 1, timeout=self.rate_limit_window_seconds)
        return False

    def _render(self, request, message="", error="", phone_value=""):
        return render(
            request,
            self.template_name,
            {
                "message": message,
                "error": error,
                "phone_value": phone_value,
                "guardian": get_network_guardian_status(),
            },
        )

    def get(self, request):
        return self._render(request)

    def _send_stop_notice(self, user):
        if not user:
            return

        phone = getattr(user, "raw_phone", None)
        token = getattr(user, "token", None)
        if not phone or not token:
            return

        try:
            from pywa import WhatsApp

            wa = WhatsApp(phone_number_id=phone, token=token)
            wa.send_message(
                to=phone,
                text="NetworkGuardian stopped. Start it again whenever you want to resume monitoring.",
            )
        except Exception:
            pass

    def post(self, request):
        action = request.POST.get("action", "start").strip().lower()
        phone_value = request.POST.get("whatsapp_phone", "").strip()
        token_value = request.POST.get("token", "").strip()
        if action != "stop" and self._is_rate_limited(request):
            return self._render(
                request,
                error="Too many start attempts. Please wait a minute and try again.",
                phone_value=phone_value,
            )

        try:
            if action == "stop":
                stop_result = stop_network_guardian()
                user_id = cache.get("network_guardian:worker:user_id")
                user = None
                if user_id is not None:
                    try:
                        user = UserProfile.objects.get(pk=user_id)
                    except UserProfile.DoesNotExist:
                        user = None
                self._send_stop_notice(user)
                return self._render(
                    request,
                    message="System stopped. Start it again whenever you want.",
                    phone_value=phone_value,
                )

            user = None
            if phone_value and token_value:
                user = UserProfile.get_by_raw_phone(phone_value)
                if user is None:
                    user = UserProfile.create_secure(raw_phone=phone_value, token=token_value)
                else:
                    user.update_token(token_value)

            start_result = start_network_guardian(
                phone_value,
                active_user_id=user.id if user is not None else None,
            )

            if user is not None:
                cache.set("network_guardian:worker:user_id", user.id, timeout=None)
        except NetworkGuardianWorkerError as exc:
            return self._render(request, error=str(exc), phone_value=phone_value)

        if start_result["started"]:
            message = "NetworkGuardian is running automatically."
        else:
            message = "NetworkGuardian is already running."

        return self._render(request, message=message, phone_value=phone_value)
