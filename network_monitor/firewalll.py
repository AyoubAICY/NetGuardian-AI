from contextlib import contextmanager
from contextvars import ContextVar


class NetworkMonitorAccessDenied(PermissionError):
    pass


_access_context = ContextVar(
    "network_monitor_access_context",
    default={"app_label": None, "operation": None},
)


class NetworkMonitorAccessPolicy:
    APP_NETWORK_MONITOR = "network_monitor"
    APP_ANOMALY_DETECTOR = "anomaly_detector"

    OPERATION_READ = "read"
    OPERATION_WRITE = "write"
    OPERATION_DELETE = "delete"

    _rules = {
        APP_NETWORK_MONITOR: {OPERATION_READ, OPERATION_WRITE, OPERATION_DELETE},
        APP_ANOMALY_DETECTOR: {OPERATION_READ},
    }

    @classmethod
    def is_allowed(cls, app_label, operation):
        return operation in cls._rules.get(app_label, set())

    @classmethod
    def ensure_allowed(cls, app_label, operation):
        if not cls.is_allowed(app_label, operation):
            raise NetworkMonitorAccessDenied(
                f"Access denied for app '{app_label}' with operation '{operation}'."
            )

    @classmethod
    def current_context(cls):
        return _access_context.get()

    @classmethod
    def ensure_current_access(cls, operation):
        context = cls.current_context()
        app_label = context.get("app_label")
        cls.ensure_allowed(app_label, operation)
        return app_label


@contextmanager
def authorize_network_monitor_access(app_label, operation):
    NetworkMonitorAccessPolicy.ensure_allowed(app_label, operation)
    token = _access_context.set({"app_label": app_label, "operation": operation})
    try:
        yield
    finally:
        _access_context.reset(token)
