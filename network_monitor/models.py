import uuid

from django.db import models

from .firewalll import NetworkMonitorAccessPolicy, authorize_network_monitor_access


class ProtectedNetworkDataQuerySet(models.QuerySet):
    def _assert_read_access(self):
        NetworkMonitorAccessPolicy.ensure_current_access(
            NetworkMonitorAccessPolicy.OPERATION_READ
        )

    def __iter__(self):
        self._assert_read_access()
        return super().__iter__()

    def count(self):
        self._assert_read_access()
        return super().count()

    def exists(self):
        self._assert_read_access()
        return super().exists()

    def first(self):
        self._assert_read_access()
        return super().first()

    def last(self):
        self._assert_read_access()
        return super().last()

    def get(self, *args, **kwargs):
        self._assert_read_access()
        return super().get(*args, **kwargs)

    def delete(self):
        NetworkMonitorAccessPolicy.ensure_current_access(
            NetworkMonitorAccessPolicy.OPERATION_DELETE
        )
        return super().delete()

    def update(self, **kwargs):
        NetworkMonitorAccessPolicy.ensure_current_access(
            NetworkMonitorAccessPolicy.OPERATION_WRITE
        )
        return super().update(**kwargs)


class ProtectedNetworkDataManager(models.Manager):
    def get_queryset(self):
        return ProtectedNetworkDataQuerySet(self.model, using=self._db)

    def for_anomaly_detector(self):
        with authorize_network_monitor_access(
            NetworkMonitorAccessPolicy.APP_ANOMALY_DETECTOR,
            NetworkMonitorAccessPolicy.OPERATION_READ,
        ):
            return list(self.get_queryset().all())

    def store_from_network_monitor(self, *, encrypted_data, signature, encrypted_key):
        with authorize_network_monitor_access(
            NetworkMonitorAccessPolicy.APP_NETWORK_MONITOR,
            NetworkMonitorAccessPolicy.OPERATION_WRITE,
        ):
            instance = self.model(
                encrypted_data=encrypted_data,
                signature=signature,
                encrypted_key=encrypted_key,
            )
            instance.save()
            return instance


class NetworkData(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    encrypted_data = models.BinaryField()
    signature = models.BinaryField()
    encrypted_key = models.BinaryField()
    timestamp = models.DateTimeField(auto_now_add=True)

    objects = ProtectedNetworkDataManager()

    class Meta:
        default_permissions = ()
        ordering = ["-timestamp"]

    def save(self, *args, **kwargs):
        NetworkMonitorAccessPolicy.ensure_current_access(
            NetworkMonitorAccessPolicy.OPERATION_WRITE
        )
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        NetworkMonitorAccessPolicy.ensure_current_access(
            NetworkMonitorAccessPolicy.OPERATION_DELETE
        )
        return super().delete(*args, **kwargs)

    def __str__(self):
        return f"NetworkData {self.id} at {self.timestamp}"
