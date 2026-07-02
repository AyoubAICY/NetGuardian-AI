from django.db import models
from dashboard_api.models import UserProfile

# Create your models here.

class Snapshot(models.Model):
    user = models.ForeignKey(UserProfile, on_delete=models.CASCADE, related_name="snapshots", null=True, blank=True)
    incidence_id = models.CharField(max_length=255)
    risk_score = models.FloatField()
    explanation = models.TextField(blank=True, null=True)
    status = models.CharField(max_length=15)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Snapshot {self.id} - Incidence ID: {self.incidence_id} - Risk Score: {self.risk_score} - Status: {self.status}"