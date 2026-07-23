from django.contrib import admin
from .models import Snapshot
# Register your models here.
admin.site.site_header = "GardianIA Admin"
admin.site.register(Snapshot)