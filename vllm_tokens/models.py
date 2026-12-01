"""Opaque inference credentials; plaintext is never persisted."""

import uuid

from django.conf import settings
from django.db import models


class Token(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    digest = models.CharField(max_length=64, unique=True)
    name = models.CharField(max_length=80)
    created_at = models.DateTimeField()
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True)
    issued_credential_epoch = models.PositiveBigIntegerField()
    daily_request_quota = models.PositiveIntegerField(null=True)
    usage_date = models.DateField()
    requests = models.PositiveBigIntegerField(default=0)
