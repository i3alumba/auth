"""JWT-only management and narrowly scoped PAT admission."""

import math
import hashlib
import re
import secrets
import unicodedata
from datetime import datetime, time, timedelta, timezone
from uuid import UUID

from django.db import DatabaseError, transaction
from django.db.models.functions import Now
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    NotFound,
    PermissionDenied,
    ValidationError,
)
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from sso.access import services_for
from user_admin.authentication import (
    EpochJWTAuthentication,
    check_epoch,
    credential_lock,
    current_epoch,
    fresh_active_user,
)

from user_admin.models import AdministrationLock

from .models import Token


def database_time():
    # The existing lock row exists even before the first credential is issued.
    # Now uses statement_timestamp on PostgreSQL, after both locks are held.
    return (
        AdministrationLock.objects.annotate(clock=Now())
        .values_list("clock", flat=True)
        .get(pk=1)
    )


def utc(value):
    return value.astimezone(timezone.utc)


def usage(token, now):
    day = utc(now).date()
    count = token.requests if token.usage_date == day else 0
    reset = datetime.combine(day + timedelta(days=1), time(), timezone.utc)
    return {
        "date": day.isoformat(),
        "requests": count,
        "remaining": (
            None
            if token.daily_request_quota is None
            else max(0, token.daily_request_quota - count)
        ),
        "resets_at": reset.isoformat().replace("+00:00", "Z"),
    }


def metadata(token, now):
    return {
        **{
            key: getattr(token, key)
            for key in (
                "name",
                "created_at",
                "expires_at",
                "revoked_at",
                "daily_request_quota",
            )
        },
        "id": str(token.pk),
        "usage": usage(token, now),
    }


def grant(user):
    if not services_for(user)["vllm"]["enabled"]:
        raise PermissionDenied("vllm grant required")


class SafeView(APIView):
    def dispatch(self, request, *args, **kwargs):
        try:
            response = super().dispatch(request, *args, **kwargs)
        except DatabaseError:
            error = APIException("Credential service unavailable")
            error.status_code = 503
            response = self.finalize_response(
                self.request, self.handle_exception(error), *args, **kwargs
            )
        response["Cache-Control"] = "no-store"
        return response

    def body(self, allowed):
        if (
            int(self.request.META.get("CONTENT_LENGTH") or 0) > 4096
            or len(self.request.body) > 4096
        ):
            raise ValidationError("Body exceeds 4096 bytes")
        value = self.request.data
        if type(value) is not dict or set(value) != set(allowed):
            raise ValidationError("Invalid fields")
        return value


class Management(SafeView):
    authentication_classes = [EpochJWTAuthentication]
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        if len(request.META.get("HTTP_AUTHORIZATION", "")) > 512:
            raise AuthenticationFailed("Invalid credentials")
        return super().initial(request, *args, **kwargs)

    def get(self, request):
        with transaction.atomic():
            credential_lock()
            owner = check_epoch(request.auth)
            raw = request.query_params.get("limit", "50")
            if not re.fullmatch(r"[0-9]{1,2}", raw) or not 1 <= int(raw) <= 50:
                raise ValidationError("Invalid limit")
            rows = Token.objects.filter(owner=owner).order_by("id")
            cursor = request.query_params.get("cursor")
            if cursor:
                try:
                    rows = rows.filter(id__gt=UUID(cursor))
                except ValueError:
                    raise ValidationError("Invalid cursor") from None
            rows = list(rows[: int(raw) + 1])
            now = database_time()
            return Response(
                {
                    "items": [metadata(row, now) for row in rows[: int(raw)]],
                    "next_cursor": (
                        str(rows[int(raw) - 1].pk) if len(rows) > int(raw) else None
                    ),
                }
            )

    def post(self, request):
        data = self.body(("name", "duration_days", "daily_request_quota"))
        name, days, quota = (
            data["name"],
            data["duration_days"],
            data["daily_request_quota"],
        )
        if type(name) is not str or any(
            unicodedata.category(c).startswith("C") for c in name
        ):
            raise ValidationError("Invalid name")
        name = name.strip()
        if not 1 <= len(name) <= 80:
            raise ValidationError("Invalid name")
        if days is not None and (type(days) is not int or not 1 <= days <= 365):
            raise ValidationError("Invalid duration_days")
        if quota is not None and (
            type(quota) is not int or not 1 <= quota <= 2147483647
        ):
            raise ValidationError("Invalid daily_request_quota")
        with transaction.atomic():
            credential_lock()
            owner = check_epoch(request.auth)
            grant(owner)
            now = database_time()
            secret = "vllm_" + secrets.token_urlsafe(32)
            token = Token.objects.create(
                owner=owner,
                digest=hashlib.sha256(secret.encode()).hexdigest(),
                name=name,
                created_at=now,
                expires_at=now + timedelta(days=days) if days is not None else None,
                issued_credential_epoch=current_epoch(owner.pk),
                daily_request_quota=quota,
                usage_date=utc(now).date(),
            )
            return Response({"token": secret, "item": metadata(token, now)}, status=201)


class Revoke(Management):
    http_method_names = ["delete", "options"]

    def delete(self, request, token_id):
        with transaction.atomic():
            credential_lock()
            owner = check_epoch(request.auth)
            token = (
                Token.objects.select_for_update()
                .filter(pk=token_id, owner=owner)
                .first()
            )
            if token is None:
                raise NotFound()
            if token.revoked_at is None:
                token.revoked_at = database_time()
                token.save(update_fields=["revoked_at"])
            return Response(status=204)


class PAT(SafeView):
    authentication_classes = []
    permission_classes = []
    admit = False

    def post(self, request):
        data = self.body(("operation",) if self.admit else ())
        if self.admit and (
            type(data["operation"]) is not str
            or data["operation"] not in ("chat", "embeddings", "tokenize")
        ):
            raise ValidationError("Invalid operation")
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if len(header) > 512 or not re.fullmatch(
            r"Bearer vllm_[A-Za-z0-9_-]{43}", header
        ):
            return Response({"detail": "Invalid credentials"}, status=401)
        digest = hashlib.sha256(header[7:].encode()).hexdigest()
        with transaction.atomic():
            credential_lock()
            token = Token.objects.select_for_update().filter(digest=digest).first()
            now = database_time()
            if (
                token is None
                or token.revoked_at is not None
                or (token.expires_at is not None and token.expires_at <= now)
            ):
                return Response({"detail": "Invalid credentials"}, status=401)
            try:
                owner = fresh_active_user(token.owner_id)
                if current_epoch(owner.pk) != token.issued_credential_epoch:
                    raise AuthenticationFailed()
            except AuthenticationFailed:
                return Response({"detail": "Invalid credentials"}, status=401)
            grant(owner)
            result = {
                "owner_id": owner.pk,
                "token_id": str(token.pk),
                "expires_at": (
                    token.expires_at.isoformat().replace("+00:00", "Z")
                    if token.expires_at is not None
                    else None
                ),
            }
            if self.admit:
                state = usage(token, now)
                if state["remaining"] == 0:
                    reset = datetime.combine(
                        utc(now).date() + timedelta(days=1), time(), timezone.utc
                    )
                    return Response(
                        {"code": "daily_quota_exceeded"},
                        status=429,
                        headers={
                            "Retry-After": str(
                                max(1, math.ceil((reset - now).total_seconds()))
                            )
                        },
                    )
                if token.usage_date != utc(now).date():
                    token.usage_date, token.requests = utc(now).date(), 0
                token.requests += 1
                token.save(update_fields=["usage_date", "requests"])
                result["usage"] = usage(token, now)
            return Response(result)


class Admit(PAT):
    admit = True
