"""Functional contract tests using synthetic, locally generated credentials."""

import hashlib
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import DatabaseError
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken
from user_admin.models import UserControl

from .models import Token


@override_settings(USER_ADMIN_VLLM_GRANTS_READY=True)
class TokenTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user("token-owner")
        self.control = UserControl.objects.create(
            user=self.owner, service_preferences={"vllm": True}
        )
        self.client = APIClient()
        self.jwt = str(RefreshToken.for_user(self.owner).access_token)
        self.manage()

    def manage(self):
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + self.jwt)

    def issue(self, quota=2, days=1):
        self.manage()
        response = self.client.post(
            "/api/vllm/tokens/",
            {"name": "synthetic", "duration_days": days, "daily_request_quota": quota},
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response["Cache-Control"], "no-store")
        secret = response.data["token"]
        self.assertRegex(secret, r"^vllm_[A-Za-z0-9_-]{43}$")
        token = Token.objects.get(pk=response.data["item"]["id"])
        self.assertEqual(token.digest, hashlib.sha256(secret.encode()).hexdigest())
        self.assertNotIn(secret, repr(response.data["item"]))
        self.assertNotIn(token.digest, repr(response.data))
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + secret)
        return token, secret

    def call(self, operation="chat"):
        return self.client.post(
            "/api/vllm/token/admit/", {"operation": operation}, format="json"
        )

    def test_perpetual_unlimited_survives_time_but_remains_revocable(self):
        token, secret = self.issue(quota=None, days=None)
        self.assertIsNone(token.expires_at)
        future = timezone.now() + timedelta(days=36500)
        with patch("vllm_tokens.views.database_time", return_value=future):
            for operation in ("chat", "embeddings", "tokenize"):
                result = self.call(operation)
                self.assertEqual(result.status_code, 200)
                self.assertIsNone(result.data["expires_at"])
                self.assertIsNone(result.data["usage"]["remaining"])
        self.manage()
        item = self.client.get("/api/vllm/tokens/").data["items"][0]
        self.assertIsNone(item["expires_at"])
        self.assertEqual(
            self.client.delete(f"/api/vllm/tokens/{token.pk}/").status_code, 204
        )
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + secret)
        self.assertEqual(self.call().status_code, 401)

    def test_perpetual_still_enforces_quota_epoch_grant_and_activity(self):
        token, _ = self.issue(quota=1, days=None)
        self.assertEqual(self.call().status_code, 200)
        self.assertEqual(self.call().status_code, 429)
        token, _ = self.issue(days=None)
        Token.objects.filter(pk=token.pk).update(issued_credential_epoch=9)
        self.assertEqual(self.call().status_code, 401)
        self.issue(days=None)
        self.control.service_preferences = {"vllm": False}
        self.control.save()
        self.assertEqual(self.call().status_code, 403)
        self.control.service_preferences = {"vllm": True}
        self.control.save()
        self.owner.is_active = False
        self.owner.save()
        self.assertEqual(self.call().status_code, 401)

    def test_duration_must_be_explicit_even_when_nullable(self):
        self.manage()
        response = self.client.post(
            "/api/vllm/tokens/",
            {"name": "synthetic", "daily_request_quota": None},
            format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_quota_shared_operations_and_validate_unmetered(self):
        token, secret = self.issue()
        for _ in range(3):
            result = self.client.post("/api/vllm/token/validate/", {}, format="json")
            self.assertEqual(result.status_code, 200)
            self.assertEqual(set(result.data), {"owner_id", "token_id", "expires_at"})
        self.assertEqual(self.call("chat").data["usage"]["remaining"], 1)
        self.assertEqual(self.call("embeddings").data["usage"]["remaining"], 0)
        result = self.call("tokenize")
        self.assertEqual(result.status_code, 429)
        self.assertEqual(result.data["code"], "daily_quota_exceeded")
        self.assertGreater(int(result["Retry-After"]), 0)
        token.refresh_from_db()
        self.assertEqual(token.requests, 2)

    def test_utc_reset_unlimited_and_no_refunds(self):
        token, _ = self.issue(None)
        now = timezone.now().replace(hour=0, minute=0, second=1)
        Token.objects.filter(pk=token.pk).update(
            usage_date=now.date() - timedelta(days=1), requests=100
        )
        with patch("vllm_tokens.views.database_time", return_value=now):
            result = self.call()
        self.assertEqual(result.data["usage"]["requests"], 1)
        self.assertIsNone(result.data["usage"]["remaining"])
        self.assertEqual(result.data["usage"]["date"], now.date().isoformat())

    def test_invalid_revoke_epoch_expiry_and_inactive(self):
        for field, value in [
            ("revoked_at", timezone.now()),
            ("expires_at", timezone.now() - timedelta(seconds=1)),
            ("issued_credential_epoch", 9),
        ]:
            token, _ = self.issue()
            Token.objects.filter(pk=token.pk).update(**{field: value})
            self.assertEqual(self.call().status_code, 401)
        token, _ = self.issue()
        self.owner.is_active = False
        self.owner.save()
        self.assertEqual(self.call().status_code, 401)

    def test_grant_loss_and_owner_isolation(self):
        token, secret = self.issue()
        self.control.service_preferences = {"vllm": False}
        self.control.save()
        self.assertEqual(self.call().status_code, 403)
        self.manage()
        self.assertEqual(self.client.get("/api/vllm/tokens/").status_code, 200)
        other = get_user_model().objects.create_user("other")
        self.client.credentials(
            HTTP_AUTHORIZATION="Bearer "
            + str(RefreshToken.for_user(other).access_token)
        )
        self.assertEqual(
            self.client.delete(f"/api/vllm/tokens/{token.pk}/").status_code, 404
        )
        self.assertEqual(self.client.get("/api/vllm/tokens/").data["items"], [])
        self.manage()
        self.assertEqual(
            self.client.delete(f"/api/vllm/tokens/{token.pk}/").status_code, 204
        )
        self.assertEqual(
            self.client.post(
                "/api/vllm/tokens/",
                {"name": "x", "duration_days": 1, "daily_request_quota": None},
                format="json",
            ).status_code,
            403,
        )

    def test_management_rechecks_original_epoch_and_pat_has_no_management(self):
        _, secret = self.issue()
        self.assertEqual(self.client.get("/api/vllm/tokens/").status_code, 401)
        self.manage()
        self.control.auth_epoch = 1
        self.control.save()
        self.assertEqual(self.client.get("/api/vllm/tokens/").status_code, 401)

    def test_strict_inputs(self):
        base = {"name": "ok", "duration_days": 1, "daily_request_quota": None}
        for field, values in [
            ("name", ["", "x" * 81, "a\n", True]),
            ("duration_days", [True, "1", 1.1, 0, 366]),
            ("daily_request_quota", [True, "1", 1.1, 0, 2147483648]),
        ]:
            for value in values:
                self.assertEqual(
                    self.client.post(
                        "/api/vllm/tokens/", {**base, field: value}, format="json"
                    ).status_code,
                    400,
                )
        self.assertEqual(
            self.client.post(
                "/api/vllm/tokens/", {**base, "extra": 1}, format="json"
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/api/vllm/tokens/", {**base, "name": "x" * 4096}, format="json"
            ).status_code,
            400,
        )
        for limit in ["0", "51", "1.0", "true"]:
            self.assertEqual(
                self.client.get("/api/vllm/tokens/", {"limit": limit}).status_code, 400
            )
        self.assertEqual(
            self.client.get("/api/vllm/tokens/", {"cursor": "bad"}).status_code, 400
        )

    def test_pagination_and_sanitized_database_errors(self):
        for _ in range(3):
            self.issue()
        self.manage()
        first = self.client.get("/api/vllm/tokens/", {"limit": 2}).data
        second = self.client.get(
            "/api/vllm/tokens/", {"limit": 2, "cursor": first["next_cursor"]}
        ).data
        self.assertEqual(len(first["items"]), 2)
        self.assertEqual(len(second["items"]), 1)
        self.assertIsNone(second["next_cursor"])
        with patch(
            "vllm_tokens.views.credential_lock",
            side_effect=DatabaseError("synthetic-secret"),
        ):
            result = self.client.get("/api/vllm/tokens/")
        self.assertEqual(result.status_code, 503)
        self.assertNotIn("synthetic-secret", str(result.data))
        self.assertEqual(result["Cache-Control"], "no-store")

    def test_pat_never_authorizes_existing_surfaces(self):
        _, secret = self.issue()
        for path in ["/api/user/", "/api/user-admin/users/"]:
            self.assertIn(self.client.get(path).status_code, [401, 403])
        self.assertIn(self.client.get("/admin/").status_code, [302, 401, 403])
        for path, body in [
            ("/api/token/", {}),
            ("/api/token/refresh/", {"refresh": secret}),
            ("/api/token/verify/", {"token": secret}),
        ]:
            self.assertIn(
                self.client.post(path, body, format="json").status_code, [400, 401, 403]
            )

    def test_readiness_malformed_pat_and_strict_operations(self):
        _, secret = self.issue()
        with override_settings(USER_ADMIN_VLLM_GRANTS_READY=False):
            self.assertEqual(self.call().status_code, 403)
            self.assertEqual(
                self.client.post(
                    "/api/vllm/token/validate/", {}, format="json"
                ).status_code,
                403,
            )
        for operation in [True, 1, None, "other", ["chat"]]:
            self.assertEqual(self.call(operation).status_code, 400)
        for body in [{"operation": "chat"}, [], {"extra": 1}]:
            self.assertEqual(
                self.client.post(
                    "/api/vllm/token/validate/", body, format="json"
                ).status_code,
                400,
            )
        for header in [
            "",
            "Bearer vllm_bad",
            "Bearer " + "x" * 513,
            "Bearer " + secret + " extra",
        ]:
            self.client.credentials(HTTP_AUTHORIZATION=header)
            result = self.client.post("/api/vllm/token/validate/", {}, format="json")
            self.assertEqual(result.status_code, 401)
            self.assertEqual(result["Cache-Control"], "no-store")
