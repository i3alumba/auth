"""Separate-connection races; run only against the isolated PostgreSQL fixture."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from unittest import skipUnless
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import close_old_connections, connection, transaction
from django.test import TransactionTestCase, override_settings
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken
from user_admin.authentication import credential_lock
from user_admin.models import AdministrationLock, UserControl

from .models import Token


@skipUnless(connection.vendor == "postgresql", "isolated PostgreSQL fixture required")
@override_settings(USER_ADMIN_VLLM_GRANTS_READY=True)
class PostgreSQLTokenTests(TransactionTestCase):
    def setUp(self):
        AdministrationLock.objects.get_or_create(pk=1)
        self.owner = get_user_model().objects.create_user("synthetic-race-owner")
        UserControl.objects.create(user=self.owner, service_preferences={"vllm": True})
        self.jwt = str(RefreshToken.for_user(self.owner).access_token)
        response = self.create()
        self.secret = response.data["token"]
        self.token_id = response.data["item"]["id"]

    @staticmethod
    def worker(function):
        close_old_connections()
        try:
            return function()
        finally:
            close_old_connections()

    def create(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Bearer " + self.jwt)
        return client.post(
            "/api/vllm/tokens/",
            {"name": "race", "duration_days": 1, "daily_request_quota": 1},
            format="json",
        )

    def admit(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Bearer " + self.secret)
        return client.post(
            "/api/vllm/token/admit/", {"operation": "chat"}, format="json"
        )

    def test_last_slot(self):
        barrier = Barrier(2)

        def attempt():
            barrier.wait(timeout=10)
            return self.admit().status_code

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(self.worker, [attempt, attempt]))
        self.assertEqual(sorted(results), [200, 429])
        self.assertEqual(Token.objects.get(pk=self.token_id).requests, 1)

    def test_revoke_linearizes_before_waiting_admission(self):
        started = Event()
        original = credential_lock

        def observed_lock():
            started.set()
            original()

        with ThreadPoolExecutor(1) as pool:
            with transaction.atomic():
                credential_lock()
                with patch(
                    "vllm_tokens.views.credential_lock", side_effect=observed_lock
                ):
                    pending = pool.submit(self.worker, self.admit)
                    self.assertTrue(started.wait(10))
                    client = APIClient()
                    client.credentials(HTTP_AUTHORIZATION="Bearer " + self.jwt)
                    self.assertEqual(
                        client.delete(f"/api/vllm/tokens/{self.token_id}/").status_code,
                        204,
                    )
            self.assertEqual(pending.result(timeout=10).status_code, 401)
        self.assertEqual(Token.objects.get(pk=self.token_id).requests, 0)

    def test_issuance_cannot_upgrade_stale_epoch(self):
        authenticated = Event()
        original = credential_lock

        def observed_lock():
            authenticated.set()
            original()

        with ThreadPoolExecutor(1) as pool:
            with transaction.atomic():
                credential_lock()
                with patch(
                    "vllm_tokens.views.credential_lock", side_effect=observed_lock
                ):
                    pending = pool.submit(self.worker, self.create)
                    self.assertTrue(authenticated.wait(10))
                    UserControl.objects.filter(user=self.owner).update(auth_epoch=1)
            self.assertEqual(pending.result(timeout=10).status_code, 401)
        self.assertEqual(Token.objects.count(), 1)
