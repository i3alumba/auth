"""Narrow registration admission, independent of lifecycle fixture acceptance."""

from dataclasses import replace
from uuid import uuid4, uuid5

from django.contrib.auth import get_user_model
from django.test import TestCase

from .models import Operation, Target, UserChange, UserControl
from .worker_config import (
    InstanceConfig,
    WorkerConfig,
    WorkerError,
    registration_config,
)
from .worker_runtime import registration_operation


class MatrixRegistrationWorkerTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create(username="registration")
        self.change = UserChange.objects.create(
            id=uuid4(),
            actor_id=user.pk,
            user=user,
            action="create",
            fingerprint="a" * 64,
        )
        self.control = UserControl.objects.create(
            user=user,
            creation_receipt=self.change.pk,
            version=1,
            service_preferences={"matrix": True},
        )
        target = Target.objects.create(
            user=user,
            service="matrix",
            instance="primary",
            desired="enabled",
            generation=1,
        )
        self.op = Operation.objects.create(
            target=target,
            actor_id=user.pk,
            base_version=0,
            generation=1,
            action="create",
            idempotency_key=uuid5(self.change.pk, "matrix"),
        )

    def test_only_original_checked_create(self):
        self.assertTrue(registration_operation(self.op))
        for field, value in (
            ("actor_id", 999),
            ("action", "enable"),
            ("idempotency_key", uuid4()),
            ("status", "held"),
            ("error_code", "native_provisioning_deferred"),
        ):
            original = getattr(self.op, field)
            setattr(self.op, field, value)
            self.op.save()
            self.assertFalse(registration_operation(self.op), field)
            setattr(self.op, field, original)
            self.op.save()
        for preferences in ({}, {"matrix": False}, {"matrix": "true"}):
            self.control.service_preferences = preferences
            self.control.save()
            self.assertFalse(registration_operation(self.op))

    def test_later_changes_and_wrong_receipts_excluded(self):
        for field, value in (("version", 2), ("creation_receipt", uuid4())):
            original = getattr(self.control, field)
            setattr(self.control, field, value)
            self.control.save()
            self.assertFalse(registration_operation(self.op))
            setattr(self.control, field, original)
            self.control.save()
        self.change.action = "update"
        self.change.save()
        self.assertFalse(registration_operation(self.op))

    def test_exact_configuration_only(self):
        instance = InstanceConfig(
            "matrix",
            "primary",
            "https://matrix-registration.public-page.svc:8443",
            "matrix-registration-v1",
            (),
            "i3alumba.ru",
            "private-ca.pem",
        )
        config = WorkerConfig("/unused", (instance,))
        registration_config(config)
        for field, value in (
            ("origin", "https://other.invalid"),
            ("instance", "other"),
            ("transport", "cluster_http"),
            ("ca_file", ""),
            ("server_name", "other.invalid"),
        ):
            with self.assertRaises(WorkerError):
                registration_config(
                    replace(config, instances=(replace(instance, **{field: value}),))
                )
        for invalid in (
            replace(config, execution_scope="lifecycle"),
            replace(config, instances=(instance, instance)),
        ):
            with self.assertRaises(WorkerError):
                registration_config(invalid)
