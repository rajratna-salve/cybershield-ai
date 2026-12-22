"""
CyberShield AI — Regression Tests for Shared Backend Utilities (Phase 11 L2)
"""

import hashlib
from types import SimpleNamespace

from app.services import alerting, detection
from app.utils import compute_audit_hash, get_client_ip


class TestComputeAuditHash:
    def test_matches_known_sha256_reference_digest(self):
        audit_id = "audit-001"
        operator = "analyst_sam"
        action = "RULE_UPDATED:CS-001"
        target = "Rule:cs-001"
        ts_iso = "2026-12-22T12:00:00+00:00"

        expected = hashlib.sha256(
            f"{audit_id}|{operator}|{action}|{target}|{ts_iso}".encode("utf-8")
        ).hexdigest()

        assert compute_audit_hash(audit_id, operator, action, target, ts_iso) == expected
        assert len(expected) == 64

    def test_is_deterministic(self):
        first = compute_audit_hash("id-1", "op", "ACT", "tgt", "2026-12-22T00:00:00Z")
        second = compute_audit_hash("id-1", "op", "ACT", "tgt", "2026-12-22T00:00:00Z")
        assert first == second

    def test_changes_when_any_field_changes(self):
        base_args = ("id-1", "op", "ACT", "tgt", "2026-12-22T00:00:00Z")
        base_digest = compute_audit_hash(*base_args)

        for idx in range(len(base_args)):
            mutated = list(base_args)
            mutated[idx] = f"{mutated[idx]}-changed"
            assert compute_audit_hash(*mutated) != base_digest

    def test_field_order_changes_digest(self):
        d1 = compute_audit_hash("a", "b", "c", "d", "e")
        d2 = compute_audit_hash("b", "a", "c", "d", "e")
        assert d1 != d2

    def test_shared_and_backward_compatible_imports(self):
        assert detection.compute_audit_hash is compute_audit_hash
        assert alerting.compute_audit_hash is compute_audit_hash


class TestGetClientIp:
    def test_returns_client_host_when_available(self):
        request = SimpleNamespace(client=SimpleNamespace(host="203.0.113.10"), headers={})
        assert get_client_ip(request) == "203.0.113.10"

    def test_returns_loopback_when_client_missing(self):
        request = SimpleNamespace(client=None, headers={})
        assert get_client_ip(request) == "127.0.0.1"

    def test_returns_loopback_when_host_empty(self):
        request = SimpleNamespace(client=SimpleNamespace(host=""), headers={})
        assert get_client_ip(request) == "127.0.0.1"

    def test_ignores_untrusted_proxy_headers(self):
        request = SimpleNamespace(
            client=SimpleNamespace(host="198.51.100.5"),
            headers={
                "X-Forwarded-For": "10.0.0.1",
                "x-real-ip": "10.0.0.2",
                "Forwarded": "for=10.0.0.3",
            },
        )
        assert get_client_ip(request) == "198.51.100.5"
