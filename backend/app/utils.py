"""
CyberShield AI — Shared Backend Utilities

Leaf utility module with no imports from routers, models, services, or config
to prevent circular dependencies.
"""

import hashlib

from fastapi import Request


def compute_audit_hash(
    audit_id: str, operator: str, action: str, target: str, ts_iso: str
) -> str:
    """Compute a tamper-evident SHA-256 digest for an audit trail record."""
    raw = f"{audit_id}|{operator}|{action}|{target}|{ts_iso}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def get_client_ip(request: Request) -> str:
    """Extract client IP address safely from request metadata."""
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"
