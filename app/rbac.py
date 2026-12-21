"""Role-based access control scoped by city and station.

Roles: admin (all), city_manager (own city), station_manager (own city+station),
recruiter (own city, read + detokenize), auditor (global read-only + audit read, no detokenize).
A principal with a missing scope field is denied anything that needs that scope.
"""
from dataclasses import dataclass
from typing import Optional

PERMISSIONS = {
    "admin": {"read_candidate", "write_candidate", "detokenize", "audit_read", "cleanup", "withdraw_consent"},
    "city_manager": {"read_candidate", "write_candidate", "detokenize", "cleanup", "withdraw_consent"},
    "station_manager": {"read_candidate", "write_candidate", "detokenize", "cleanup", "withdraw_consent"},
    "recruiter": {"read_candidate", "detokenize"},
    "auditor": {"read_candidate", "audit_read"},
}


@dataclass
class Principal:
    role: str
    actor: str
    city_id: Optional[str] = None
    station_id: Optional[str] = None


def principal_from_headers(headers):
    """Build a Principal from X-Actor-Role / X-Actor-City / X-Actor-Station / X-Actor-Id."""
    role = (headers.get("x-actor-role") or "").strip().lower()
    if role not in PERMISSIONS:
        return None
    actor = (headers.get("x-actor-id") or "").strip() or ("%s@%s" % (role, (headers.get("x-actor-city") or "*")))
    return Principal(role=role, actor=actor,
                     city_id=(headers.get("x-actor-city") or "").strip() or None,
                     station_id=(headers.get("x-actor-station") or "").strip() or None)


def has_perm(principal, perm):
    return bool(principal) and perm in PERMISSIONS.get(principal.role, set())


def can_access_candidate(principal, candidate):
    """Scope check for one candidate record (needs read_candidate or write_candidate)."""
    if not principal or principal.role not in PERMISSIONS:
        return False
    if principal.role == "admin" or principal.role == "auditor":
        return True
    if not principal.city_id or candidate.get("city_id") != principal.city_id:
        return False
    if principal.role == "station_manager":
        return bool(principal.station_id) and candidate.get("station_id") == principal.station_id
    return True  # city_manager / recruiter: city already matched
