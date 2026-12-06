"""Role-based access control. Roles are scoped to one organisation."""
from enum import StrEnum


class Perm(StrEnum):
    ORG_MANAGE = "org:manage"
    USERS_MANAGE = "users:manage"
    USERS_READ = "users:read"
    DEVICES_ENROLL = "devices:enroll"
    DEVICES_MANAGE = "devices:manage"
    DEVICES_READ = "devices:read"
    POLICIES_MANAGE = "policies:manage"
    EVENTS_READ = "events:read"
    THREATS_MANAGE = "threats:manage"
    AUDIT_READ = "audit:read"
    NOTIFICATIONS_READ = "notifications:read"
    LICENCES_MANAGE = "licences:manage"


_VIEWER = {Perm.DEVICES_READ, Perm.EVENTS_READ, Perm.NOTIFICATIONS_READ}
_ANALYST = _VIEWER | {Perm.THREATS_MANAGE, Perm.USERS_READ}
_ADMIN = _ANALYST | {
    Perm.USERS_MANAGE, Perm.DEVICES_ENROLL, Perm.DEVICES_MANAGE, Perm.POLICIES_MANAGE, Perm.AUDIT_READ,
    Perm.LICENCES_MANAGE,
}
_OWNER = _ADMIN | {Perm.ORG_MANAGE}

ROLE_PERMISSIONS: dict[str, frozenset[Perm]] = {
    "viewer": frozenset(_VIEWER),
    "analyst": frozenset(_ANALYST),
    "admin": frozenset(_ADMIN),
    "owner": frozenset(_OWNER),
}
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2, "owner": 3}


def has_perm(role: str, perm: Perm) -> bool:
    return perm in ROLE_PERMISSIONS.get(role, frozenset())


def can_assign_role(actor_role: str, target_role: str) -> bool:
    """Admins may grant up to admin; only owners may create other owners."""
    if actor_role == "owner":
        return True
    return ROLE_RANK.get(actor_role, -1) >= ROLE_RANK.get(target_role, 99) and target_role != "owner"
