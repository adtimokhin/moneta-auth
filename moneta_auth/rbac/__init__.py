"""Role-based access control (RBAC) utilities."""

from moneta_auth.rbac.permissions import Permission
from moneta_auth.rbac.mappings import (
    DEFAULT_ROLE_PERMISSIONS,
    get_permissions_for_role,
    get_all_permissions_for_role,
    role_has_permission,
)
from moneta_auth.rbac.checker import (
    has_permission,
    require_role,
    require_active_account,
    get_current_claims,
)

__all__ = [
    "Permission",
    "DEFAULT_ROLE_PERMISSIONS",
    "get_permissions_for_role",
    "get_all_permissions_for_role",
    "role_has_permission",
    "has_permission",
    "require_role",
    "require_active_account",
    "get_current_claims",
]
