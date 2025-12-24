"""Role to permission mappings for RBAC."""

from typing import Optional

from moneta_auth.enums import UserRole, PermissionVerb, PermissionEntity

# Type aliases for readability
Verb = PermissionVerb
Entity = PermissionEntity

# Default role-permission mappings
# These define what each role can do in the Moneta platform
DEFAULT_ROLE_PERMISSIONS: dict[UserRole, set[tuple[PermissionVerb, PermissionEntity]]] = {
    UserRole.ADMIN: {
        # Full data access
        (Verb.VIEW, Entity.ALL_DATA),
        (Verb.VIEW, Entity.ALL_USERS),
        (Verb.VIEW, Entity.ALL_ROLES),

        # User management
        (Verb.VIEW, Entity.USER),
        (Verb.CREATE, Entity.USER),
        (Verb.UPDATE, Entity.USER),
        (Verb.DELETE, Entity.USER),

        # Role assignment
        (Verb.ASSIGN, Entity.ROLE),

        # Company management
        (Verb.VIEW, Entity.COMPANY),
        (Verb.CREATE, Entity.COMPANY),
        (Verb.UPDATE, Entity.COMPANY),
        (Verb.DELETE, Entity.COMPANY),

        # Company address management
        (Verb.VIEW, Entity.COMPANY_ADDRESS),
        (Verb.CREATE, Entity.COMPANY_ADDRESS),
        (Verb.UPDATE, Entity.COMPANY_ADDRESS),
        (Verb.DELETE, Entity.COMPANY_ADDRESS),

        # Instrument management
        (Verb.VIEW, Entity.INSTRUMENT),
        (Verb.CREATE, Entity.INSTRUMENT),
        (Verb.UPDATE, Entity.INSTRUMENT),
        (Verb.DELETE, Entity.INSTRUMENT),

        # Document management
        (Verb.VIEW, Entity.DOCUMENT),
        (Verb.CREATE, Entity.DOCUMENT),
        (Verb.UPDATE, Entity.DOCUMENT),
        (Verb.DELETE, Entity.DOCUMENT),
    },

    UserRole.BUYER: {
        # Read-only access to companies and instruments
        (Verb.VIEW, Entity.COMPANY),
        (Verb.VIEW, Entity.COMPANY_ADDRESS),
        (Verb.VIEW, Entity.INSTRUMENT),

        # Document access (view only)
        (Verb.VIEW, Entity.DOCUMENT),
    },

    UserRole.SELLER: {
        # Read-only access to companies and instruments
        (Verb.VIEW, Entity.COMPANY),
        (Verb.VIEW, Entity.COMPANY_ADDRESS),
        (Verb.VIEW, Entity.INSTRUMENT),

        # Document access (view only)
        (Verb.VIEW, Entity.DOCUMENT),
    },

    UserRole.ISSUER: {
        # Own company management
        (Verb.VIEW, Entity.COMPANY),
        (Verb.UPDATE, Entity.COMPANY),

        # Company address management
        (Verb.VIEW, Entity.COMPANY_ADDRESS),
        (Verb.CREATE, Entity.COMPANY_ADDRESS),
        (Verb.UPDATE, Entity.COMPANY_ADDRESS),
        (Verb.DELETE, Entity.COMPANY_ADDRESS),

        # Instrument management (view and update only)
        (Verb.VIEW, Entity.INSTRUMENT),
        (Verb.UPDATE, Entity.INSTRUMENT),

        # Document management (full access for their own documents)
        (Verb.VIEW, Entity.DOCUMENT),
        (Verb.CREATE, Entity.DOCUMENT),
        (Verb.UPDATE, Entity.DOCUMENT),
        (Verb.DELETE, Entity.DOCUMENT),
    },
}


def get_permissions_for_role(
    role: UserRole,
    custom_mappings: Optional[dict[UserRole, set[tuple[PermissionVerb, PermissionEntity]]]] = None
) -> set[str]:
    """
    Get permission strings for a role.

    This function is used when creating JWT tokens to populate the
    'permissions' claim based on the user's role.

    Args:
        role: The user's role.
        custom_mappings: Optional custom role-permission mappings.
                        If not provided, uses DEFAULT_ROLE_PERMISSIONS.

    Returns:
        Set of permission strings in "VERB.ENTITY" format.

    Example:
        >>> from moneta_auth import get_permissions_for_role, UserRole
        >>> perms = get_permissions_for_role(UserRole.BUYER)
        >>> 'VIEW.COMPANY' in perms
        True
        >>> 'CREATE.COMPANY' in perms
        False
    """
    mappings = custom_mappings or DEFAULT_ROLE_PERMISSIONS
    permission_tuples = mappings.get(role, set())
    return {f"{verb.value}.{entity.value}" for verb, entity in permission_tuples}


def get_all_permissions_for_role(
    role: UserRole,
    custom_mappings: Optional[dict[UserRole, set[tuple[PermissionVerb, PermissionEntity]]]] = None
) -> set[tuple[PermissionVerb, PermissionEntity]]:
    """
    Get permission tuples for a role.

    This is useful when you need the actual enum values rather than strings.

    Args:
        role: The user's role.
        custom_mappings: Optional custom role-permission mappings.

    Returns:
        Set of (PermissionVerb, PermissionEntity) tuples.
    """
    mappings = custom_mappings or DEFAULT_ROLE_PERMISSIONS
    return mappings.get(role, set()).copy()


def role_has_permission(
    role: UserRole,
    verb: PermissionVerb,
    entity: PermissionEntity,
    custom_mappings: Optional[dict[UserRole, set[tuple[PermissionVerb, PermissionEntity]]]] = None
) -> bool:
    """
    Check if a role has a specific permission.

    Args:
        role: The user's role.
        verb: The action verb.
        entity: The target entity.
        custom_mappings: Optional custom role-permission mappings.

    Returns:
        True if the role has the permission, False otherwise.

    Example:
        >>> from moneta_auth import role_has_permission, UserRole
        >>> from moneta_auth import PermissionVerb, PermissionEntity
        >>> role_has_permission(
        ...     UserRole.ADMIN,
        ...     PermissionVerb.DELETE,
        ...     PermissionEntity.USER
        ... )
        True
    """
    mappings = custom_mappings or DEFAULT_ROLE_PERMISSIONS
    permission_tuples = mappings.get(role, set())
    return (verb, entity) in permission_tuples
