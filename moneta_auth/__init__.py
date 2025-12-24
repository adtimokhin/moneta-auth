"""
Moneta Auth - Distributed authentication and authorization package.

This package provides JWT-based authentication and role-based access control (RBAC)
for distributed services in the Moneta platform.

Quick Start (verification-only service):
    >>> from moneta_auth import jwt_keys, verify_access_token, JWTAuthMiddleware
    >>>
    >>> # Load the public key
    >>> jwt_keys.load_public_key()  # From JWT_PUBLIC_KEY_PATH env var
    >>>
    >>> # Add middleware to FastAPI app
    >>> app.add_middleware(JWTAuthMiddleware)

Quick Start (token-issuing service / monolith):
    >>> from moneta_auth import jwt_keys, create_access_token, get_permissions_for_role
    >>> from moneta_auth import UserRole, ActivationStatus
    >>>
    >>> # Load both keys
    >>> jwt_keys.load_keys()
    >>>
    >>> # Create a token for a user
    >>> permissions = get_permissions_for_role(user.role)
    >>> token = create_access_token(
    ...     user_id=str(user.id),
    ...     role=user.role,
    ...     company_id=str(user.company_id),
    ...     permissions=list(permissions),
    ...     account_status=user.account_status
    ... )

Permission Checking Example:
    >>> from fastapi import Depends
    >>> from moneta_auth import has_permission, Permission
    >>> from moneta_auth import PermissionVerb as Verb, PermissionEntity as Entity
    >>>
    >>> @router.get("/users")
    >>> async def get_users(
    ...     _=Depends(has_permission([Permission(Verb.VIEW, Entity.ALL_USERS)]))
    ... ):
    ...     return {"users": [...]}
"""

__version__ = "0.1.0"

# Enums - shared across all services
from moneta_auth.enums import (
    UserRole,
    PermissionVerb,
    PermissionEntity,
    ActivationStatus,
)

# Password utilities
from moneta_auth.password import (
    encrypt_password,
    verify_password,
    is_password_strong,
)

# JWT - token management
from moneta_auth.jwt import (
    TokenClaims,
    JWTKeyManager,
    jwt_keys,
    load_jwt_keys,
    create_access_token,
    verify_access_token,
    get_unverified_claims,
    ALGORITHM,
    DEFAULT_EXPIRATION_MINUTES,
    DEFAULT_EXPIRATION_SECONDS,
    DEFAULT_EXPIRATION_TIMEDELTA,
)

# RBAC - role-based access control
from moneta_auth.rbac import (
    Permission,
    DEFAULT_ROLE_PERMISSIONS,
    get_permissions_for_role,
    get_all_permissions_for_role,
    role_has_permission,
    has_permission,
    require_role,
    require_active_account,
    get_current_claims,
)

# Middleware - optional, requires FastAPI
try:
    from moneta_auth.middleware import JWTAuthMiddleware, DEFAULT_EXCLUDED_PATHS
    _MIDDLEWARE_AVAILABLE = True
except ImportError:
    _MIDDLEWARE_AVAILABLE = False
    JWTAuthMiddleware = None  # type: ignore
    DEFAULT_EXCLUDED_PATHS = []  # type: ignore

__all__ = [
    # Version
    "__version__",

    # Enums
    "UserRole",
    "PermissionVerb",
    "PermissionEntity",
    "ActivationStatus",

    # Password
    "encrypt_password",
    "verify_password",
    "is_password_strong",

    # JWT
    "TokenClaims",
    "JWTKeyManager",
    "jwt_keys",
    "load_jwt_keys",
    "create_access_token",
    "verify_access_token",
    "get_unverified_claims",
    "ALGORITHM",
    "DEFAULT_EXPIRATION_MINUTES",
    "DEFAULT_EXPIRATION_SECONDS",
    "DEFAULT_EXPIRATION_TIMEDELTA",

    # RBAC
    "Permission",
    "DEFAULT_ROLE_PERMISSIONS",
    "get_permissions_for_role",
    "get_all_permissions_for_role",
    "role_has_permission",
    "has_permission",
    "require_role",
    "require_active_account",
    "get_current_claims",

    # Middleware (optional)
    "JWTAuthMiddleware",
    "DEFAULT_EXCLUDED_PATHS",
]
