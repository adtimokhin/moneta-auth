"""FastAPI dependencies for permission and role checking."""

import logging
from typing import Callable, Iterable, Optional

from moneta_auth.enums import UserRole, ActivationStatus
from moneta_auth.rbac.permissions import Permission

logger = logging.getLogger(__name__)

# These imports are optional - only available when FastAPI is installed
try:
    from fastapi import Request, HTTPException, status
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False
    # Create placeholder types for type hints
    Request = object  # type: ignore
    HTTPException = Exception  # type: ignore


def _check_fastapi_available() -> None:
    """Raise an error if FastAPI is not installed."""
    if not FASTAPI_AVAILABLE:
        raise ImportError(
            "FastAPI is required for permission checking dependencies. "
            "Install it with: pip install moneta-auth[fastapi]"
        )


def has_permission(
    required: Iterable[Permission],
    allow_any: bool = True
) -> Callable:
    """
    FastAPI dependency for checking user permissions.

    This dependency reads the token claims from request.state.token_claims
    (set by JWTAuthMiddleware) and verifies the user has the required permissions.

    Args:
        required: Iterable of Permission objects to check.
        allow_any: If True (default), user needs ANY of the required permissions.
                  If False, user needs ALL of the required permissions.

    Returns:
        A FastAPI dependency function.

    Raises:
        HTTPException(401): If no token claims are found (not authenticated).
        HTTPException(403): If user lacks required permissions.

    Example:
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
    _check_fastapi_available()

    required_list = list(required)
    required_strings = {str(p) for p in required_list}

    def permission_dependency(request: Request) -> None:
        # Import TokenClaims here to avoid circular imports
        from moneta_auth.jwt.claims import TokenClaims

        claims: Optional[TokenClaims] = getattr(request.state, 'token_claims', None)

        if claims is None:
            logger.warning("Permission check failed: no token claims in request")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required"
            )

        user_permissions = set(claims.permissions)

        if allow_any:
            # User needs at least one of the required permissions
            if not required_strings & user_permissions:
                logger.warning(
                    f"Permission denied for user {claims.user_id}: "
                    f"required any of {required_strings}, has {user_permissions}"
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions"
                )
        else:
            # User needs all of the required permissions
            if not required_strings <= user_permissions:
                missing = required_strings - user_permissions
                logger.warning(
                    f"Permission denied for user {claims.user_id}: "
                    f"missing permissions {missing}"
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions"
                )

        logger.debug(f"Permission check passed for user {claims.user_id}")

    return permission_dependency


def require_role(allowed_roles: Iterable[UserRole]) -> Callable:
    """
    FastAPI dependency for checking user role.

    This is a simpler alternative to has_permission() when you just need
    to check if a user has a specific role.

    Args:
        allowed_roles: Iterable of UserRole values that are allowed.

    Returns:
        A FastAPI dependency function.

    Raises:
        HTTPException(401): If no token claims are found.
        HTTPException(403): If user's role is not in the allowed list.

    Example:
        >>> from fastapi import Depends
        >>> from moneta_auth import require_role, UserRole
        >>>
        >>> @router.post("/admin/action")
        >>> async def admin_action(
        ...     _=Depends(require_role([UserRole.ADMIN]))
        ... ):
        ...     return {"status": "done"}
    """
    _check_fastapi_available()

    allowed = set(allowed_roles)

    def role_dependency(request: Request) -> None:
        from moneta_auth.jwt.claims import TokenClaims

        claims: Optional[TokenClaims] = getattr(request.state, 'token_claims', None)

        if claims is None:
            logger.warning("Role check failed: no token claims in request")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required"
            )

        if claims.role not in allowed:
            logger.warning(
                f"Role denied for user {claims.user_id}: "
                f"has {claims.role}, required one of {allowed}"
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Role not authorized for this action"
            )

        logger.debug(f"Role check passed for user {claims.user_id}: {claims.role}")

    return role_dependency


def require_active_account() -> Callable:
    """
    FastAPI dependency to ensure the user's account is active.

    This is typically enforced by the middleware already, but can be used
    as an additional explicit check in sensitive endpoints.

    Returns:
        A FastAPI dependency function.

    Raises:
        HTTPException(401): If no token claims are found.
        HTTPException(403): If account status is not ACTIVE.

    Example:
        >>> from fastapi import Depends
        >>> from moneta_auth import require_active_account
        >>>
        >>> @router.post("/sensitive/action")
        >>> async def sensitive_action(
        ...     _=Depends(require_active_account())
        ... ):
        ...     return {"status": "done"}
    """
    _check_fastapi_available()

    def status_dependency(request: Request) -> None:
        from moneta_auth.jwt.claims import TokenClaims

        claims: Optional[TokenClaims] = getattr(request.state, 'token_claims', None)

        if claims is None:
            logger.warning("Account status check failed: no token claims in request")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required"
            )

        if claims.account_status != ActivationStatus.ACTIVE:
            logger.warning(
                f"Account status denied for user {claims.user_id}: "
                f"status is {claims.account_status}"
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is not active"
            )

        logger.debug(f"Account status check passed for user {claims.user_id}")

    return status_dependency


def get_current_claims() -> Callable:
    """
    FastAPI dependency to get the current user's token claims.

    This is useful when you need access to the full claims object
    in your endpoint handler.

    Returns:
        A FastAPI dependency function that returns TokenClaims.

    Raises:
        HTTPException(401): If no token claims are found.

    Example:
        >>> from fastapi import Depends
        >>> from moneta_auth import get_current_claims, TokenClaims
        >>>
        >>> @router.get("/me")
        >>> async def get_current_user(
        ...     claims: TokenClaims = Depends(get_current_claims())
        ... ):
        ...     return {"user_id": claims.user_id, "role": claims.role}
    """
    _check_fastapi_available()

    def claims_dependency(request: Request):
        from moneta_auth.jwt.claims import TokenClaims

        claims: Optional[TokenClaims] = getattr(request.state, 'token_claims', None)

        if claims is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required"
            )

        return claims

    return claims_dependency
