"""JWT token creation and verification."""

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from jose import jwt, JWTError

from moneta_auth.enums import UserRole, ActivationStatus
from moneta_auth.jwt.claims import TokenClaims
from moneta_auth.jwt.keys import JWTKeyManager, jwt_keys

logger = logging.getLogger(__name__)

# JWT configuration
ALGORITHM = 'RS256'
DEFAULT_EXPIRATION_MINUTES = 15
DEFAULT_EXPIRATION_SECONDS = DEFAULT_EXPIRATION_MINUTES * 60
DEFAULT_EXPIRATION_TIMEDELTA = timedelta(minutes=DEFAULT_EXPIRATION_MINUTES)


def create_access_token(
    user_id: str,
    role: UserRole,
    company_id: Optional[str],
    permissions: list[str],
    account_status: ActivationStatus,
    expires_delta: Optional[timedelta] = None,
    key_manager: Optional[JWTKeyManager] = None
) -> str:
    """
    Create a signed JWT access token with expanded claims.

    This function is intended for use by the token-issuing service (monolith).
    It requires the private key to be loaded in the key manager.

    Args:
        user_id: User's unique identifier (UUID as string).
        role: User's role enum value.
        company_id: User's associated company ID (optional, can be None).
        permissions: List of permission strings in "VERB.ENTITY" format.
        account_status: User's account activation status.
        expires_delta: Token lifetime. Defaults to 15 minutes.
        key_manager: Optional custom key manager. Uses global singleton if None.

    Returns:
        Signed JWT token string.

    Raises:
        RuntimeError: If private key is not loaded.
        JWTError: If token encoding fails.

    Example:
        >>> from moneta_auth import create_access_token, UserRole, ActivationStatus
        >>> token = create_access_token(
        ...     user_id="550e8400-e29b-41d4-a716-446655440000",
        ...     role=UserRole.BUYER,
        ...     company_id="123e4567-e89b-12d3-a456-426614174000",
        ...     permissions=["VIEW.COMPANY", "VIEW.INSTRUMENT"],
        ...     account_status=ActivationStatus.ACTIVE
        ... )
    """
    manager = key_manager or jwt_keys

    if not manager.can_sign:
        raise RuntimeError(
            "Cannot create token: private key not loaded. "
            "Call jwt_keys.load_private_key() or jwt_keys.load_keys() first."
        )

    now = datetime.now(timezone.utc)
    expire_delta = expires_delta or DEFAULT_EXPIRATION_TIMEDELTA
    expire = now + expire_delta

    # Generate unique token ID for potential revocation
    token_id = str(uuid.uuid4())

    payload = {
        'sub': user_id,
        'role': role.value,
        'company_id': company_id,
        'permissions': permissions,
        'account_status': account_status.value,
        'iat': int(now.timestamp()),
        'exp': int(expire.timestamp()),
        'jti': token_id,
    }

    try:
        token = jwt.encode(payload, manager.private_key, algorithm=ALGORITHM)
        logger.debug(
            f"Created access token for user {user_id}, "
            f"role={role.value}, expires={expire.isoformat()}"
        )
        return token
    except Exception as e:
        logger.error(f"Failed to create access token for user {user_id}: {e}")
        raise


def verify_access_token(
    token: str,
    key_manager: Optional[JWTKeyManager] = None
) -> TokenClaims:
    """
    Verify a JWT token and return its claims.

    This function verifies the token's signature using the public key
    and validates the expiration time.

    Args:
        token: JWT token string to verify.
        key_manager: Optional custom key manager. Uses global singleton if None.

    Returns:
        TokenClaims object with all parsed claims.

    Raises:
        RuntimeError: If public key is not loaded.
        JWTError: If token is invalid, expired, or signature verification fails.

    Example:
        >>> from moneta_auth import verify_access_token
        >>> claims = verify_access_token(token_string)
        >>> print(claims.user_id, claims.role)
    """
    manager = key_manager or jwt_keys

    if not manager.can_verify:
        raise RuntimeError(
            "Cannot verify token: public key not loaded. "
            "Call jwt_keys.load_public_key() or jwt_keys.load_keys() first."
        )

    try:
        payload = jwt.decode(
            token,
            manager.public_key,
            algorithms=[ALGORITHM]
        )
        claims = TokenClaims.from_dict(payload)
        logger.debug(f"Verified access token for user {claims.user_id}")
        return claims
    except JWTError as e:
        logger.warning(f"Token verification failed: {e}")
        raise
    except (KeyError, ValueError) as e:
        logger.warning(f"Token payload parsing failed: {e}")
        raise JWTError(f"Invalid token payload: {e}") from e


def get_unverified_claims(token: str) -> dict:
    """
    Extract claims from a token without verifying the signature.

    WARNING: This function does NOT verify the token signature.
    Only use this for debugging or logging purposes.

    Args:
        token: JWT token string.

    Returns:
        Dictionary of token claims (unverified).

    Example:
        >>> claims = get_unverified_claims(token)
        >>> print(f"Token for user: {claims.get('sub')}")
    """
    try:
        return jwt.get_unverified_claims(token)
    except Exception as e:
        logger.warning(f"Failed to extract unverified claims: {e}")
        return {}


# Re-export JWTError for convenience
__all__ = [
    "create_access_token",
    "verify_access_token",
    "get_unverified_claims",
    "ALGORITHM",
    "DEFAULT_EXPIRATION_MINUTES",
    "DEFAULT_EXPIRATION_SECONDS",
    "DEFAULT_EXPIRATION_TIMEDELTA",
    "JWTError",
]
