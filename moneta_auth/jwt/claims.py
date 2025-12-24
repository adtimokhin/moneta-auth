"""JWT token claims data structure."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from moneta_auth.enums import UserRole, ActivationStatus, PermissionVerb, PermissionEntity


@dataclass(frozen=True)
class TokenClaims:
    """
    Parsed JWT token claims.

    This dataclass represents all claims stored in a Moneta JWT token.
    It provides convenience methods for checking permissions and token validity.

    Attributes:
        sub: User ID (UUID as string).
        role: User's role in the system.
        company_id: User's associated company ID (can be None).
        permissions: List of permission strings in "VERB.ENTITY" format.
        account_status: User's account activation status.
        iat: Token issued at timestamp (Unix epoch).
        exp: Token expiration timestamp (Unix epoch).
        jti: Unique token ID for revocation tracking.
    """

    sub: str
    role: UserRole
    company_id: Optional[str]
    permissions: list[str]
    account_status: ActivationStatus
    iat: int
    exp: int
    jti: str

    @classmethod
    def from_dict(cls, payload: dict) -> "TokenClaims":
        """
        Parse a JWT payload dictionary into a TokenClaims object.

        Args:
            payload: Decoded JWT payload dictionary.

        Returns:
            TokenClaims instance with parsed values.

        Raises:
            KeyError: If required claims are missing.
            ValueError: If enum values are invalid.
        """
        return cls(
            sub=payload['sub'],
            role=UserRole(payload['role']),
            company_id=payload.get('company_id'),
            permissions=payload.get('permissions', []),
            account_status=ActivationStatus(payload['account_status']),
            iat=payload['iat'],
            exp=payload['exp'],
            jti=payload['jti'],
        )

    def has_permission(self, verb: PermissionVerb, entity: PermissionEntity) -> bool:
        """
        Check if this token grants a specific permission.

        Args:
            verb: The action verb (VIEW, CREATE, UPDATE, DELETE, ASSIGN).
            entity: The target entity.

        Returns:
            True if the permission is granted, False otherwise.
        """
        permission_str = f"{verb.value}.{entity.value}"
        return permission_str in self.permissions

    def has_any_permission(self, *permissions: tuple[PermissionVerb, PermissionEntity]) -> bool:
        """
        Check if this token grants any of the specified permissions.

        Args:
            *permissions: Variable number of (verb, entity) tuples.

        Returns:
            True if any permission is granted, False otherwise.
        """
        return any(self.has_permission(v, e) for v, e in permissions)

    def has_all_permissions(self, *permissions: tuple[PermissionVerb, PermissionEntity]) -> bool:
        """
        Check if this token grants all of the specified permissions.

        Args:
            *permissions: Variable number of (verb, entity) tuples.

        Returns:
            True if all permissions are granted, False otherwise.
        """
        return all(self.has_permission(v, e) for v, e in permissions)

    def is_expired(self) -> bool:
        """
        Check if this token has expired.

        Returns:
            True if the token's expiration time has passed, False otherwise.
        """
        now = datetime.now(timezone.utc).timestamp()
        return now >= self.exp

    def is_active(self) -> bool:
        """
        Check if the account status allows platform access.

        Returns:
            True if account status is ACTIVE, False otherwise.
        """
        return self.account_status == ActivationStatus.ACTIVE

    @property
    def user_id(self) -> str:
        """Alias for the 'sub' claim (subject = user ID)."""
        return self.sub

    @property
    def issued_at(self) -> datetime:
        """Return the issued-at time as a datetime object."""
        return datetime.fromtimestamp(self.iat, tz=timezone.utc)

    @property
    def expires_at(self) -> datetime:
        """Return the expiration time as a datetime object."""
        return datetime.fromtimestamp(self.exp, tz=timezone.utc)
