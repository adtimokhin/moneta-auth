"""Permission data structure for RBAC."""

from dataclasses import dataclass

from moneta_auth.enums import PermissionVerb, PermissionEntity


@dataclass(frozen=True)
class Permission:
    """
    Represents a single permission combining a verb and entity.

    Permissions are immutable and can be used in sets and as dictionary keys.
    They provide a type-safe way to work with permissions instead of raw strings.

    Attributes:
        verb: The action (VIEW, CREATE, UPDATE, DELETE, ASSIGN).
        entity: The target entity (USER, COMPANY, etc.).

    Example:
        >>> from moneta_auth import Permission, PermissionVerb, PermissionEntity
        >>> perm = Permission(PermissionVerb.VIEW, PermissionEntity.COMPANY)
        >>> str(perm)
        'VIEW.COMPANY'
        >>> perm2 = Permission.from_string('VIEW.COMPANY')
        >>> perm == perm2
        True
    """

    verb: PermissionVerb
    entity: PermissionEntity

    def __str__(self) -> str:
        """Return the string representation in 'VERB.ENTITY' format."""
        return f"{self.verb.value}.{self.entity.value}"

    def __repr__(self) -> str:
        """Return a detailed representation for debugging."""
        return f"Permission({self.verb.name}, {self.entity.name})"

    @classmethod
    def from_string(cls, permission_str: str) -> "Permission":
        """
        Parse a permission string into a Permission object.

        Args:
            permission_str: String in 'VERB.ENTITY' format (e.g., 'VIEW.COMPANY').

        Returns:
            Permission object with the parsed verb and entity.

        Raises:
            ValueError: If the string format is invalid or values are unknown.

        Example:
            >>> perm = Permission.from_string('CREATE.USER')
            >>> perm.verb
            <PermissionVerb.CREATE: 'CREATE'>
        """
        try:
            parts = permission_str.split('.')
            if len(parts) != 2:
                raise ValueError(
                    f"Invalid permission format: '{permission_str}'. "
                    "Expected 'VERB.ENTITY' format."
                )

            verb_str, entity_str = parts
            return cls(
                verb=PermissionVerb(verb_str),
                entity=PermissionEntity(entity_str)
            )
        except ValueError as e:
            raise ValueError(
                f"Failed to parse permission '{permission_str}': {e}"
            ) from e

    def to_tuple(self) -> tuple[PermissionVerb, PermissionEntity]:
        """Return the permission as a (verb, entity) tuple."""
        return (self.verb, self.entity)
