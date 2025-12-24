"""Permission verb and entity definitions for RBAC."""

from enum import Enum


class PermissionVerb(str, Enum):
    """
    Actions that can be performed on entities.

    These verbs represent CRUD operations plus role assignment.
    """

    VIEW = 'VIEW'
    CREATE = 'CREATE'
    UPDATE = 'UPDATE'
    DELETE = 'DELETE'
    ASSIGN = 'ASSIGN'


class PermissionEntity(str, Enum):
    """
    Entities that permissions can be applied to.

    Entities without the 'ALL_' prefix restrict actions to resources
    associated with the current user only. Entities with 'ALL_' prefix
    grant access to all resources of that type (typically admin-only).
    """

    USER = 'USER'
    COMPANY = 'COMPANY'
    COMPANY_ADDRESS = 'COMPANY_ADDRESS'
    ROLE = 'ROLE'
    ALL_DATA = 'ALL_DATA'
    ALL_USERS = 'ALL_USERS'
    ALL_ROLES = 'ALL_ROLES'
    INSTRUMENT = 'INSTRUMENT'
    DOCUMENT = 'DOCUMENT'
