"""User role definitions for Moneta platform."""

from enum import Enum


class UserRole(str, Enum):
    """
    User roles that determine access levels in the Moneta platform.

    Roles are hierarchical in terms of permissions:
    - ADMIN: Full platform access, can manage users and roles
    - ISSUER: Can manage their company and instruments
    - BUYER: Can view companies and instruments
    - SELLER: Can view companies and instruments
    """

    ADMIN = 'ADMIN'
    BUYER = 'BUYER'
    SELLER = 'SELLER'
    ISSUER = 'ISSUER'
