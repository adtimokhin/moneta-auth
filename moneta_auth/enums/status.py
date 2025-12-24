"""Account activation status definitions."""

from enum import Enum


class ActivationStatus(str, Enum):
    """
    User account activation statuses.

    These statuses control what actions a user can perform,
    particularly whether they can obtain JWT tokens.
    """

    ACTIVE = 'ACTIVE'
    """User is fully active and can access the platform."""

    INACTIVE = 'INACTIVE'
    """User exists but is not currently active."""

    PENDING = 'PENDING'
    """Waiting for email/phone verification."""

    SUSPENDED = 'SUSPENDED'
    """Temporarily disabled by administrators."""

    DISABLED = 'DISABLED'
    """Permanently disabled by administrators."""

    DELETED = 'DELETED'
    """Soft-deleted (account removed but recoverable)."""

    BANNED = 'BANNED'
    """Permanently banned for policy violations."""

    LOCKED = 'LOCKED'
    """Usually after multiple failed login attempts."""

    AWAITING_APPROVAL = 'AWAITING_APPROVAL'
    """Requires manual administrator review."""

    REJECTED = 'REJECTED'
    """Rejected during onboarding/KYC process."""

    ARCHIVED = 'ARCHIVED'
    """Old, unused account that has been archived."""

    UNVERIFIED = 'UNVERIFIED'
    """Registered but email/phone not yet confirmed."""
