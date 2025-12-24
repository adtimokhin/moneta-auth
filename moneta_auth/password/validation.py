"""Password strength validation utilities."""

import re


def is_password_strong(
    password: str,
    min_length: int = 8,
    require_uppercase: bool = True,
    require_lowercase: bool = True,
    require_digit: bool = True,
    require_special: bool = True
) -> tuple[bool, list[str]]:
    """
    Validate that a password meets strength requirements.

    Args:
        password: Password string to validate.
        min_length: Minimum required length (default: 8).
        require_uppercase: Require at least one uppercase letter.
        require_lowercase: Require at least one lowercase letter.
        require_digit: Require at least one digit.
        require_special: Require at least one special character.

    Returns:
        Tuple of (is_strong, issues) where:
        - is_strong: True if password meets all requirements
        - issues: List of requirement violations (empty if is_strong is True)

    Example:
        >>> is_password_strong("Weak")
        (False, ['Password must be at least 8 characters', ...])
        >>> is_password_strong("Str0ng!Pass")
        (True, [])
    """
    issues: list[str] = []

    if len(password) < min_length:
        issues.append(f"Password must be at least {min_length} characters")

    if require_uppercase and not re.search(r'[A-Z]', password):
        issues.append("Password must contain at least one uppercase letter")

    if require_lowercase and not re.search(r'[a-z]', password):
        issues.append("Password must contain at least one lowercase letter")

    if require_digit and not re.search(r'\d', password):
        issues.append("Password must contain at least one digit")

    if require_special and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password):
        issues.append("Password must contain at least one special character")

    return (len(issues) == 0, issues)
