"""Password hashing and verification using bcrypt."""

import bcrypt


def encrypt_password(password: str) -> str:
    """
    Hash a password using bcrypt with 12-round work factor.

    Args:
        password: Plain text password to hash.

    Returns:
        Bcrypt hash string suitable for database storage.

    Raises:
        TypeError: If password is not a string.

    Example:
        >>> hashed = encrypt_password("my_secret_password")
        >>> hashed.startswith("$2b$")
        True
    """
    if not isinstance(password, str):
        raise TypeError("Password must be a string")

    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def verify_password(password: str, hashed_password: str) -> bool:
    """
    Verify a password against its bcrypt hash using constant-time comparison.

    Args:
        password: Plain text password to verify.
        hashed_password: Bcrypt hash to compare against.

    Returns:
        True if password matches the hash, False otherwise.

    Raises:
        TypeError: If either argument is not a string.
        ValueError: If hashed_password is not a valid bcrypt hash.

    Example:
        >>> hashed = encrypt_password("my_secret_password")
        >>> verify_password("my_secret_password", hashed)
        True
        >>> verify_password("wrong_password", hashed)
        False
    """
    if not isinstance(password, str) or not isinstance(hashed_password, str):
        raise TypeError("Both password and hash must be strings")

    try:
        return bcrypt.checkpw(
            password.encode('utf-8'),
            hashed_password.encode('utf-8')
        )
    except ValueError as e:
        raise ValueError(f"Invalid bcrypt hash format: {e}") from e
