"""RSA key management for JWT operations."""

import logging
import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

logger = logging.getLogger(__name__)


class JWTKeyManager:
    """
    Manages RSA keys for JWT signing and verification.

    This class handles loading RSA keys from the filesystem for JWT operations.
    For verification-only services, only the public key needs to be loaded.
    For token-issuing services (like the monolith), both keys are required.

    Environment Variables:
        JWT_PUBLIC_KEY_PATH: Path to the RSA public key file.
        JWT_PRIVATE_KEY_PATH: Path to the RSA private key file.

    Example (verification-only service):
        >>> from moneta_auth import jwt_keys
        >>> jwt_keys.load_public_key()
        >>> assert jwt_keys.can_verify

    Example (token-issuing service):
        >>> from moneta_auth import jwt_keys
        >>> jwt_keys.load_keys()
        >>> assert jwt_keys.can_sign and jwt_keys.can_verify
    """

    def __init__(self) -> None:
        self._private_key: Optional[bytes] = None
        self._public_key: Optional[bytes] = None
        self._public_key_loaded: bool = False
        self._private_key_loaded: bool = False

    def load_public_key(self, path: Optional[str] = None) -> None:
        """
        Load the RSA public key from a file.

        Args:
            path: Path to the public key file. If not provided,
                  uses JWT_PUBLIC_KEY_PATH environment variable.

        Raises:
            FileNotFoundError: If the key file doesn't exist.
            ValueError: If the key file is not valid PEM format.
            RuntimeError: If no path is provided and env var is not set.
        """
        load_dotenv()

        key_path = path or os.getenv('JWT_PUBLIC_KEY_PATH')
        if not key_path:
            raise RuntimeError(
                "No public key path provided. Set JWT_PUBLIC_KEY_PATH "
                "environment variable or pass path argument."
            )

        self._load_key_file(key_path, is_private=False)
        logger.info(f"Loaded JWT public key from: {key_path}")

    def load_private_key(self, path: Optional[str] = None) -> None:
        """
        Load the RSA private key from a file.

        Args:
            path: Path to the private key file. If not provided,
                  uses JWT_PRIVATE_KEY_PATH environment variable.

        Raises:
            FileNotFoundError: If the key file doesn't exist.
            ValueError: If the key file is not valid PEM format.
            RuntimeError: If no path is provided and env var is not set.
        """
        load_dotenv()

        key_path = path or os.getenv('JWT_PRIVATE_KEY_PATH')
        if not key_path:
            raise RuntimeError(
                "No private key path provided. Set JWT_PRIVATE_KEY_PATH "
                "environment variable or pass path argument."
            )

        self._load_key_file(key_path, is_private=True)
        logger.info(f"Loaded JWT private key from: {key_path}")

    def load_keys(
        self,
        public_path: Optional[str] = None,
        private_path: Optional[str] = None
    ) -> None:
        """
        Load both RSA keys from files.

        This is a convenience method for token-issuing services that need
        both keys.

        Args:
            public_path: Path to public key (or uses JWT_PUBLIC_KEY_PATH env).
            private_path: Path to private key (or uses JWT_PRIVATE_KEY_PATH env).
        """
        self.load_public_key(public_path)
        self.load_private_key(private_path)

    def reload_keys(self) -> None:
        """
        Reload keys from the filesystem.

        This clears the current keys and reloads them. Useful for key rotation.
        Only reloads keys that were previously loaded.
        """
        was_public_loaded = self._public_key_loaded
        was_private_loaded = self._private_key_loaded

        self._public_key = None
        self._private_key = None
        self._public_key_loaded = False
        self._private_key_loaded = False

        if was_public_loaded:
            self.load_public_key()
        if was_private_loaded:
            self.load_private_key()

    def _load_key_file(self, path: str, is_private: bool) -> None:
        """Load and validate a key file."""
        key_path = Path(path)

        if not key_path.exists():
            raise FileNotFoundError(f"Key file not found: {path}")

        key_data = key_path.read_bytes()

        # Validate PEM format
        key_str = key_data.decode('utf-8')
        if is_private:
            if '-----BEGIN' not in key_str or 'PRIVATE KEY-----' not in key_str:
                raise ValueError(
                    f"Invalid private key format in {path}. "
                    "Expected PEM format with BEGIN/END PRIVATE KEY markers."
                )
            self._private_key = key_data
            self._private_key_loaded = True
        else:
            if '-----BEGIN' not in key_str or 'PUBLIC KEY-----' not in key_str:
                raise ValueError(
                    f"Invalid public key format in {path}. "
                    "Expected PEM format with BEGIN/END PUBLIC KEY markers."
                )
            self._public_key = key_data
            self._public_key_loaded = True

    @property
    def public_key(self) -> bytes:
        """
        Get the loaded public key.

        Returns:
            The RSA public key as bytes.

        Raises:
            RuntimeError: If the public key hasn't been loaded.
        """
        if self._public_key is None:
            raise RuntimeError(
                "Public key not loaded. Call load_public_key() or load_keys() first."
            )
        return self._public_key

    @property
    def private_key(self) -> bytes:
        """
        Get the loaded private key.

        Returns:
            The RSA private key as bytes.

        Raises:
            RuntimeError: If the private key hasn't been loaded.
        """
        if self._private_key is None:
            raise RuntimeError(
                "Private key not loaded. Call load_private_key() or load_keys() first."
            )
        return self._private_key

    @property
    def can_sign(self) -> bool:
        """Return True if the private key is loaded and signing is possible."""
        return self._private_key is not None

    @property
    def can_verify(self) -> bool:
        """Return True if the public key is loaded and verification is possible."""
        return self._public_key is not None

    @property
    def is_loaded(self) -> bool:
        """Return True if at least one key is loaded."""
        return self._public_key_loaded or self._private_key_loaded


# Module-level singleton instance
jwt_keys = JWTKeyManager()


def load_jwt_keys() -> None:
    """
    Convenience function to load both JWT keys.

    This function loads keys from environment variables:
    - JWT_PUBLIC_KEY_PATH
    - JWT_PRIVATE_KEY_PATH
    """
    jwt_keys.load_keys()
