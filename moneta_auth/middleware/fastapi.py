"""FastAPI/Starlette middleware for JWT authentication."""

import fnmatch
import logging
from typing import Optional

from jose import JWTError

from moneta_auth.enums import ActivationStatus
from moneta_auth.jwt.keys import JWTKeyManager, jwt_keys
from moneta_auth.jwt.tokens import verify_access_token

logger = logging.getLogger(__name__)

# These imports are optional - only available when FastAPI/Starlette is installed
try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.types import ASGIApp
    STARLETTE_AVAILABLE = True
except ImportError:
    STARLETTE_AVAILABLE = False
    # Create placeholder types
    BaseHTTPMiddleware = object  # type: ignore
    Request = object  # type: ignore
    JSONResponse = object  # type: ignore
    ASGIApp = object  # type: ignore


# Default paths that bypass authentication
DEFAULT_EXCLUDED_PATHS = [
    '/',
    '/health',
    '/healthz',
    '/ready',
    '/openapi.json',
    '/docs',
    '/docs/*',
    '/redoc',
    '/redoc/*',
]


class JWTAuthMiddleware(BaseHTTPMiddleware):  # type: ignore
    """
    FastAPI/Starlette middleware for JWT authentication.

    This middleware:
    1. Extracts the JWT from the Authorization header
    2. Verifies the token signature using the public key
    3. Validates the account status
    4. Attaches TokenClaims to request.state.token_claims

    NO DATABASE ACCESS - all authorization data comes from JWT claims.

    Attributes:
        excluded_paths: List of path patterns that bypass authentication.
        key_manager: JWTKeyManager instance for token verification.

    Example:
        >>> from fastapi import FastAPI
        >>> from moneta_auth import JWTAuthMiddleware, jwt_keys
        >>>
        >>> app = FastAPI()
        >>> jwt_keys.load_public_key()
        >>> app.add_middleware(
        ...     JWTAuthMiddleware,
        ...     excluded_paths=["/", "/health", "/v1/auth/login"]
        ... )
    """

    def __init__(
        self,
        app: ASGIApp,
        excluded_paths: Optional[list[str]] = None,
        key_manager: Optional[JWTKeyManager] = None
    ) -> None:
        """
        Initialize the JWT authentication middleware.

        Args:
            app: The ASGI application to wrap.
            excluded_paths: List of path patterns to exclude from authentication.
                           Supports glob patterns (e.g., "/api/public/*").
                           Defaults to common paths like /health, /docs, etc.
            key_manager: Custom JWTKeyManager instance. Uses global singleton if None.

        Raises:
            ImportError: If Starlette is not installed.
        """
        if not STARLETTE_AVAILABLE:
            raise ImportError(
                "Starlette/FastAPI is required for JWTAuthMiddleware. "
                "Install with: pip install moneta-auth[fastapi]"
            )

        super().__init__(app)
        self.excluded_paths = excluded_paths or DEFAULT_EXCLUDED_PATHS.copy()
        self.key_manager = key_manager or jwt_keys

    async def dispatch(self, request: Request, call_next):
        """
        Process an incoming request.

        Args:
            request: The incoming HTTP request.
            call_next: The next middleware or route handler.

        Returns:
            The HTTP response.
        """
        path = request.url.path

        # Skip authentication for excluded paths
        if self._is_path_excluded(path):
            logger.debug(f"Path {path} is excluded from authentication")
            return await call_next(request)

        # Extract Authorization header
        auth_header = request.headers.get('Authorization')
        if not auth_header:
            logger.debug(f"Missing Authorization header for {path}")
            return JSONResponse(
                status_code=401,
                content={"detail": "Missing Authorization header"}
            )

        if not auth_header.startswith('Bearer '):
            logger.debug(f"Invalid Authorization header format for {path}")
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid Authorization header format. Expected 'Bearer <token>'"}
            )

        token = auth_header[7:]  # Remove "Bearer " prefix

        try:
            # Verify token and get claims
            claims = verify_access_token(token, self.key_manager)

            # Check account status
            if claims.account_status != ActivationStatus.ACTIVE:
                logger.warning(
                    f"Access denied for user {claims.user_id}: "
                    f"account status is {claims.account_status}"
                )
                return JSONResponse(
                    status_code=403,
                    content={"detail": f"Account is {claims.account_status.value.lower()}"}
                )

            # Attach claims to request state
            request.state.token_claims = claims

            # Also provide convenience attributes for easy access
            request.state.user_id = claims.user_id
            request.state.role = claims.role
            request.state.company_id = claims.company_id
            request.state.permissions = claims.permissions

            logger.debug(
                f"Authenticated request from user {claims.user_id} "
                f"(role={claims.role.value}) to {path}"
            )

        except JWTError as e:
            logger.warning(f"Token verification failed for {path}: {e}")
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or expired token"}
            )
        except RuntimeError as e:
            # Key not loaded
            logger.error(f"JWT key not configured: {e}")
            return JSONResponse(
                status_code=500,
                content={"detail": "Authentication service misconfigured"}
            )
        except Exception as e:
            logger.error(f"Unexpected error in JWT middleware: {e}", exc_info=True)
            return JSONResponse(
                status_code=500,
                content={"detail": "Authentication error"}
            )

        return await call_next(request)

    def _is_path_excluded(self, path: str) -> bool:
        """
        Check if a path should bypass authentication.

        Args:
            path: The request path to check.

        Returns:
            True if the path matches any exclusion pattern.
        """
        for pattern in self.excluded_paths:
            if fnmatch.fnmatch(path, pattern):
                return True
        return False

    def add_excluded_path(self, path: str) -> None:
        """
        Add a path pattern to the exclusion list.

        Args:
            path: Path pattern to exclude (supports glob patterns).
        """
        if path not in self.excluded_paths:
            self.excluded_paths.append(path)

    def remove_excluded_path(self, path: str) -> None:
        """
        Remove a path pattern from the exclusion list.

        Args:
            path: Path pattern to remove.
        """
        if path in self.excluded_paths:
            self.excluded_paths.remove(path)
