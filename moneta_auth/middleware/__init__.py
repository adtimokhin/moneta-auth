"""Authentication middleware for web frameworks."""

try:
    from moneta_auth.middleware.fastapi import JWTAuthMiddleware, DEFAULT_EXCLUDED_PATHS
    __all__ = ["JWTAuthMiddleware", "DEFAULT_EXCLUDED_PATHS"]
except ImportError:
    # FastAPI/Starlette not installed
    __all__ = []
