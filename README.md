# Moneta Auth

Distributed authentication and authorization package for Moneta services.

## Features

- **JWT Token Management**: RS256-signed tokens with expanded claims
- **Password Security**: Bcrypt hashing with strength validation
- **Role-Based Access Control (RBAC)**: Flexible permission system
- **FastAPI Middleware**: Automatic token verification and user context
- **No Database Required**: All authorization data in JWT claims

## Installation

```bash
# Basic installation
pip install moneta-auth

# With FastAPI support
pip install moneta-auth[fastapi]

# Development
pip install moneta-auth[dev]
```

## Quick Start

### Token-Issuing Service (Monolith)

```python
from moneta_auth import (
    jwt_keys,
    create_access_token,
    get_permissions_for_role,
    UserRole,
    ActivationStatus,
)

# Load RSA keys (both public and private)
jwt_keys.load_keys()

# Create a token for a user
permissions = get_permissions_for_role(user.role)
token = create_access_token(
    user_id=str(user.id),
    role=user.role,
    company_id=str(user.company_id),
    permissions=list(permissions),
    account_status=user.account_status,
)
```

### Verification-Only Service

```python
from fastapi import FastAPI
from moneta_auth import jwt_keys, JWTAuthMiddleware

app = FastAPI()

# Load only the public key
jwt_keys.load_public_key()

# Add authentication middleware
app.add_middleware(
    JWTAuthMiddleware,
    excluded_paths=["/", "/health", "/v1/public/*"]
)
```

### Permission Checking

```python
from fastapi import Depends, APIRouter
from moneta_auth import (
    has_permission,
    require_role,
    Permission,
    PermissionVerb as Verb,
    PermissionEntity as Entity,
    UserRole,
)

router = APIRouter()

# Check specific permissions
@router.get("/users")
async def get_all_users(
    _=Depends(has_permission([Permission(Verb.VIEW, Entity.ALL_USERS)]))
):
    return {"users": [...]}

# Check role
@router.post("/admin/action")
async def admin_action(
    _=Depends(require_role([UserRole.ADMIN]))
):
    return {"status": "done"}
```

### Accessing User Claims

```python
from fastapi import Request, Depends
from moneta_auth import get_current_claims, TokenClaims

@router.get("/me")
async def get_current_user(
    claims: TokenClaims = Depends(get_current_claims())
):
    return {
        "user_id": claims.user_id,
        "role": claims.role.value,
        "company_id": claims.company_id,
        "permissions": claims.permissions,
    }

# Or access directly from request state
@router.get("/profile")
async def get_profile(request: Request):
    user_id = request.state.user_id
    role = request.state.role
    return {"user_id": user_id, "role": role.value}
```

## JWT Token Structure

Tokens contain the following claims:

```json
{
  "sub": "user-uuid",
  "role": "BUYER",
  "company_id": "company-uuid",
  "permissions": ["VIEW.COMPANY", "VIEW.INSTRUMENT"],
  "account_status": "ACTIVE",
  "iat": 1703347200,
  "exp": 1703348100,
  "jti": "unique-token-id"
}
```

## Environment Variables

| Variable | Description | Required By |
|----------|-------------|-------------|
| `JWT_PUBLIC_KEY_PATH` | Path to RSA public key | All services |
| `JWT_PRIVATE_KEY_PATH` | Path to RSA private key | Token issuer only |

## Docker Configuration

```yaml
services:
  monolith:
    volumes:
      - ./keys/jwt_private.pem:/app/keys/jwt_private.pem:ro
      - ./keys/jwt_public.pem:/app/keys/jwt_public.pem:ro
    environment:
      - JWT_PRIVATE_KEY_PATH=/app/keys/jwt_private.pem
      - JWT_PUBLIC_KEY_PATH=/app/keys/jwt_public.pem

  service-a:
    volumes:
      - ./keys/jwt_public.pem:/app/keys/jwt_public.pem:ro
    environment:
      - JWT_PUBLIC_KEY_PATH=/app/keys/jwt_public.pem
```

## Available Roles

| Role | Description |
|------|-------------|
| `ADMIN` | Full platform access, can manage users and roles |
| `ISSUER` | Can manage their company and instruments |
| `BUYER` | Can view companies and instruments |
| `SELLER` | Can view companies and instruments |

## Password Utilities

```python
from moneta_auth import encrypt_password, verify_password, is_password_strong

# Hash a password
hashed = encrypt_password("my_secure_password")

# Verify a password
is_valid = verify_password("my_secure_password", hashed)

# Check password strength
is_strong, issues = is_password_strong("weak")
# is_strong: False
# issues: ['Password must be at least 8 characters', ...]
```

## API Reference

### Enums

- `UserRole`: ADMIN, BUYER, SELLER, ISSUER
- `PermissionVerb`: VIEW, CREATE, UPDATE, DELETE, ASSIGN
- `PermissionEntity`: USER, COMPANY, COMPANY_ADDRESS, ROLE, ALL_DATA, ALL_USERS, ALL_ROLES, INSTRUMENT
- `ActivationStatus`: ACTIVE, INACTIVE, PENDING, SUSPENDED, DISABLED, DELETED, BANNED, LOCKED, AWAITING_APPROVAL, REJECTED, ARCHIVED, UNVERIFIED

### JWT Functions

- `create_access_token()`: Create a signed JWT token
- `verify_access_token()`: Verify and parse a JWT token
- `get_unverified_claims()`: Extract claims without verification (debug only)

### RBAC Functions

- `has_permission()`: FastAPI dependency for permission checking
- `require_role()`: FastAPI dependency for role checking
- `require_active_account()`: FastAPI dependency for account status checking
- `get_permissions_for_role()`: Get permission strings for a role
- `role_has_permission()`: Check if a role has a specific permission

### Classes

- `TokenClaims`: Dataclass representing parsed JWT claims
- `Permission`: Dataclass representing a verb-entity permission pair
- `JWTKeyManager`: RSA key management for JWT operations
- `JWTAuthMiddleware`: FastAPI middleware for authentication

## License

Copyright (c) 2025 Aleksandr Timokhin. All rights reserved.
