# Python Security

Secure patterns for FastAPI, Django, Flask, and the Python ecosystem.

---

## Quick Wins

```bash
# 1. Pin dependencies
pip install pip-tools
pip-compile requirements.in  # Generates pinned requirements.txt
pip-sync  # Installs exactly what's in lockfile

# 2. Scan for vulnerabilities
pip install pip-audit
pip-audit -r requirements.txt

# 3. Type checking (catches bugs)
pip install mypy
mypy --strict .

# 4. Security linting
pip install bandit
bandit -r . -f json -o bandit-report.json

# 5. Secrets detection
pip install trufflehog
trufflehog filesystem . --json
```

---

## FastAPI (Modern, Recommended)

### Secure App Factory

```python
# main.py
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
import structlog

from app.config import settings
from app.db import init_db, close_db
from app.security import (
    rate_limiter, cors_config, security_headers_middleware,
    log_security_event, SecurityEvent
)
from app.api import router as api_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await close_db()

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    debug=settings.DEBUG,  # False in production
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
    openapi_url="/openapi.json" if settings.DEBUG else None,
    lifespan=lifespan,
)

# Security middleware (order matters!)
app.middleware("http")(security_headers_middleware)
app.add_middleware(CORSMiddleware, **cors_config)

# Rate limiting
app.state.limiter = rate_limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Global exception handler - no info leakage
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    structlog.get_logger("errors").error(
        "unhandled_exception",
        path=request.url.path,
        method=request.method,
        error_type=type(exc).__name__,
    )
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"}
    )

# Security event logging middleware
@app.middleware("http")
async def security_logging_middleware(request: Request, call_next):
    # Log auth attempts
    if request.url.path.startswith("/api/auth/"):
        # Extract and log after response
        pass
    
    response = await call_next(request)
    return response

app.include_router(api_router, prefix="/api/v1")
```

### Dependency Injection for Security

```python
# app/auth/dependencies.py
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession
from jose import jwt, JWTError

from app.db import get_db
from app.models import User
from app.config import settings
from app.security import hash_password, verify_password

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
http_bearer = HTTPBearer(auto_error=False)

async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db)
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = jwt.decode(
            token, 
            settings.JWT_SECRET_KEY, 
            algorithms=[settings.JWT_ALGORITHM],
            audience=settings.JWT_AUDIENCE,
            issuer=settings.JWT_ISSUER
        )
        user_id: str = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise credentials_exception
    
    return user

def require_roles(*allowed_roles: str):
    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )
        return current_user
    return role_checker

def require_ownership_or_admin(resource_user_id: str):
    def ownership_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.id != resource_user_id and current_user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied"
            )
        return current_user
    return ownership_checker
```

### Pydantic Validation (Input Sanitization)

```python
# app/schemas.py
from pydantic import BaseModel, EmailStr, Field, field_validator, StringConstraints
from typing import Annotated, Optional
from datetime import datetime
import re

# Reusable constrained types
SafeString = Annotated[str, StringConstraints(
    strip_whitespace=True,
    min_length=1,
    max_length=1000,
    pattern=r'^[^<>]*$'  # No angle brackets (basic XSS prevention)
)]

class UserCreate(BaseModel):
    email: EmailStr
    password: Annotated[str, StringConstraints(min_length=12, max_length=128)]
    name: SafeString
    
    @field_validator('password')
    @classmethod
    def password_complexity(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Must contain uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Must contain lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Must contain number')
        if not re.search(r'[!@#$%^&*]', v):
            raise ValueError('Must contain special character')
        return v
    
    @field_validator('name')
    @classmethod
    def name_no_html(cls, v: str) -> str:
        # Additional sanitization
        return re.sub(r'<[^>]*>', '', v)

class UserUpdate(BaseModel):
    name: Optional[SafeString] = None
    email: Optional[EmailStr] = None
```

### SQLAlchemy 2.0 (Async, Parameterized by Default)

```python
# app/db/models.py
from sqlalchemy import String, Text, DateTime, func, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.base import Base
import uuid
from datetime import datetime

class User(Base):
    __tablename__ = "users"
    
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20), default="user", index=True)
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), onupdate=func.now())
    
    # Relationships
    orders: Mapped[list["Order"]] = relationship(back_populates="user")
    
    __table_args__ = (
        Index('ix_users_email_active', 'email', 'is_active'),
    )

class Order(Base):
    __tablename__ = "orders"
    
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    total: Mapped[int] = mapped_column()  # Store in cents
    status: Mapped[str] = mapped_column(String(20), default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    
    user: Mapped["User"] = relationship(back_populates="orders")
```

```python
# app/repositories/user_repo.py
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.models import User

class UserRepository:
    def __init__(self, session: AsyncSession):
        self.session = session
    
    async def create(self, email: str, password_hash: str, name: str) -> User:
        user = User(email=email, password_hash=password_hash, name=name)
        self.session.add(user)
        await self.session.commit()
        await self.session.refresh(user)
        return user
    
    async def get_by_email(self, email: str) -> User | None:
        stmt = select(User).where(User.email == email)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()
    
    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return await self.session.get(User, user_id)
    
    # Parameterized query - SAFE from SQL injection
    async def search(self, query: str, limit: int = 20) -> list[User]:
        stmt = select(User).where(
            User.email.ilike(f"%{query}%") | User.name.ilike(f"%{query}%")
        ).limit(limit)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
```

---

## Django (If You Must)

### Secure Settings

```python
# config/settings/production.py
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = False

ALLOWED_HOSTS = os.environ["ALLOWED_HOSTS"].split(",")

# Security middleware order matters!
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Custom security middleware
    "app.security.middleware.SecurityHeadersMiddleware",
    "app.security.middleware.CSPMiddleware",
]

# HTTPS
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_BROWSER_XSS_FILTER = True
SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"

# Cookies
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 3600
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"

# CSP via django-csp
CSP_DEFAULT_SRC = ("'self'",)
CSP_SCRIPT_SRC = ("'self'",)
CSP_STYLE_SRC = ("'self'",)
CSP_IMG_SRC = ("'self'", "data:", "https:")
CSP_FONT_SRC = ("'self'",)
CSP_CONNECT_SRC = ("'self'",)
CSP_FRAME_ANCESTORS = ("'none'",)
CSP_BASE_URI = ("'self'",)
CSP_FORM_ACTION = ("'self'",)
CSP_OBJECT_SRC = ("'none'",)
CSP_UPGRADE_INSECURE_REQUESTS = True

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Logging - structured, no secrets
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {
            "()": "pythonjsonlogger.jsonlogger.JsonFormatter",
            "format": "%(asctime)s %(levelname)s %(name)s %(message)s",
        },
    },
    "filters": {
        "require_debug_false": {"()": "django.utils.log.RequireDebugFalse"},
        "redact_secrets": {"()": "app.security.logging.SecretRedactionFilter"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json",
            "filters": ["redact_secrets"],
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
    "loggers": {
        "security": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        },
    },
}
```

---

## Testing Security

```python
# tests/security/test_python_security.py
import pytest
from httpx import AsyncClient

class TestPythonSecurity:
    
    @pytest.mark.asyncio
    async def test_sql_injection_blocked(self, async_client: AsyncClient):
        response = await async_client.post("/api/v1/auth/login", json={
            "email": "admin' --",
            "password": "anything"
        })
        assert response.status_code == 401
    
    @pytest.mark.asyncio
    async def test_xss_payload_sanitized(self, async_client: AsyncClient):
        response = await async_client.post("/api/v1/comments", json={
            "text": "<script>alert(1)</script>"
        })
        assert "<script>" not in response.json().get("text", "")
    
    @pytest.mark.asyncio
    async def test_rate_limiting_on_auth(self, async_client: AsyncClient):
        for _ in range(5):
            await async_client.post("/api/v1/auth/login", json={"email": "x", "password": "x"})
        response = await async_client.post("/api/v1/auth/login", json={"email": "x", "password": "x"})
        assert response.status_code == 429
    
    @pytest.mark.asyncio
    async def test_csp_header_present(self, async_client: AsyncClient):
        response = await async_client.get("/")
        assert "Content-Security-Policy" in response.headers
        assert "nonce-" in response.headers["Content-Security-Policy"]
    
    @pytest.mark.asyncio
    async def test_no_secrets_in_logs(self, caplog):
        import structlog
        logger = structlog.get_logger("test")
        logger.info("payment", card_number="4111111111111111")
        # Check redacted
        for record in caplog.records:
            assert "4111111111111111" not in record.message
```

---

## Django ORM Security

```python
# Safe by default - parameterized queries
User.objects.filter(email=user_input)  # Safe

# DANGEROUS - raw() with string interpolation
User.objects.raw(f"SELECT * FROM users WHERE email = '{user_input}'")  # VULNERABLE

# SAFE - raw() with parameters
User.objects.raw("SELECT * FROM users WHERE email = %s", [user_input])

# Safe - extra() with params (deprecated but still used)
User.objects.extra(where=["email = %s"], params=[user_input])
```

---

## Further Reading

- [FastAPI Security](https://fastapi.tiangolo.com/tutorial/security/)
- [Django Security](https://docs.djangoproject.com/en/stable/topics/security/)
- [SQLAlchemy 2.0](https://docs.sqlalchemy.org/en/20/)
- [Pydantic](https://docs.pydantic.dev/)
- [Bandit](https://bandit.readthedocs.io/) - Python security linter

---

*Python makes secure coding easy — if you use the right tools. Type hints, Pydantic, SQLAlchemy ORM, structured logging. The ecosystem has your back.*