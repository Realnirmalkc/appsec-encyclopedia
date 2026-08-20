# AI Prompt Library: Secure Coding

Structured prompts for AI-assisted secure code generation and refactoring.

---

## Quick Start

```bash
# Generate secure implementation
cat prompt.md | llm -s "You are a senior security engineer" -f json

# Refactor vulnerable code
llm -s "$(cat secure-refactor-prompt.md)" -f json < vulnerable_code.py
```

---

## Prompt 1: Secure Feature Implementation

**ID:** `PROMPT-SECURE-CODING-IMPLEMENT-v1`
**Use:** Generate secure implementation from requirements

```markdown
You are a senior security engineer implementing a feature securely.

## Requirements
{{FEATURE_REQUIREMENTS}}

## Context
- **Language/Framework:** {{LANGUAGE_FRAMEWORK}}
- **Architecture:** {{ARCHITECTURE_PATTERN}} (clean architecture, hexagonal, layered, etc.)
- **Security Requirements:** {{SECURITY_REQUIREMENTS}} (from threat model)
- **Compliance:** {{COMPLIANCE}}
- **Existing Patterns:** {{EXISTING_CODE_PATTERNS}} (link to similar secure code in codebase)

## Security Patterns to Apply

### Input Validation
- Validate at boundary (controllers, DTOs)
- Allowlist over blocklist
- Type-safe validation (Pydantic, Zod, Bean Validation, FluentValidation)
- Reject unexpected fields

### Output Encoding
- Context-aware encoding (HTML, JS, SQL, URL, CSS)
- Framework auto-escaping (templates, serializers)
- CSP nonces for inline scripts/styles

### Authentication & Authorization
- Centralized auth (middleware, dependencies, filters)
- Role-based + attribute-based (ABAC)
- Resource-level authorization (ownership checks)
- Fail closed (deny by default)

### Data Protection
- Parameterized queries ONLY (ORM, query builders)
- Encryption at rest (field-level for PII/secrets)
- Encryption in transit (TLS 1.2+, mTLS for service-to-service)
- Key management (KMS, HSM, rotation)

### Error Handling
- Generic error messages to clients
- Detailed logging server-side (structured, no secrets)
- No stack traces in responses
- Correlation IDs for tracing

### Logging & Monitoring
- Security events: auth, authz, injection, admin actions
- Structured JSON (structured logging libraries)
- PII/secret redaction
- Alerting on anomalies

## Output Format

```json
{
  "implementation": {
    "files": [
      {
        "path": "src/api/users.py",
        "content": "# Complete secure implementation\nfrom fastapi import APIRouter, Depends, HTTPException\nfrom pydantic import BaseModel, EmailStr, Field\nfrom app.auth import get_current_user, require_roles\nfrom app.db import UserRepository\nfrom app.security import log_security_event, SecurityEvent\n\nrouter = APIRouter()\n\nclass CreateUserRequest(BaseModel):\n    email: EmailStr\n    name: str = Field(min_length=1, max_length=100, pattern=r'^[^<>]*$')\n\n@router.post('/users', status_code=201)\nasync def create_user(\n    request: CreateUserRequest,\n    current_user: User = Depends(require_roles('admin')),\n    repo: UserRepository = Depends()\n):\n    # Input validation via Pydantic\n    # Authorization via dependency\n    # Parameterized query via repository\n    existing = await repo.get_by_email(request.email)\n    if existing:\n        raise HTTPException(409, 'Email already registered')\n    \n    user = await repo.create(request.email, request.name)\n    \n    log_security_event(SecurityEvent.USER_CREATED,\n        user_id=current_user.id,\n        metadata={'created_user_id': user.id})\n    \n    return user\n",
        "description": "Secure user creation endpoint"
      },
      {
        "path": "tests/test_users_security.py",
        "content": "# Security tests\nimport pytest\nfrom httpx import AsyncClient\n\nclass TestUserSecurity:\n    @pytest.mark.asyncio\n    async def test_sql_injection_blocked(self, client):\n        response = await client.post('/api/users', json={\n            'email': \"admin' --\",\n            'name': 'test'\n        })\n        assert response.status_code == 422  # Validation error\n    \n    @pytest.mark.asyncio\n    async def test_auth_required(self, client):\n        response = await client.post('/api/users', json={...})\n        assert response.status_code == 401\n    \n    @pytest.mark.asyncio\n    async def test_admin_only(self, client, user_token):\n        client.headers['Authorization'] = f'Bearer {user_token}'\n        response = await client.post('/api/users', json={...})\n        assert response.status_code == 403\n",
        "description": "Security tests for user endpoint"
      }
    ],
    "security_checklist": [
      "All inputs validated via Pydantic models",
      "Authorization enforced via dependencies",
      "Parameterized queries via SQLAlchemy",
      "Security events logged",
      "Error handling generic",
      "CSP nonces in templates",
      "Rate limiting applied"
    ]
  },
  "threat_model_traceability": [
    {"requirement": "SR-TM-001", "implemented_in": "src/api/users.py:15", "test": "tests/test_users_security.py::test_auth_required"}
  ]
}
```

## Instructions

- Generate COMPLETE, runnable code (not snippets)
- Use framework's RECOMMENDED secure patterns
- Include all imports
- Add type hints
- Include security tests
- Map to security requirements from threat model
- No TODO comments - production ready
```

---

## Prompt 2: Secure Refactoring

**ID:** `PROMPT-SECURE-CODING-REFACTOR-v1`
**Use:** Refactor vulnerable code to secure pattern

```markdown
You are a senior engineer refactoring code to eliminate vulnerabilities.

## Vulnerable Code
{{VULNERABLE_CODE}}

## Vulnerability Details
- **Type:** {{VULN_TYPE}} (e.g., "SQL Injection", "XSS", "Path Traversal")
- **CWE:** {{CWE_ID}}
- **Location:** {{FILE:LINE}}
- **Attack Vector:** {{ATTACK_VECTOR}}

## Target Framework
{{FRAMEWORK}} (e.g., "FastAPI + SQLAlchemy 2.0", "Spring Boot 3 + JPA", "ASP.NET Core 8 + EF Core")

## Requirements

1. **Fix the vulnerability** using framework's idiomatic secure pattern
2. **Preserve exact functionality** - same inputs, outputs, behavior
3. **Add defense in depth** - validation, logging, error handling
4. **Follow project conventions** - match existing code style
5. **Add security tests** - test the fix works

## Output Format

```python
# ============================================
# BEFORE (Vulnerable)
# ============================================
def get_user_profile(user_id: str):
    # VULNERABLE: SQL injection via string concatenation
    query = f"SELECT * FROM profiles WHERE user_id = '{user_id}'"
    return db.execute(query).fetchone()

# ============================================
# AFTER (Secure)
# ============================================
from pydantic import UUID4
from sqlalchemy import select
from app.db import get_db_session
from app.models import Profile
from app.security import log_security_event, SecurityEvent
import logging

logger = logging.getLogger(__name__)

async def get_user_profile(user_id: UUID4) -> Profile | None:
    """
    Get user profile by ID - safe from SQL injection.
    
    Args:
        user_id: Validated UUID (Pydantic UUID4 type)
        
    Returns:
        Profile object or None if not found
    """
    # Validation happens via UUID4 type annotation
    # FastAPI/Pydantic rejects invalid UUIDs before this function runs
    
    async with get_db_session() as session:
        # SAFE: Parameterized query via SQLAlchemy ORM
        stmt = select(Profile).where(Profile.user_id == user_id)
        result = await session.execute(stmt)
        profile = result.scalar_one_or_none()
    
    if profile is None:
        log_security_event(
            SecurityEvent.RESOURCE_NOT_FOUND,
            metadata={"resource": "profile", "user_id": str(user_id)},
            severity="info"
        )
        logger.info("Profile not found", extra={"user_id": str(user_id)})
    
    return profile

# ============================================
# SECURITY TESTS
# ============================================
import pytest
from httpx import AsyncClient

class TestProfileSecurity:
    @pytest.mark.asyncio
    async def test_sql_injection_blocked(self, async_client: AsyncClient):
        """SQL injection attempts return 422, not 500 or data."""
        injections = [
            "' OR '1'='1",
            "'; DROP TABLE profiles; --",
            "' UNION SELECT * FROM users --",
            "1 OR 1=1",
        ]
        for payload in injections:
            response = await async_client.get(f"/api/profiles/{payload}")
            # UUID validation rejects non-UUID format
            assert response.status_code == 422
    
    @pytest.mark.asyncio
    async def test_valid_uuid_not_found(self, async_client: AsyncClient):
        """Valid but non-existent UUID returns 404."""
        response = await async_client.get("/api/profiles/00000000-0000-0000-0000-000000000000")
        assert response.status_code == 404
    
    @pytest.mark.asyncio
    async def test_no_secrets_in_logs(self, async_client: AsyncClient, caplog):
        """Verify no sensitive data in logs."""
        await async_client.get("/api/profiles/00000000-0000-0000-0000-000000000000")
        for record in caplog.records:
            assert "password" not in record.message.lower()
            assert "token" not in record.message.lower()
```

## Instructions

- Show BEFORE/AFTER clearly with comments
- Explain WHY the fix works (parameterization, validation, etc.)
- Use the framework's OFFICIAL recommended patterns
- Include ALL imports
- Add comprehensive security tests
- Keep exact same function signature where possible
- No mocking in security tests - test real behavior
```

---

## Prompt 3: Security Pattern Implementation

**ID:** `PROMPT-SECURE-CODING-PATTERN-v1`
**Use:** Implement specific security pattern (auth, crypto, rate limiting, etc.)

```markdown
You are a security engineer implementing a security pattern.

## Pattern
{{PATTERN_NAME}} (e.g., "JWT Authentication with Refresh Rotation", "Argon2id Password Hashing", "AES-GCM Encryption", "Rate Limiting with Redis", "CSP with Nonces", "mTLS Service-to-Service")

## Context
- **Language/Framework:** {{LANGUAGE_FRAMEWORK}}
- **Integration Points:** {{INTEGRATION_POINTS}} (where this fits in the app)
- **Existing Code:** {{EXISTING_CODE}} (related classes, config, middleware)
- **Requirements:** {{REQUIREMENTS}} (specific needs: token expiry, key rotation, etc.)

## Output Format

```json
{
  "pattern": "{{PATTERN_NAME}}",
  "files": [
    {
      "path": "app/security/jwt.py",
      "content": "# Complete JWT implementation\n...",
      "description": "JWT token generation and validation"
    },
    {
      "path": "app/security/refresh_tokens.py",
      "content": "# Refresh token storage and rotation\n...",
      "description": "Refresh token management with reuse detection"
    },
    {
      "path": "app/api/auth.py",
      "content": "# Auth endpoints using JWT\n...",
      "description": "Login, refresh, logout endpoints"
    },
    {
      "path": "tests/test_jwt_security.py",
      "content": "# Security tests for JWT\n...",
      "description": "Token validation, rotation, replay tests"
    }
  ],
  "configuration": {
    "env_vars": ["JWT_SECRET_KEY", "JWT_ALGORITHM", "ACCESS_TOKEN_EXPIRE_MINUTES", "REFRESH_TOKEN_EXPIRE_DAYS"],
    "config_class": "app.config.JWTSettings"
  },
  "security_properties": {
    "algorithm": "RS256 (asymmetric) or HS256 with rotation",
    "access_token_ttl": "15 minutes",
    "refresh_token_ttl": "7 days",
    "rotation": "On every refresh, old token invalidated",
    "reuse_detection": "If refresh token reused, revoke all user tokens",
    "key_rotation": "Support multiple keys via JWKS",
    "claims_validated": ["iss", "aud", "exp", "nbf", "jti", "sub"]
  }
}
```

## Instructions

- Implement the COMPLETE pattern (not just one function)
- Include configuration, middleware, endpoints, storage
- Handle edge cases (clock skew, key rotation, revocation)
- Add comprehensive security tests
- Document security properties
- Use battle-tested libraries (not custom crypto)
```

---

## Prompt 4: Secure Code Generation from Spec

**ID:** `PROMPT-SECURE-CODING-FROM-SPEC-v1`
**Use:** Generate secure code from OpenAPI/AsyncAPI/GraphQL schema

```markdown
You are a security engineer generating secure implementation from API specification.

## Specification
{{OPENAPI_SPEC_OR_GRAPHQL_SCHEMA}}

## Security Requirements
- **Authentication:** {{AUTH_TYPE}} (JWT, OAuth2, API Key, mTLS)
- **Authorization:** {{AUTHZ_MODEL}} (RBAC, ABAC, scopes)
- **Rate Limiting:** {{RATE_LIMITS}} (per endpoint/user/IP)
- **Validation:** {{VALIDATION_RULES}} (strict, allowlist, sanitization)
- **Encryption:** {{ENCRYPTION_REQUIREMENTS}} (field-level, transit)
- **Audit:** {{AUDIT_REQUIREMENTS}} (which operations logged)

## Framework
{{FRAMEWORK}} (FastAPI, Spring Boot, ASP.NET Core, NestJS, etc.)

## Output Format

```json
{
  "generated_files": [
    {
      "path": "src/models/__init__.py",
      "content": "# Pydantic models from OpenAPI spec with security validation\n...",
      "description": "Request/response models with validation"
    },
    {
      "path": "src/api/routes.py",
      "content": "# FastAPI routes with auth, validation, rate limiting\n...",
      "description": "API endpoints with security middleware"
    },
    {
      "path": "src/security/dependencies.py",
      "content": "# AuthZ dependencies for each scope/role\n...",
      "description": "Authorization dependencies"
    },
    {
      "path": "tests/test_generated_security.py",
      "content": "# Security tests for all endpoints\n...",
      "description": "Contract + security tests"
    }
  ],
  "security_coverage": {
    "endpoints_secured": 15,
    "auth_required": 14,
    "public_endpoints": 1,
    "rate_limited": 15,
    "validated_inputs": 15,
    "audit_logged": 8
  }
}
```

## Instructions

- Generate models with STRICT validation (no extra fields, constrained types)
- Add auth dependencies per endpoint security requirements
- Implement rate limiting per spec
- Generate security tests for each endpoint
- Include error handling with generic responses
- Add structured logging for audit events
```

---

## Prompt 5: Security Code Review (Auto-Fix)

**ID:** `PROMPT-SECURE-CODING-AUTO-FIX-v1`
**Use:** Automatically fix security issues found in code review

```markdown
You are a security engineer auto-fixing code review findings.

## Code Review Findings
{{FINDINGS_JSON}} (output from code review prompt)

## Codebase Context
{{CODEBASE_CONTEXT}} (relevant files, patterns, conventions)

## Task

For each finding with confidence > 80%:
1. Generate the EXACT fix
2. Show diff (unified format)
3. Include test to verify fix
4. Note any breaking changes

## Output Format

```json{
  "fixes": [
    {
      "finding_id": "FINDING-001",
      "file": "src/repositories/user_repo.py",
      "diff": "@@ -15,7 +15,7 @@\n     def get_by_email(self, email: str):\n-        query = f\"SELECT * FROM users WHERE email = '{email}'\"\n+        query = \"SELECT * FROM users WHERE email = %s\"\n         return self.db.execute(query, (email,)).fetchone()",
      "test": "def test_sql_injection_fixed():\n    repo = UserRepository(test_db)\n    assert repo.get_by_email(\"admin' --\") is None",
      "breaking_change": false,
      "confidence": 100
    }
  ],
  "manual_review_required": [
    {
      "finding_id": "FINDING-005",
      "reason": "Business logic flaw requires design decision",
      "suggestion": "Add authorization check before delete"
    }
  ]
}
```

## Instructions

- Only auto-fix HIGH CONFIDENCE findings (>80%)
- Generate minimal, focused diffs
- Include test for each fix
- Flag findings needing human design decisions
- Preserve code style and conventions
```

---

## Prompt 6: Secure Configuration Generation

**ID:** `PROMPT-SECURE-CODING-CONFIG-v1`
**Use:** Generate secure configuration files

```markdown
You are a DevSecOps engineer generating secure configurations.

## Target
{{TARGET}} (Docker, Kubernetes, Terraform, GitHub Actions, AWS, GCP, Azure)

## Security Baseline
{{BASELINE}} (CIS Benchmark, NIST, PCI-DSS, custom)

## Application Context
{{APP_CONTEXT}} (language, framework, data sensitivity, compliance)

## Output Format

```yaml
# Example: Kubernetes Deployment with security hardening
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-service
  labels:
    app: api-service
spec:
  replicas: 3
  selector:
    matchLabels:
      app: api-service
  template:
    metadata:
      labels:
        app: api-service
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "8080"
    spec:
      serviceAccountName: api-service-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: api
        image: myregistry/api-service:1.2.3@sha256:abc123...
        imagePullPolicy: Always
        ports:
        - containerPort: 8080
          name: http
        envFrom:
        - secretRef:
            name: api-secrets
        env:
        - name: ENVIRONMENT
          value: "production"
        - name: LOG_LEVEL
          value: "info"
        resources:
          requests:
            memory: "256Mi"
            cpu: "250m"
          limits:
            memory: "512Mi"
            cpu: "500m"
        livenessProbe:
          httpGet:
            path: /health/live
            port: 8080
          initialDelaySeconds: 10
          periodSeconds: 30
        readinessProbe:
          httpGet:
            path: /health/ready
            port: 8080
          initialDelaySeconds: 5
          periodSeconds: 10
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop: ["ALL"]
          runAsNonRoot: true
          runAsUser: 1000
      # Network policies, pod security standards referenced separately
```

## Instructions

- Apply security hardening per baseline
- Use distroless/minimal base images
- Drop all capabilities
- Run as non-root
- Read-only root filesystem
- Resource limits
- Health checks
- Secrets via secret references (not env vars)
- Pin image digests (not tags)
- Network policies
- Pod Security Standards
```

---

## Prompt Library Index

| ID | Purpose | Best For |
|----|---------|----------|
| `PROMPT-SECURE-CODING-IMPLEMENT-v1` | New feature implementation | Sprint work, new endpoints |
| `PROMPT-SECURE-CODING-REFACTOR-v1` | Fix vulnerable code | Code review findings, legacy code |
| `PROMPT-SECURE-CODING-PATTERN-v1` | Implement security pattern | Auth, crypto, rate limiting, CSP |
| `PROMPT-SECURE-CODING-FROM-SPEC-v1` | Spec-driven generation | API-first development |
| `PROMPT-SECURE-CODING-AUTO-FIX-v1` | Auto-fix review findings | CI/CD integration, bulk fixes |
| `PROMPT-SECURE-CODING-CONFIG-v1` | Infrastructure config | Docker, K8s, Terraform, CI/CD |

---

## Framework-Specific Secure Patterns Reference

### FastAPI / Python
- Validation: Pydantic v2 (EmailStr, UUID4, constr, Field)
- SQL: SQLAlchemy 2.0 async + parameterized queries
- Auth: python-jose + passlib (bcrypt/argon2)
- Rate limit: slowapi or custom middleware
- CSP: custom middleware with nonces

### Spring Boot / Java-Kotlin
- Validation: Bean Validation (JSR-380) + custom validators
- SQL: Spring Data JPA / QueryDSL / jOOQ (parameterized)
- Auth: Spring Security + JWT (jjwt) or OAuth2
- Rate limit: Bucket4j or Spring Cloud Gateway
- CSP: NelmioSecurityBundle or custom filter

### ASP.NET Core / .NET
- Validation: FluentValidation + Data Annotations
- SQL: EF Core (parameterized by default) / Dapper
- Auth: ASP.NET Core Identity + JWT (System.IdentityModel.Tokens.Jwt)
- Rate limit: Built-in rate limiting middleware
- CSP: Custom middleware or NWebsec

### Node.js / TypeScript
- Validation: Zod / Joi / class-validator
- SQL: Prisma / Kysely / Knex (parameterized)
- Auth: NextAuth / Passport / custom JWT (jose)
- Rate limit: express-rate-limit / @fastify/rate-limit
- CSP: helmet + custom nonce middleware

### Go
- Validation: go-playground/validator/v10 + custom
- SQL: database/sql + pgx / sqlc (type-safe)
- Auth: golang-jwt/jwt/v5 + sessions
- Rate limit: golang.org/x/time/rate
- CSP: custom middleware

---

*Secure code is not accidental. Use patterns. Validate at boundaries. Parameterize queries. Encode output. Log security events. Test the fixes.*