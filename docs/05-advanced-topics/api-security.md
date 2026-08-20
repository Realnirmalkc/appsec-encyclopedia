# API Security

Securing REST, GraphQL, gRPC, and WebSocket APIs.

---

## Quick Wins

```bash
# 1. Generate OpenAPI spec with security annotations
# 2. Contract testing in CI
# 3. Rate limiting per client
# 4. Schema validation on every request
# 5. API gateway with WAF
```

---

## REST API Security

### OpenAPI 3.1 with Security

```yaml
# openapi.yaml
openapi: 3.1.0
info:
  title: My API
  version: 1.0.0
  security:
    - BearerAuth: []
    - ApiKeyAuth: []

servers:
  - url: https://api.example.com/v1
    description: Production

security:
  - BearerAuth: []
  - ApiKeyAuth: []

paths:
  /users/{id}:
    get:
      summary: Get user by ID
      security:
        - BearerAuth: [read:users]
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
            format: uuid
            pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
      responses:
        '200':
          description: User object
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/User'
        '401':
          $ref: '#/components/responses/Unauthorized'
        '403':
          $ref: '#/components/responses/Forbidden'
        '404':
          $ref: '#/components/responses/NotFound'
        '429':
          $ref: '#/components/responses/RateLimited'
      x-rate-limit:
        limit: 100
        window: 60

components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
      description: "JWT token with scopes"
    ApiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
      description: "API key for service-to-service"

  schemas:
    User:
      type: object
      properties:
        id:
          type: string
          format: uuid
        email:
          type: string
          format: email
        name:
          type: string
          maxLength: 100
      required: [id, email, name]

  responses:
    Unauthorized:
      description: Authentication required
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'
    Forbidden:
      description: Insufficient permissions
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'
    NotFound:
      description: Resource not found
    RateLimited:
      description: Rate limit exceeded
      headers:
        Retry-After:
          schema:
            type: integer
          description: Seconds until reset

    Error:
      type: object
      properties:
        error:
          type: string
        code:
          type: string
      required: [error, code]
```

### Request Validation Middleware

```python
# middleware/validation.py
from fastapi import Request, HTTPException
from pydantic import ValidationError
import json

class RequestValidationMiddleware:
    def __init__(self, app, openapi_spec: dict):
        self.app = app
        self.spec = openapi_spec
        self.path_params = self._compile_path_params()
    
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        
        request = Request(scope, receive)
        path = request.url.path
        method = request.method.lower()
        
        # Find matching operation
        operation = self._find_operation(path, method)
        if not operation:
            return await self.app(scope, receive, send)
        
        # Validate path parameters
        path_params = self._extract_path_params(path, operation)
        for param_name, param_schema in operation.get("parameters", []):
            if param_schema["in"] == "path":
                value = path_params.get(param_name)
                if not self._validate_schema(value, param_schema.get("schema", {})):
                    raise HTTPException(400, f"Invalid path parameter: {param_name}")
        
        # Validate query parameters
        for param_name, param_schema in operation.get("parameters", []):
            if param_schema["in"] == "query":
                value = request.query_params.get(param_name)
                if param_schema.get("required") and value is None:
                    raise HTTPException(400, f"Missing required query parameter: {param_name}")
                if value and not self._validate_schema(value, param_schema.get("schema", {})):
                    raise HTTPException(400, f"Invalid query parameter: {param_name}")
        
        # Validate request body
        if method in ["post", "put", "patch"] and "requestBody" in operation:
            body = await request.json()
            # Validate against schema (use jsonschema library)
            # ...
        
        return await self.app(scope, receive, send)
```

---

## GraphQL Security

### Depth & Complexity Limiting

```python
# graphql/security.py
from graphql import GraphQLError
from graphql.validation import ValidationRule
from collections import defaultdict

class DepthLimitValidation(ValidationRule):
    """Limit query depth to prevent DoS."""
    MAX_DEPTH = 10
    
    def enter_field(self, node, key, parent, path, ancestors):
        depth = len([a for a in ancestors if hasattr(a, 'kind') and a.kind == 'Field'])
        if depth > self.MAX_DEPTH:
            self.report_error(GraphQLError(
                f"Query depth exceeds maximum of {self.MAX_DEPTH}",
                [node]
            ))

class ComplexityLimitValidation(ValidationRule):
    """Limit query complexity (cost analysis)."""
    MAX_COMPLEXITY = 1000
    
    def __init__(self, context):
        super().__init__(context)
        self.complexity = 0
        self.type_complexity = defaultdict(int)
    
    def enter_field(self, node, key, parent, path, ancestors):
        # Estimate complexity: 1 for scalar, 10 for object, 100 for list
        field_def = self.context.get_field_def()
        if field_def:
            type_ = field_def.type
            if hasattr(type_, 'of_type'):  # List/NonNull
                type_ = type_.of_type
            
            if type_.name in ['String', 'Int', 'Float', 'Boolean', 'ID']:
                cost = 1
            else:
                cost = 10  # Object type
                
            if hasattr(field_def.type, 'of_type') and 'List' in str(field_def.type):
                cost *= 10  # List multiplier
            
            self.complexity += cost
            
            if self.complexity > self.MAX_COMPLEXITY:
                self.report_error(GraphQLError(
                    f"Query complexity exceeds maximum of {self.MAX_COMPLEXITY}",
                    [node]
                ))

class IntrospectionDisableValidation(ValidationRule):
    """Disable introspection in production."""
    def __init__(self, context):
        super().__init__(context)
        self.introspection_enabled = False  # Set via config
    
    def enter_field(self, node, key, parent, path, ancestors):
        if not self.introspection_enabled:
            if node.name.value in ['__schema', '__type', '__typename']:
                self.report_error(GraphQLError(
                    "Introspection disabled",
                    [node]
                ))

# Apply validations
from graphql import graphql_sync
from graphql.validation import validate

def execute_graphql(request):
    schema = build_schema()
    document = parse(request.json()['query'])
    
    # Validation rules
    rules = [
        DepthLimitValidation,
        ComplexityLimitValidation,
        IntrospectionDisableValidation,
    ]
    
    errors = validate(schema, document, rules=rules)
    if errors:
        return {"errors": [{"message": str(e)} for e in errors]}, 400
    
    return graphql_sync(schema, document, context_value={"request": request})
```

### GraphQL Rate Limiting

```python
# graphql/rate_limit.py
import time
from collections import defaultdict
from functools import wraps

class GraphQLRateLimiter:
    def __init__(self):
        self.buckets = defaultdict(list)
        self.cost_estimates = {}
    
    def estimate_cost(self, query: str) -> int:
        """Estimate query cost before execution."""
        # Parse and calculate complexity
        # Cache results
        return estimated_cost
    
    def check_limit(self, client_id: str, cost: int) -> bool:
        now = time.time()
        window = 60  # 1 minute
        max_cost = 1000  # per minute
        
        # Clean old entries
        self.buckets[client_id] = [
            (ts, c) for ts, c in self.buckets[client_id]
            if now - ts < window
        ]
        
        current_cost = sum(c for _, c in self.buckets[client_id])
        
        if current_cost + cost > max_cost:
            return False
        
        self.buckets[client_id].append((now, cost))
        return True
```

---

## gRPC Security

### mTLS with Certificates

```protobuf
// proto/auth.proto
syntax = "proto3";

package auth;

service AuthService {
  rpc ValidateToken(ValidateTokenRequest) returns (ValidateTokenResponse);
  rpc RefreshToken(RefreshTokenRequest) returns (RefreshTokenResponse);
}

message ValidateTokenRequest {
  string token = 1;
  string audience = 2;
}

message ValidateTokenResponse {
  bool valid = 1;
  string user_id = 2;
  repeated string roles = 3;
  int64 expires_at = 4;
}

message RefreshTokenRequest {
  string refresh_token = 1;
}

message RefreshTokenResponse {
  string access_token = 1;
  string refresh_token = 2;
  int64 expires_at = 3;
}
```

```go
// server/interceptors/auth.go
package interceptors

import (
    "context"
    "google.golang.org/grpc"
    "google.golang.org/grpc/codes"
    "google.golang.org/grpc/metadata"
    "google.golang.org/grpc/status"
)

func UnaryAuthInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
    // Extract token from metadata
    md, ok := metadata.FromIncomingContext(ctx)
    if !ok {
        return nil, status.Error(codes.Unauthenticated, "missing metadata")
    }
    
    tokens := md.Get("authorization")
    if len(tokens) == 0 {
        return nil, status.Error(codes.Unauthenticated, "missing authorization")
    }
    
    token := tokens[0]
    if len(token) > 7 && token[:7] == "Bearer " {
        token = token[7:]
    }
    
    // Validate JWT
    claims, err := validateJWT(token)
    if err != nil {
        return nil, status.Error(codes.Unauthenticated, "invalid token")
    }
    
    // Add to context
    newCtx := context.WithValue(ctx, "claims", claims)
    return handler(newCtx, req)
}

func StreamAuthInterceptor(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
    // Similar for streaming
    return handler(srv, wrappedStream)
}

// Server setup with mTLS
func main() {
    // Load server cert/key and CA
    cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
    if err != nil {
        log.Fatal(err)
    }
    
    caCert, err := os.ReadFile("ca.crt")
    if err != nil {
        log.Fatal(err)
    }
    caPool := x509.NewCertPool()
    caPool.AppendCertsFromPEM(caCert)
    
    tlsConfig := &tls.Config{
        Certificates: []tls.Certificate{cert},
        ClientAuth:   tls.RequireAndVerifyClientCert,
        ClientCAs:    caPool,
    }
    
    creds := credentials.NewTLS(tlsConfig)
    
    server := grpc.NewServer(
        grpc.Creds(creds),
        grpc.UnaryInterceptor(UnaryAuthInterceptor),
        grpc.StreamInterceptor(StreamAuthInterceptor),
    )
    
    auth.RegisterAuthServiceServer(server, &AuthServer{})
    server.Serve(listener)
}
```

---

## WebSocket Security

### Secure WebSocket Implementation

```python
# websocket/security.py
from fastapi import WebSocket, WebSocketDisconnect, Depends, HTTPException
from fastapi.security import APIKeyQuery
import jwt
import json

class SecureWebSocketManager:
    def __init__(self, jwt_secret: str):
        self.jwt_secret = jwt_secret
        self.connections: dict[str, WebSocket] = {}
        self.user_connections: dict[str, set[WebSocket]] = {}
    
    async def connect(self, websocket: WebSocket, token: str):
        # Validate JWT before accepting
        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=["HS256"])
            user_id = payload["sub"]
            roles = payload.get("roles", [])
        except jwt.InvalidTokenError:
            await websocket.close(code=4001, reason="Invalid token")
            return False
        
        await websocket.accept()
        self.connections[id(websocket)] = websocket
        if user_id not in self.user_connections:
            self.user_connections[user_id] = set()
        self.user_connections[user_id].add(websocket)
        
        # Send welcome with connection info
        await websocket.send_json({
            "type": "connected",
            "user_id": user_id,
            "permissions": roles
        })
        return True
    
    def disconnect(self, websocket: WebSocket):
        ws_id = id(websocket)
        if ws_id in self.connections:
            del self.connections[ws_id]
        # Clean up user connections
        for user_id, conns in self.user_connections.items():
            conns.discard(websocket)
            if not conns:
                del self.user_connections[user_id]
    
    async def send_to_user(self, user_id: str, message: dict):
        if user_id in self.user_connections:
            for ws in self.user_connections[user_id].copy():
                try:
                    await ws.send_json(message)
                except:
                    self.disconnect(ws)
    
    async def broadcast(self, message: dict, required_role: str = None):
        for ws in self.connections.values():
            try:
                # Check role if required
                if required_role:
                    # Would need to store roles per connection
                    pass
                await ws.send_json(message)
            except:
                pass

# Usage
manager = SecureWebSocketManager(settings.JWT_SECRET)

@app.websocket("/ws")
async def websocket_endpoint(
    websocket: WebSocket,
    token: str = Query(...)
):
    connected = await manager.connect(websocket, token)
    if not connected:
        return
    
    try:
        while True:
            data = await websocket.receive_json()
            
            # Validate message structure
            if not isinstance(data, dict) or "type" not in data:
                await websocket.send_json({"error": "Invalid message format"})
                continue
            
            # Rate limiting per connection
            # Process message based on type
            await handle_message(websocket, data)
            
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        await websocket.close(code=4000, reason=str(e))
        manager.disconnect(websocket)
```

---

## API Gateway Patterns

### Kong/Envoy Configuration

```yaml
# Kong declarative config
_format_version: "3.0"

services:
- name: user-api
  url: http://user-service:8080
  routes:
  - name: user-route
    paths: ["/api/v1/users"]
    strip_path: false
  plugins:
  - name: rate-limiting
    config:
      minute: 100
      hour: 1000
      policy: redis
      fault_tolerant: true
      hide_client_headers: false
  
  - name: jwt
    config:
      key_claim_name: "kid"
      claims_to_verify: ["exp", "nbf"]
      maximum_expiration: 0
  
  - name: cors
    config:
      origins: ["https://app.example.com"]
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
      headers: ["Authorization", "Content-Type"]
      exposed_headers: ["X-Request-ID"]
      credentials: true
      max_age: 3600
  
  - name: request-transformer
    config:
      add:
        headers: ["X-Forwarded-Proto:https"]
  
  - name: response-transformer
    config:
      remove:
        headers: ["Server", "X-Powered-By"]

consumers:
- username: frontend-app
  custom_id: frontend-app
  plugins:
  - name: rate-limiting
    config:
      minute: 1000
      policy: redis

- username: mobile-app
  custom_id: mobile-app
  plugins:
  - name: rate-limiting
    config:
      minute: 500
      policy: redis
```

---

## API Security Testing

```python
# tests/test_api_security.py
import pytest
from httpx import AsyncClient

class TestAPISecurity:
    
    @pytest.mark.asyncio
    async def test_openapi_validation(self, async_client: AsyncClient):
        """All endpoints match OpenAPI spec."""
        # Use schemathesis or similar
        pass
    
    @pytest.mark.asyncio
    async def test_jwt_validation(self, async_client: AsyncClient):
        """Invalid JWT rejected."""
        response = await async_client.get("/api/v1/users/me", headers={
            "Authorization": "Bearer invalid.token.here"
        })
        assert response.status_code == 401
    
    @pytest.mark.asyncio
    async def test_jwt_scope_enforcement(self, async_client: AsyncClient, user_token: str):
        """User token cannot access admin endpoints."""
        async_client.headers["Authorization"] = f"Bearer {user_token}"
        response = await async_client.delete("/api/v1/admin/users/123")
        assert response.status_code == 403
    
    @pytest.mark.asyncio
    async def test_rate_limiting(self, async_client: AsyncClient):
        """Rate limit enforced per client."""
        for _ in range(100):
            await async_client.get("/api/v1/users")
        response = await async_client.get("/api/v1/users")
        assert response.status_code == 429
        assert "Retry-After" in response.headers
    
    @pytest.mark.asyncio
    async def test_input_validation(self, async_client: AsyncClient):
        """Invalid input rejected with 400."""
        response = await async_client.post("/api/v1/users", json={
            "email": "not-an-email",
            "name": "<script>alert(1)</script>"
        })
        assert response.status_code == 422
    
    @pytest.mark.asyncio
    async def test_cors_enforcement(self, async_client: AsyncClient):
        """CORS only allows configured origins."""
        response = await async_client.options("/api/v1/users", headers={
            "Origin": "https://evil.com",
            "Access-Control-Request-Method": "POST"
        })
        assert response.headers.get("Access-Control-Allow-Origin") != "https://evil.com"
    
    @pytest.mark.asyncio
    async def test_no_server_headers(self, async_client: AsyncClient):
        """Server headers not exposed."""
        response = await async_client.get("/api/v1/users")
        assert "Server" not in response.headers
        assert "X-Powered-By" not in response.headers
    
    @pytest.mark.asyncio
    async def test_graphql_depth_limit(self, async_client: AsyncClient):
        """Deep GraphQL queries rejected."""
        deep_query = "{ " + "user { " * 15 + "id" + " }" * 15 + " }"
        response = await async_client.post("/graphql", json={"query": deep_query})
        assert response.status_code == 400
        assert "depth" in response.json()["errors"][0]["message"].lower()
    
    @pytest.mark.asyncio
    async def test_graphql_introspection_disabled(self, async_client: AsyncClient):
        """Introspection disabled in production."""
        response = await async_client.post("/graphql", json={
            "query": "{ __schema { types { name } } }"
        })
        assert response.status_code == 400
```

---

## Further Reading

- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [OpenAPI Specification](https://spec.openapis.org/oas/latest.html)
- [GraphQL Security](https://graphql.org/learn/security/)
- [gRPC Security](https://grpc.io/docs/guides/auth/)
- [WebSocket Security](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API/Security)

---

*APIs are your attack surface. Validate every request. Limit depth/complexity. Rate limit per identity. Enforce scopes. Monitor anomalies.*