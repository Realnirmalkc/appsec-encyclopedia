# Go Security

Secure patterns for Go services, standard library, and the Go ecosystem.

---

## Quick Wins

```bash
# 1. Vulnerability scanning
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...

# 2. Security linting
go install github.com/securego/gosec/v2/cmd/gosec@latest
gosec ./...

# 3. Static analysis
go install honnef.co/go/tools/cmd/staticcheck@latest
staticcheck ./...

# 4. Dependency review
go install golang.org/x/tools/cmd/goimports@latest
go mod tidy
go mod verify

# 5. Fuzzing (built-in!)
go test -fuzz=FuzzParseInput -fuzztime=30s ./...
```

---

## Standard Library: Secure by Default

### HTTP Server Hardening

```go
// main.go
package main

import (
    "crypto/tls"
    "net/http"
    "time"
    
    "github.com/gin-gonic/gin"
    "github.com/gin-contrib/cors"
    "github.com/gin-contrib/secure"
    "github.com/gin-contrib/sessions"
    "github.com/gin-contrib/sessions/redis"
)

func main() {
    r := gin.New()
    r.Use(gin.Recovery())
    r.Use(gin.Logger())
    
    // Security headers
    r.Use(secure.New(secure.Config{
        AllowedHosts:          []string{"api.example.com"},
        SSLRedirect:           true,
        SSLHost:               "api.example.com",
        STSSeconds:            31536000,
        STSIncludeSubdomains:  true,
        STSPreload:            true,
        FrameDeny:             true,
        ContentTypeNosniff:    true,
        BrowserXssFilter:      true,
        ContentSecurityPolicy: buildCSP(),
        ReferrerPolicy:        "strict-origin-when-cross-origin",
        PermissionsPolicy:     "geolocation=(), microphone=(), camera=()",
        CustomBrowserDirectives: map[string]string{
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        },
    }))
    
    // CORS - explicit allowlist
    r.Use(cors.New(cors.Config{
        AllowOrigins:     []string{"https://app.example.com"},
        AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
        AllowHeaders:     []string{"Authorization", "Content-Type", "X-CSRF-Token"},
        ExposeHeaders:    []string{"X-Request-ID"},
        AllowCredentials: true,
        MaxAge:           12 * time.Hour,
    }))
    
    // Session with Redis (secure cookies)
    store, _ := redis.NewStore(10, "tcp", "redis:6379", "", []byte(os.Getenv("SESSION_SECRET")))
    r.Use(sessions.Sessions("session", store))
    
    // Routes
    api := r.Group("/api/v1")
    api.Use(authMiddleware())
    {
        api.GET("/users/:id", getUser)
        api.POST("/orders", createOrder)
    }
    
    // TLS config
    server := &http.Server{
        Addr:         ":443",
        Handler:      r,
        ReadTimeout:  10 * time.Second,
        WriteTimeout: 30 * time.Second,
        IdleTimeout:  120 * time.Second,
        TLSConfig: &tls.Config{
            MinVersion:               tls.VersionTLS12,
            CurvePreferences:         []tls.CurveID{tls.X25519, tls.CurveP256},
            CipherSuites:             []uint16{
                tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
                tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
            },
            PreferServerCipherSuites: true,
        },
    }
    
    server.ListenAndServeTLS("cert.pem", "key.pem")
}

func buildCSP() string {
    nonce := generateNonce() // Per-request in middleware
    return "default-src 'self'; " +
        "script-src 'self' 'nonce-" + nonce + "'; " +
        "style-src 'self' 'nonce-" + nonce + "'; " +
        "img-src 'self' data: https:; " +
        "font-src 'self'; " +
        "connect-src 'self'; " +
        "frame-ancestors 'none'; " +
        "base-uri 'self'; " +
        "form-action 'self'; " +
        "object-src 'none'; " +
        "upgrade-insecure-requests"
}
```

### Parameterized Queries (database/sql)

```go
// repositories/user_repo.go
package repositories

import (
    "context"
    "database/sql"
    "errors"
    
    "github.com/jackc/pgx/v5/pgxpool"
    "github.com/google/uuid"
)

type UserRepository struct {
    db *pgxpool.Pool
}

func NewUserRepository(db *pgxpool.Pool) *UserRepository {
    return &UserRepository{db: db}
}

// SAFE - parameterized query
func (r *UserRepository) GetByEmail(ctx context.Context, email string) (*User, error) {
    const query = `
        SELECT id, email, password_hash, name, role, created_at
        FROM users 
        WHERE email = $1 AND is_active = true
    `
    row := r.db.QueryRow(ctx, query, email)
    
    var u User
    err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Name, &u.Role, &u.CreatedAt)
    if errors.Is(err, sql.ErrNoRows) {
        return nil, nil
    }
    return &u, err
}

// SAFE - parameterized with multiple params
func (r *UserRepository) Create(ctx context.Context, email, passwordHash, name string) (*User, error) {
    const query = `
        INSERT INTO users (email, password_hash, name, role)
        VALUES ($1, $2, $3, 'user')
        RETURNING id, created_at
    `
    var id uuid.UUID
    var createdAt time.Time
    err := r.db.QueryRow(ctx, query, email, passwordHash, name).Scan(&id, &createdAt)
    return &User{ID: id, Email: email, Name: name, CreatedAt: createdAt}, err
}

// SAFE - sqlc generates type-safe code from SQL files
// See: https://sqlc.dev/
// sqlc.yaml generates: func (q *Queries) GetUser(ctx context.Context, email string) (User, error)
```

### Input Validation

```go
// validation/validation.go
package validation

import (
    "regexp"
    "github.com/go-playground/validator/v10"
)

var validate = validator.New()

func init() {
    // Custom validators
    validate.RegisterValidation("safehtml", validateSafeHTML)
    validate.RegisterValidation("strongpassword", validateStrongPassword)
}

func ValidateStruct(s interface{}) error {
    return validate.Struct(s)
}

func validateSafeHTML(fl validator.FieldLevel) bool {
    // Reject HTML tags
    htmlTagRegex := regexp.MustCompile(`<[^>]*>`)
    return !htmlTagRegex.MatchString(fl.Field().String())
}

func validateStrongPassword(fl validator.FieldLevel) bool {
    password := fl.Field().String()
    if len(password) < 12 {
        return false
    }
    hasUpper := regexp.MustCompile(`[A-Z]`).MatchString(password)
    hasLower := regexp.MustCompile(`[a-z]`).MatchString(password)
    hasDigit := regexp.MustCompile(`\d`).MatchString(password)
    hasSpecial := regexp.MustCompile(`[!@#$%^&*]`).MatchString(password)
    return hasUpper && hasLower && hasDigit && hasSpecial
}
```

```go
// models/requests.go
package models

type CreateUserRequest struct {
    Email    string `json:"email" validate:"required,email"`
    Password string `json:"password" validate:"required,strongpassword"`
    Name     string `json:"name" validate:"required,safehtml,max=100"`
}

type LoginRequest struct {
    Email    string `json:"email" validate:"required,email"`
    Password string `json:"password" validate:"required"`
}
```

### Cryptography (crypto/* packages)

```go
// crypto/password.go
package crypto

import (
    "golang.org/x/crypto/bcrypt"
    "golang.org/x/crypto/argon2"
)

const (
    BcryptCost = 12
)

func HashPasswordBcrypt(password string) (string, error) {
    bytes, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
    return string(bytes), err
}

func CheckPasswordBcrypt(password, hash string) bool {
    err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
    return err == nil
}

func HashPasswordArgon2(password string) (string, error) {
    // Argon2id - memory-hard, parallelism
    salt := make([]byte, 16)
    if _, err := rand.Read(salt); err != nil {
        return "", err
    }
    
    hash := argon2.IDKey(
        []byte(password),
        salt,
        3,      // time cost
        64*1024, // memory cost (64 MB)
        4,      // parallelism
        32,     // key length
    )
    
    // Encode: $argon2id$v=19$m=65536,t=3,p=4$salt$hash
    return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=4$%s$%s",
        base64.RawStdEncoding.EncodeToString(salt),
        base64.RawStdEncoding.EncodeToString(hash),
    ), nil
}
```

```go
// crypto/encryption.go
package crypto

import (
    "crypto/aes"
    "crypto/cipher"
    "crypto/rand"
    "errors"
)

func EncryptAESGCM(key, plaintext []byte) ([]byte, error) {
    block, err := aes.NewCipher(key)
    if err != nil {
        return nil, err
    }
    
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        return nil, err
    }
    
    nonce := make([]byte, gcm.NonceSize())
    if _, err := rand.Read(nonce); err != nil {
        return nil, err
    }
    
    ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
    return ciphertext, nil
}

func DecryptAESGCM(key, ciphertext []byte) ([]byte, error) {
    block, err := aes.NewCipher(key)
    if err != nil {
        return nil, err
    }
    
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        return nil, err
    }
    
    nonceSize := gcm.NonceSize()
    if len(ciphertext) < nonceSize {
        return nil, errors.New("ciphertext too short")
    }
    
    nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
    plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
    return plaintext, err
}
```

### JWT Handling

```go
// auth/jwt.go
package auth

import (
    "time"
    "github.com/golang-jwt/jwt/v5"
    "github.com/google/uuid"
)

type Claims struct {
    UserID string   `json:"sub"`
    Roles  []string `json:"roles"`
    jwt.RegisteredClaims
}

func GenerateAccessToken(userID string, roles []string, secret []byte) (string, error) {
    claims := Claims{
        UserID: userID,
        Roles:  roles,
        RegisteredClaims: jwt.RegisteredClaims{
            ID:        uuid.New().String(),
            ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
            IssuedAt:  jwt.NewNumericDate(time.Now()),
            NotBefore: jwt.NewNumericDate(time.Now()),
            Issuer:    "myapp",
            Subject:   userID,
            Audience:  jwt.ClaimStrings{"myapp-api"},
        },
    }
    
    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
    return token.SignedString(secret)
}

func ParseToken(tokenString string, secret []byte) (*Claims, error) {
    claims := &Claims{}
    token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
        if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
            return nil, errors.New("unexpected signing method")
        }
        return secret, nil
    })
    
    if err != nil {
        return nil, err
    }
    
    if !token.Valid {
        return nil, errors.New("invalid token")
    }
    
    return claims, nil
}
```

---

## Go Security Patterns

### Error Handling (No Info Leakage)

```go
// errors/errors.go
package errors

import (
    "errors"
    "net/http"
)

var (
    ErrNotFound          = errors.New("resource not found")
    ErrUnauthorized      = errors.New("unauthorized")
    ErrForbidden         = errors.New("access denied")
    ErrValidation        = errors.New("validation failed")
    ErrInternal          = errors.New("internal server error")
)

type APIError struct {
    Code    string `json:"code"`
    Message string `json:"message"`
    Status  int    `json:"-"`
}

func (e *APIError) Error() string {
    return e.Message
}

func NewAPIError(code, message string, status int) *APIError {
    return &APIError{Code: code, Message: message, Status: status}
}

// Map internal errors to generic responses
func ToAPIError(err error) *APIError {
    switch {
    case errors.Is(err, ErrNotFound):
        return NewAPIError("NOT_FOUND", "Resource not found", http.StatusNotFound)
    case errors.Is(err, ErrUnauthorized):
        return NewAPIError("UNAUTHORIZED", "Authentication required", http.StatusUnauthorized)
    case errors.Is(err, ErrForbidden):
        return NewAPIError("FORBIDDEN", "Access denied", http.StatusForbidden)
    case errors.Is(err, ErrValidation):
        return NewAPIError("VALIDATION_ERROR", "Invalid input", http.StatusBadRequest)
    default:
        // Log full error internally, return generic
        log.Error("internal error", "error", err)
        return NewAPIError("INTERNAL_ERROR", "Internal server error", http.StatusInternalServerError)
    }
}
```

### Rate Limiting

```go
// middleware/ratelimit.go
package middleware

import (
    "sync"
    "time"
    "github.com/gin-gonic/gin"
    "golang.org/x/time/rate"
)

type RateLimiter struct {
    mu       sync.Mutex
    limiters map[string]*rate.Limiter
    rate     rate.Limit
    burst    int
}

func NewRateLimiter(r rate.Limit, burst int) *RateLimiter {
    return &RateLimiter{
        limiters: make(map[string]*rate.Limiter),
        rate:     r,
        burst:    burst,
    }
}

func (rl *RateLimiter) GetLimiter(key string) *rate.Limiter {
    rl.mu.Lock()
    defer rl.mu.Unlock()
    
    limiter, exists := rl.limiters[key]
    if !exists {
        limiter = rate.NewLimiter(rl.rate, rl.burst)
        rl.limiters[key] = limiter
    }
    return limiter
}

func RateLimitMiddleware(rl *RateLimiter) gin.HandlerFunc {
    return func(c *gin.Context) {
        key := c.ClientIP()
        limiter := rl.GetLimiter(key)
        
        if !limiter.Allow() {
            c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
                "error": "Rate limit exceeded",
            })
            return
        }
        c.Next()
    }
}

// Usage
var (
    globalLimiter = NewRateLimiter(rate.Every(15*time.Minute), 100)
    authLimiter   = NewRateLimiter(rate.Every(15*time.Minute), 5)
)

func GlobalRateLimit() gin.HandlerFunc {
    return RateLimitMiddleware(globalLimiter)
}

func AuthRateLimit() gin.HandlerFunc {
    return RateLimitMiddleware(authLimiter)
}
```

---

## Testing

```go
// repositories/user_repo_test.go
package repositories

import (
    "context"
    "testing"
    "github.com/stretchr/testify/assert"
    "github.com/stretchr/testify/require"
)

func TestUserRepository_GetByEmail_SQLInjection(t *testing.T) {
    repo := setupTestRepo(t)
    
    // SQL injection attempts should return nil, not error or data
    injections := []string{
        "admin' --",
        "' OR '1'='1",
        "'; DROP TABLE users; --",
        "' UNION SELECT * FROM users --",
    }
    
    for _, injection := range injections {
        user, err := repo.GetByEmail(context.Background(), injection)
        require.NoError(t, err)
        assert.Nil(t, user, "Injection should not return user: %s", injection)
    }
}

func TestPasswordHashing(t *testing.T) {
    password := "StrongPass123!"
    
    hash, err := crypto.HashPasswordBcrypt(password)
    require.NoError(t, err)
    assert.NotEqual(t, password, hash)
    
    // Valid password works
    assert.True(t, crypto.CheckPasswordBcrypt(password, hash))
    
    // Wrong password fails
    assert.False(t, crypto.CheckPasswordBcrypt("wrong", hash))
    
    // Timing safe (bcrypt is constant-time for comparison)
}
```

---

## Fuzzing (Built-in!)

```go
// fuzz_test.go
package validation

import (
    "testing"
)

func FuzzValidateEmail(f *testing.F) {
    // Seed corpus
    f.Add("test@example.com")
    f.Add("user+tag@domain.org")
    f.Add("invalid")
    f.Add("test@")
    f.Add("@domain.com")
    f.Add("test@domain")
    
    f.Fuzz(func(t *testing.T, email string) {
        req := models.CreateUserRequest{
            Email:    email,
            Password: "StrongPass123!",
            Name:     "Test User",
        }
        // Should not panic, crash, or hang
        _ = ValidateStruct(req)
    })
}

func FuzzSQLInjection(f *testing.F) {
    f.Add("normal input")
    f.Add("' OR '1'='1")
    f.Add("'; DROP TABLE users; --")
    f.Add("<script>alert(1)</script>")
    
    f.Fuzz(func(t *testing.T, input string) {
        req := models.CreateUserRequest{
            Email:    "test@test.com",
            Password: "StrongPass123!",
            Name:     input,
        }
        _ = ValidateStruct(req)
    })
}
```

---

## Further Reading

- [Go Security](https://go.dev/security)
- [OWASP Go](https://cheatsheetseries.owasp.org/cheatsheets/Go_Security_Cheat_Sheet.html)
- [gosec](https://github.com/securego/gosec) - Security linter
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) - Vulnerability scanner
- [sqlc](https://sqlc.dev/) - Type-safe SQL

---

*Go's standard library is secure by default. Use parameterized queries. Validate input. Hash with bcrypt/argon2. Encrypt with AES-GCM. Fuzz everything.*