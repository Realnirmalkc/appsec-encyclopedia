# PHP Security

Secure patterns for Laravel, Symfony, and native PHP 8.x.

---

## Quick Wins

```bash
# 1. Static analysis
composer require --dev phpstan/phpstan
./vendor/bin/phpstan analyse --level=8 src/

# 2. Security audit
composer require --dev roave/security-advisories
composer audit

# 3. Type checking
composer require --dev phpstan/phpstan-phpunit
# phpstan.neon: includes: - phpstan/phpstan-phpunit

# 4. Code sniffer (security rules)
composer require --dev squizlabs/php_codesniffer
./vendor/bin/phpcs --standard=PSR12 src/

# 5. Dependency scanning
composer require --dev sensiolabs/security-checker
security-checker security:check composer.lock
```

---

## PHP 8.x: Secure by Default

### Type System (Use It!)

```php
<?php
// src/Domain/User.php
declare(strict_types=1);

namespace App\Domain;

use DateTimeImmutable;
use Ramsey\Uuid\Uuid;
use Ramsey\Uuid\UuidInterface;

final class User
{
    private UuidInterface $id;
    private string $email;
    private string $passwordHash;
    private string $name;
    private string $role = 'user';
    private bool $isActive = true;
    private DateTimeImmutable $createdAt;

    public function __construct(
        string $email,
        string $passwordHash,
        string $name,
        ?string $role = null
    ) {
        $this->id = Uuid::uuid4();
        $this->email = $this->validateEmail($email);
        $this->passwordHash = $passwordHash;
        $this->name = $this->validateName($name);
        $this->role = $role ?? 'user';
        $this->createdAt = new DateTimeImmutable();
    }

    private function validateEmail(string $email): string
    {
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new \InvalidArgumentException('Invalid email format');
        }
        return strtolower(trim($email));
    }

    private function validateName(string $name): string
    {
        $name = trim(strip_tags($name));
        if (strlen($name) < 1 || strlen($name) > 100) {
            throw new \InvalidArgumentException('Name must be 1-100 characters');
        }
        // No HTML, no control chars
        if (preg_match('/[<>&\x00-\x1F\x7F]/', $name)) {
            throw new \InvalidArgumentException('Name contains invalid characters');
        }
        return $name;
    }

    // Getters only - immutable
    public function getId(): UuidInterface { return $this->id; }
    public function getEmail(): string { return $this->email; }
    public function getPasswordHash(): string { return $this->passwordHash; }
    public function getName(): string { return $this->name; }
    public function getRole(): string { return $this->role; }
    public function isActive(): bool { return $this->isActive; }
    public function getCreatedAt(): DateTimeImmutable { return $this->createdAt; }
}
```

### Parameterized Queries (PDO)

```php
<?php
// src/Infrastructure/Repository/PdoUserRepository.php
declare(strict_types=1);

namespace App\Infrastructure\Repository;

use App\Domain\User;
use App\Domain\UserRepositoryInterface;
use PDO;
use PDOException;

final class PdoUserRepository implements UserRepositoryInterface
{
    public function __construct(
        private readonly PDO $pdo
    ) {}

    public function findByEmail(string $email): ?User
    {
        // SAFE - parameterized query
        $stmt = $this->pdo->prepare(
            'SELECT id, email, password_hash, name, role, is_active, created_at 
             FROM users 
             WHERE email = :email AND is_active = 1'
        );
        $stmt->execute([':email' => $email]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$row) {
            return null;
        }

        return $this->hydrate($row);
    }

    public function save(User $user): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO users (id, email, password_hash, name, role, is_active, created_at)
             VALUES (:id, :email, :password_hash, :name, :role, :is_active, :created_at)'
        );
        $stmt->execute([
            ':id' => $user->getId()->toString(),
            ':email' => $user->getEmail(),
            ':password_hash' => $user->getPasswordHash(),
            ':name' => $user->getName(),
            ':role' => $user->getRole(),
            ':is_active' => $user->isActive() ? 1 : 0,
            ':created_at' => $user->getCreatedAt()->format('Y-m-d H:i:s'),
        ]);
    }

    private function hydrate(array $row): User
    {
        // Reconstruct domain object from DB row
        // Implementation depends on your User entity structure
    }
}
```

### Password Hashing (password_hash - Built-in!)

```php
<?php
// src/Security/PasswordHasher.php
declare(strict_types=1);

namespace App\Security;

final class PasswordHasher
{
    // PASSWORD_ARGON2ID (PHP 7.2+) or PASSWORD_BCRYPT (PHP 5.5+)
    public const ALGO = PASSWORD_ARGON2ID;
    public const OPTIONS = [
        'memory_cost' => 65536,   // 64 MB
        'time_cost'   => 3,       // 3 iterations
        'threads'     => 4,       // parallelism
    ];

    public function hash(string $password): string
    {
        $hash = password_hash($password, self::ALGO, self::OPTIONS);
        if ($hash === false) {
            throw new \RuntimeException('Password hashing failed');
        }
        return $hash;
    }

    public function verify(string $password, string $hash): bool
    {
        // Timing-safe comparison built-in
        return password_verify($password, $hash);
    }

    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, self::ALGO, self::OPTIONS);
    }
}
```

---

## Laravel Security

### Secure Configuration

```php
<?php
// config/app.php
return [
    // ...
    'debug' => env('APP_DEBUG', false),  // FALSE in production!
    'url' => env('APP_URL', 'https://yourdomain.com'),
    
    // Secure session config
    'session' => [
        'driver' => 'redis',
        'lifetime' => 120,
        'expire_on_close' => true,
        'encrypt' => true,
        'files' => storage_path('framework/sessions'),
        'connection' => 'default',
        'table' => 'sessions',
        'store' => null,
        'lottery' => [2, 100],
        'cookie' => env('SESSION_COOKIE', 'laravel_session'),
        'path' => '/',
        'domain' => env('SESSION_DOMAIN', null),
        'secure' => env('SESSION_SECURE_COOKIE', true),  // HTTPS only
        'http_only' => true,
        'same_site' => 'lax',  // CSRF protection
        'partitioned' => false,
    ],
];

// config/sanctum.php (API tokens)
return [
    'stateful' => explode(',', env('SANCTUM_STATEFUL_DOMAINS', '')),
    'guard' => ['web'],
    'expiration' => null,
    'token_prefix' => '',
    'personal_access_token' => [
        'name' => 'Personal Access Token',
        'expiration' => 10080,  // 7 days
    ],
];

// config/cors.php
return [
    'paths' => ['api/*', 'sanctum/csrf-cookie'],
    'allowed_methods' => ['*'],
    'allowed_origins' => explode(',', env('CORS_ALLOWED_ORIGINS', 'https://app.example.com')),
    'allowed_origins_patterns' => [],
    'allowed_headers' => ['*'],
    'exposed_headers' => [],
    'max_age' => 0,
    'supports_credentials' => true,
];
```

### CSP & Security Headers Middleware

```php
<?php
// app/Http/Middleware/SecurityHeaders.php
declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        
        // Generate nonce per request for CSP
        $nonce = base64_encode(random_bytes(16));
        $request->attributes->set('csp_nonce', $nonce);
        
        $response->headers->set('Content-Security-Policy', $this->buildCSP($nonce));
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-XSS-Protection', '1; mode=block');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $response->headers->set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
        $response->headers->set('Cross-Origin-Opener-Policy', 'same-origin');
        $response->headers->set('Cross-Origin-Resource-Policy', 'same-origin');
        $response->headers->remove('Server');
        $response->headers->remove('X-Powered-By');
        
        // HSTS (only if HTTPS)
        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
        }
        
        return $response;
    }
    
    private function buildCSP(string $nonce): string
    {
        return implode('; ', [
            "default-src 'self'",
            "script-src 'self' 'nonce-{$nonce}'",
            "style-src 'self' 'nonce-{$nonce}'",
            "img-src 'self' data: https:",
            "font-src 'self'",
            "connect-src 'self'",
            "frame-ancestors 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "object-src 'none'",
            "upgrade-insecure-requests",
        ]);
    }
}
```

```php
<?php
// app/Http/Kernel.php - Register middleware
protected $middleware = [
    // ...
    \App\Http\Middleware\SecurityHeaders::class,
];
```

### Authorization (Policies)

```php
<?php
// app/Policies/OrderPolicy.php
declare(strict_types=1);

namespace App\Policies;

use App\Models\User;
use App\Models\Order;

class OrderPolicy
{
    public function view(User $user, Order $order): bool
    {
        return $user->id === $order->user_id || $user->hasRole('admin');
    }
    
    public function update(User $user, Order $order): bool
    {
        return $user->id === $order->user_id && $order->status === 'pending';
    }
    
    public function delete(User $user, Order $order): bool
    {
        return $user->hasRole('admin');
    }
}

// In controller
class OrderController extends Controller
{
    public function show(Order $order)
    {
        $this->authorize('view', $order);  // Throws 403 if denied
        return $order;
    }
}
```

### Rate Limiting

```php
<?php
// routes/api.php
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;

// Global API limit
RateLimiter::for('api', function (Request $request) {
    return Limit::perMinute(60)->by($request->ip())->response(
        fn() => response()->json(['error' => 'Too many requests'], 429)
    );
});

// Stricter auth limit
RateLimiter::for('auth', function (Request $request) {
    return Limit::perMinute(5)->by($request->ip())->response(
        fn() => response()->json(['error' => 'Too many login attempts'], 429)
    );
});

// Apply
Route::middleware(['throttle:api'])->group(function () {
    // API routes
});

Route::middleware(['throttle:auth'])->group(function () {
    Route::post('/login', [AuthController::class, 'login']);
    Route::post('/register', [AuthController::class, 'register']);
    Route::post('/password/email', [PasswordResetController::class, 'sendResetLink']);
});
```

---

## Symfony Security

### Security Bundle Config

```yaml
# config/packages/security.yaml
security:
    enable_authenticator_manager: true
    
    # Password hashers
    password_hashers:
        App\Entity\User: 
            algorithm: argon2id
            memory_cost: 65536
            time_cost: 3
            threads: 4
    
    # Providers
    providers:
        app_user_provider:
            entity:
                class: App\Entity\User
                property: email
    
    # Firewalls
    firewalls:
        dev:
            pattern: ^/(_(profiler|wdt)|css|images|js)/
            security: false
        
        api:
            pattern: ^/api
            stateless: true
            jwt: ~  # Using lexik/jwt-authentication-bundle
            # Or custom authenticator
            # custom_authenticator: App\Security\ApiAuthenticator
        
        main:
            lazy: true
            provider: app_user_provider
            form_login:
                login_path: app_login
                check_path: app_login
                enable_csrf: true
            logout:
                path: app_logout
                target: app_home
            remember_me:
                secret: '%kernel.secret%'
                lifetime: 604800
                path: /
                secure: true
                httponly: true
                samesite: 'lax'
    
    # Access control
    access_control:
        - { path: ^/admin, roles: ROLE_ADMIN }
        - { path: ^/api, roles: ROLE_API }
        - { path: ^/profile, roles: ROLE_USER }
    
    # Role hierarchy
    role_hierarchy:
        ROLE_ADMIN: [ROLE_USER, ROLE_API]
        ROLE_SUPER_ADMIN: [ROLE_ADMIN, ROLE_ALLOWED_TO_SWITCH]
```

### CSP with NelmioSecurityBundle

```yaml
# config/packages/nelmio_security.yaml
nelmio_security:
    csp:
        enabled: true
        policy:
            default-src: "'self'"
            script-src: "'self' 'nonce-{nonce}'"
            style-src: "'self' 'nonce-{nonce}'"
            img-src: "'self' data: https:"
            font-src: "'self'"
            connect-src: "'self'"
            frame-ancestors: "'none'"
            base-uri: "'self'"
            form-action: "'self'"
            object-src: "'none'"
            upgrade-insecure-requests: true
    clickjacking:
        x_frame_options: 'DENY'
    content_type_options:
        nosniff: true
    referrer_policy: 'strict-origin-when-cross-origin'
    feature_policy:
        geolocation: 'none'
        microphone: 'none'
        camera: 'none'
    external_redirects:
        abort: true
        log: true
```

---

## Testing

```php
<?php
// tests/Unit/Security/PasswordHasherTest.php
declare(strict_types=1);

namespace Tests\Unit\Security;

use App\Security\PasswordHasher;
use PHPUnit\Framework\TestCase;

class PasswordHasherTest extends TestCase
{
    private PasswordHasher $hasher;
    
    protected function setUp(): void
    {
        $this->hasher = new PasswordHasher();
    }
    
    public function testHashProducesValidArgon2id(): void
    {
        $hash = $this->hasher->hash('StrongPass123!');
        
        $this->assertStringStartsWith('$argon2id$', $hash);
        $this->assertTrue($this->hasher->verify('StrongPass123!', $hash));
    }
    
    public function testWrongPasswordFails(): void
    {
        $hash = $this->hasher->hash('StrongPass123!');
        $this->assertFalse($this->hasher->verify('WrongPass123!', $hash));
    }
    
    public function testTimingSafe(): void
    {
        // password_verify is timing-safe
        $hash = $this->hasher->hash('test');
        // Multiple verifications should take constant time per call
    }
}
```

```php
<?php
// tests/Feature/SecurityTest.php
declare(strict_types=1);

namespace Tests\Feature;

use Tests\TestCase;
use App\Models\User;

class SecurityTest extends TestCase
{
    public function testSqlInjectionBlocked(): void
    {
        $response = $this->postJson('/api/login', [
            'email' => "admin' --",
            'password' => 'anything',
        ]);
        
        $response->assertStatus(401);  // Not 500, not success
    }
    
    public function testXssPayloadSanitized(): void
    {
        $user = User::factory()->create();
        $token = $user->createToken('test')->plainTextToken;
        
        $response = $this->withHeaders(['Authorization' => 'Bearer ' . $token])
            ->postJson('/api/comments', [
                'text' => '<script>alert(1)</script>',
            ]);
        
        $response->assertStatus(201);
        $this->assertStringNotContainsString('<script>', $response->json('text'));
    }
    
    public function testRateLimitOnLogin(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->postJson('/api/login', [
                'email' => 'test@test.com',
                'password' => 'wrong',
            ]);
        }
        
        $response = $this->postJson('/api/login', [
            'email' => 'test@test.com',
            'password' => 'wrong',
        ]);
        
        $response->assertStatus(429);
    }
    
    public function testCspHeaderPresent(): void
    {
        $response = $this->get('/');
        $response->assertHeader('Content-Security-Policy');
        $this->assertStringContainsString('nonce-', $response->headers->get('Content-Security-Policy'));
    }
    
    public function testNoSecretsInLogs(): void
    {
        // Requires log capture setup
        // Assert no credit cards, passwords, tokens in log output
    }
}
```

---

## Further Reading

- [PHP Security](https://www.php.net/manual/en/security.php)
- [Laravel Security](https://laravel.com/docs/security)
- [Symfony Security](https://symfony.com/doc/current/security.html)
- [PHPStan](https://phpstan.org/) - Static analysis
- [Psalm](https://psalm.dev/) - Type checking
- [Roave Security Advisories](https://github.com/Roave/SecurityAdvisories) - Blocks known vulnerable packages

---

*PHP 8.x makes secure code easy: strict types, readonly properties, enums, attributes. Use the type system. Hash with argon2id. Query with PDO prepared statements. Test with Pest/PHPUnit.*