# .NET Security

Secure patterns for ASP.NET Core, minimal APIs, and the .NET ecosystem.

---

## Quick Wins

```bash
# 1. Vulnerability scanning
dotnet tool install --global dotnet-scan
dotnet scan

# 2. Security audit (NuGet)
dotnet tool install --global NuGetPackageExplorer
# Or: dotnet list package --vulnerable --include-transitive

# 3. Static analysis
dotnet tool install --global sonarscanner
dotnet sonarscanner begin /k:"project-key" /d:sonar.login="token"
dotnet build
dotnet sonarscanner end /d:sonar.login="token"

# 4. Secret detection
dotnet tool install --global trufflehog
trufflehog filesystem . --json

# 5. Code formatting (catches issues)
dotnet format --verify-no-changes
```

---

## ASP.NET Core: Secure by Default

### Program.cs - Complete Security Setup

```csharp
// Program.cs
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

// ===== CONFIGURATION =====
builder.Configuration.AddEnvironmentVariables();

// ===== SERVICES =====

// Controllers with validation
builder.Services.AddControllers(options =>
{
    options.Filters.Add<ValidationFilter>();
    options.Filters.Add<SecurityHeadersFilter>();
})
.AddJsonOptions(options =>
{
    options.JsonSerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
});

// JWT Authentication
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidAudience = builder.Configuration["Jwt:Audience"],
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Secret"]!)),
            ClockSkew = TimeSpan.Zero,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
        };
        
        options.Events = new JwtBearerEvents
        {
            OnAuthenticationFailed = context =>
            {
                context.Response.Headers.Append("X-Auth-Error", "invalid_token");
                return Task.CompletedTask;
            },
            OnTokenValidated = context =>
            {
                // Additional validation if needed
                return Task.CompletedTask;
            }
        };
    });

// Authorization policies
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("AdminOnly", policy => policy.RequireRole("admin"))
    .AddPolicy("UserOnly", policy => policy.RequireRole("user", "admin"))
    .AddPolicy("ApiAccess", policy => policy.RequireClaim("scope", "api.access"));

// Rate limiting
builder.Services.AddRateLimiter(options =>
{
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 100,
                Window = TimeSpan.FromMinutes(1),
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 10
            }));

    options.AddPolicy("auth", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(15),
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0
            }));

    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, token) =>
    {
        context.HttpContext.Response.ContentType = "application/json";
        await context.HttpContext.Response.WriteAsync(
            """{"error":"Too many requests"}""", token);
    };
});

// CORS
builder.Services.AddCors(options =>
{
    options.AddPolicy("Strict", policy =>
    {
        policy.WithOrigins("https://app.example.com")
              .WithMethods("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
              .WithHeaders("Authorization", "Content-Type", "X-CSRF-Token")
              .WithExposedHeaders("X-Request-ID")
              .AllowCredentials()
              .SetPreflightMaxAge(TimeSpan.FromHours(12));
    });
});

// Data Protection (for cookies, CSRF, etc.)
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo("/app/keys"))
    .SetApplicationName("myapp")
    .SetDefaultKeyLifetime(TimeSpan.FromDays(90));

// Antiforgery (CSRF)
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-Token";
    options.Cookie.Name = "__RequestVerificationToken";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
});

// Health checks (minimal info)
builder.Services.AddHealthChecks()
    .AddDbContextCheck<AppDbContext>();

// Swagger only in development
if (builder.Environment.IsDevelopment())
{
    builder.Services.AddEndpointsApiExplorer();
    builder.Services.AddSwaggerGen();
}

var app = builder.Build();

// ===== MIDDLEWARE PIPELINE (ORDER MATTERS!) =====

// 1. Exception handling - FIRST (catches everything)
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error");
    app.UseHsts(); // HSTS header
}
else
{
    app.UseDeveloperExceptionPage();
    app.UseSwagger();
    app.UseSwaggerUI();
}

// 2. HTTPS redirection
app.UseHttpsRedirection();

// 3. Security headers
app.UseMiddleware<SecurityHeadersMiddleware>();

// 4. Static files (if needed) - before auth
// app.UseStaticFiles();

// 5. CORS
app.UseCors("Strict");

// 6. Rate limiting
app.UseRateLimiter();

// 7. Authentication & Authorization
app.UseAuthentication();
app.UseAuthorization();

// 8. Antiforgery (for cookie-based auth)
// app.UseAntiforgery();

// 9. Map endpoints
app.MapControllers();
app.MapHealthChecks("/health", new HealthCheckOptions
{
    ResponseWriter = async (context, report) =>
    {
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync(
            $$"""{"status":"{{report.Status}}"}""");
    }
});

// Minimal API example with security
var api = app.MapGroup("/api/v1").RequireAuthorization();

api.MapGet("/users/me", async (ClaimsPrincipal user, IUserService userService) =>
{
    var userId = user.FindFirstValue(ClaimTypes.NameIdentifier)!;
    return await userService.GetCurrentUserAsync(userId);
}).RequireRateLimiting("api");

api.MapPost("/auth/login", async (LoginRequest request, IAuthService authService) =>
{
    return await authService.LoginAsync(request);
}).AllowAnonymous().RequireRateLimiting("auth");

app.Run();
```

### Security Headers Middleware

```csharp
// Middleware/SecurityHeadersMiddleware.cs
public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        context.Items["CspNonce"] = nonce;

        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;

            headers["Content-Security-Policy"] = BuildCsp(nonce);
            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["X-XSS-Protection"] = "1; mode=block";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";
            
            // Remove server headers
            headers.Remove("Server");
            headers.Remove("X-Powered-By");
            headers.Remove("X-AspNet-Version");
            headers.Remove("X-AspNetCore-Version");

            // HSTS (only on HTTPS)
            if (context.Request.IsHttps)
            {
                headers["Strict-Transport-Security"] = 
                    "max-age=31536000; includeSubDomains; preload";
            }

            return Task.CompletedTask;
        });

        await _next(context);
    }

    private static string BuildCsp(string nonce) => string.Join("; ", new[]
    {
        "default-src 'self'",
        $"script-src 'self' 'nonce-{nonce}'",
        $"style-src 'self' 'nonce-{nonce}'",
        "img-src 'self' data: https:",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "object-src 'none'",
        "upgrade-insecure-requests"
    });
}
```

### Input Validation (FluentValidation)

```csharp
// DTOs/CreateUserRequest.cs
public record CreateUserRequest(
    [EmailAddress, StringLength(254)] string Email,
    [MinLength(12), MaxLength(128), RegularExpression(@"^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[!@#$%^&*]).+$")] string Password,
    [MinLength(1), MaxLength(100), RegularExpression(@"^[^<>]*$")] string Name
);

// Validators/CreateUserRequestValidator.cs
public class CreateUserRequestValidator : AbstractValidator<CreateUserRequest>
{
    public CreateUserRequestValidator()
    {
        RuleFor(x => x.Email)
            .NotEmpty().WithMessage("Email is required")
            .EmailAddress().WithMessage("Invalid email format")
            .MaximumLength(254).WithMessage("Email too long");

        RuleFor(x => x.Password)
            .NotEmpty().WithMessage("Password is required")
            .MinimumLength(12).WithMessage("Password must be at least 12 characters")
            .MaximumLength(128).WithMessage("Password too long")
            .Matches(@"[A-Z]").WithMessage("Password must contain uppercase letter")
            .Matches(@"[a-z]").WithMessage("Password must contain lowercase letter")
            .Matches(@"\d").WithMessage("Password must contain number")
            .Matches(@"[!@#$%^&*]").WithMessage("Password must contain special character");

        RuleFor(x => x.Name)
            .NotEmpty().WithMessage("Name is required")
            .MaximumLength(100).WithMessage("Name too long")
            .Matches(@"^[^<>]*$").WithMessage("Name cannot contain HTML");
    }
}

// Filters/ValidationFilter.cs
public class ValidationFilter : IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        if (!context.ModelState.IsValid)
        {
            var errors = context.ModelState
                .Where(e => e.Value?.Errors.Count > 0)
                .ToDictionary(
                    kvp => kvp.Key,
                    kvp => kvp.Value!.Errors.Select(e => e.ErrorMessage).ToArray()
                );

            context.Result = new BadRequestObjectResult(new
            {
                error = "VALIDATION_ERROR",
                message = "Invalid input",
                details = errors
            });
            return;
        }

        await next();
    }
}
```

### Entity Framework Core - Parameterized Queries

```csharp
// Data/AppDbContext.cs
public class AppDbContext : DbContext
{
    public DbSet<User> Users => Set<User>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Email).IsUnique();
            entity.Property(e => e.Email).HasMaxLength(254).IsRequired();
            entity.Property(e => e.PasswordHash).HasMaxLength(255).IsRequired();
            entity.Property(e => e.Name).HasMaxLength(100).IsRequired();
            entity.Property(e => e.Role).HasMaxLength(20).HasDefaultValue("user");
            entity.Property(e => e.IsActive).HasDefaultValue(true);
            entity.Property(e => e.CreatedAt).HasDefaultValueSql("CURRENT_TIMESTAMP");
        });
    }
}

// Repositories/UserRepository.cs
public class UserRepository : IUserRepository
{
    private readonly AppDbContext _context;

    public UserRepository(AppDbContext context) => _context = context;

    public async Task<User?> GetByEmailAsync(string email, CancellationToken ct = default)
    {
        // SAFE - parameterized via EF Core
        return await _context.Users
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Email == email && u.IsActive, ct);
    }

    public async Task<User> CreateAsync(User user, CancellationToken ct = default)
    {
        _context.Users.Add(user);
        await _context.SaveChangesAsync(ct);
        return user;
    }

    // SAFE - raw SQL with parameters
    public async Task<List<User>> SearchAsync(string query, int limit = 20, CancellationToken ct = default)
    {
        return await _context.Users
            .FromSql($"SELECT * FROM users WHERE email ILIKE {'%' + query + '%'} OR name ILIKE {'%' + query + '%'} LIMIT {limit}")
            .AsNoTracking()
            .ToListAsync(ct);
    }

    // DANGEROUS - NEVER DO THIS
    // return await _context.Users.FromSqlRaw($"SELECT * FROM users WHERE email = '{email}'").ToListAsync();
}
```

### Password Hashing (BCrypt / Argon2)

```csharp
// Services/PasswordService.cs
public interface IPasswordService
{
    string Hash(string password);
    bool Verify(string password, string hash);
    bool NeedsRehash(string hash);
}

public class BCryptPasswordService : IPasswordService
{
    public const int WorkFactor = 12;

    public string Hash(string password)
    {
        return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
    }

    public bool Verify(string password, string hash)
    {
        return BCrypt.Net.BCrypt.Verify(password, hash);
    }

    public bool NeedsRehash(string hash)
    {
        // BCrypt doesn't have built-in needs rehash, check work factor manually if needed
        return false;
    }
}

// Or use Argon2 (via Konscious.Security.Cryptography.Argon2)
public class Argon2PasswordService : IPasswordService
{
    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt,
            DegreeOfParallelism = 4,
            MemorySize = 65536, // 64 MB
            Iterations = 3
        };
        
        var hash = argon2.GetBytes(32);
        return $"$argon2id$v=19$m=65536,t=3,p=4${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public bool Verify(string password, string hash)
    {
        // Parse hash and verify
        var parts = hash.Split('$');
        if (parts.Length != 6) return false;
        
        var salt = Convert.FromBase64String(parts[4]);
        var expectedHash = Convert.FromBase64String(parts[5]);
        
        var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt,
            DegreeOfParallelism = 4,
            MemorySize = 65536,
            Iterations = 3
        };
        
        var actualHash = argon2.GetBytes(32);
        return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
    }

    public bool NeedsRehash(string hash) => false;
}
```

### JWT Token Service

```csharp
// Services/JwtTokenService.cs
public interface IJwtTokenService
{
    string GenerateAccessToken(User user);
    string GenerateRefreshToken();
    ClaimsPrincipal? ValidateToken(string token);
}

public class JwtTokenService : IJwtTokenService
{
    private readonly JwtOptions _options;
    private readonly SymmetricSecurityKey _signingKey;

    public JwtTokenService(IOptions<JwtOptions> options)
    {
        _options = options.Value;
        _signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_options.Secret));
    }

    public string GenerateAccessToken(User user)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.Email, user.Email),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Iat, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new("role", user.Role)
        };

        var token = new JwtSecurityToken(
            issuer: _options.Issuer,
            audience: _options.Audience,
            claims: claims,
            notBefore: DateTime.UtcNow,
            expires: DateTime.UtcNow.AddMinutes(_options.AccessTokenExpirationMinutes),
            signingCredentials: new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256)
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public string GenerateRefreshToken()
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(64));
    }

    public ClaimsPrincipal? ValidateToken(string token)
    {
        var handler = new JwtSecurityTokenHandler();
        
        try
        {
            var principal = handler.ValidateToken(token, new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = _options.Issuer,
                ValidAudience = _options.Audience,
                IssuerSigningKey = _signingKey,
                ClockSkew = TimeSpan.Zero,
                RequireExpirationTime = true,
                RequireSignedTokens = true,
            }, out _);

            return principal;
        }
        catch (SecurityTokenException)
        {
            return null;
        }
    }
}

public class JwtOptions
{
    public string Secret { get; set; } = "";
    public string Issuer { get; set; } = "myapp";
    public string Audience { get; set; } = "myapp-api";
    public int AccessTokenExpirationMinutes { get; set; } = 15;
    public int RefreshTokenExpirationDays { get; set; } = 7;
}
```

---

## Minimal APIs (ASP.NET Core 8+)

```csharp
// Minimal API with security
var api = app.MapGroup("/api/v1").RequireAuthorization();

api.MapGet("/users/{id:guid}", async (Guid id, IUserService service, HttpContext http) =>
{
    var currentUserId = http.User.FindFirstValue(ClaimTypes.NameIdentifier)!;
    var currentUserRole = http.User.FindFirstValue(ClaimTypes.Role)!;
    
    // Authorization check
    if (currentUserId != id.ToString() && currentUserRole != "admin")
    {
        return Results.Forbid();
    }
    
    var user = await service.GetByIdAsync(id);
    return user is not null ? Results.Ok(user) : Results.NotFound();
})
.WithName("GetUser")
.Produces<User>()
.Produces(StatusCodes.Status404NotFound)
.Produces(StatusCodes.Status403Forbidden);

api.MapPost("/users", async (CreateUserRequest request, IUserService service) =>
{
    var user = await service.CreateAsync(request);
    return Results.Created($"/api/v1/users/{user.Id}", user);
})
.RequireAuthorization("AdminOnly")
.WithValidator<CreateUserRequestValidator>();
```

---

## Testing

```csharp
// Tests/SecurityTests.cs
public class SecurityTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;
    private readonly HttpClient _client;

    public SecurityTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureTestServices(services =>
            {
                // Override DB with test container
                services.RemoveDbContext<AppDbContext>();
                services.AddDbContext<AppDbContext>(options =>
                    options.UseNpgsql(TestContainerConnectionString));
            });
        });
        
        _client = _factory.CreateClient();
    }

    [Fact]
    public async Task SqlInjection_Blocked()
    {
        var injections = new[] { "admin' --", "' OR '1'='1", "'; DROP TABLE users; --" };
        
        foreach (var injection in injections)
        {
            var response = await _client.PostAsJsonAsync("/api/auth/login", new
            {
                email = injection,
                password = "anything"
            });
            
            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }
    }

    [Fact]
    public async Task XssPayload_Sanitized()
    {
        var token = await GetAuthToken();
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        
        var response = await _client.PostAsJsonAsync("/api/comments", new { text = "<script>alert(1)</script>" });
        
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        var content = await response.Content.ReadFromJsonAsync<JsonElement>();
        content.GetProperty("text").GetString().Should().NotContain("<script>");
    }

    [Fact]
    public async Task RateLimit_OnAuth()
    {
        for (int i = 0; i < 5; i++)
        {
            await _client.PostAsJsonAsync("/api/auth/login", new { email = "x", password = "x" });
        }
        
        var response = await _client.PostAsJsonAsync("/api/auth/login", new { email = "x", password = "x" });
        response.StatusCode.Should().Be(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task CspHeader_Present()
    {
        var response = await _client.GetAsync("/");
        response.Headers.Should().ContainKey("Content-Security-Policy");
        response.Headers.GetValues("Content-Security-Policy").First().Should().Contain("nonce-");
    }

    [Fact]
    public async Task NoStackTraces_InErrors()
    {
        var response = await _client.GetAsync("/api/nonexistent");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        
        var body = await response.Content.ReadAsStringAsync();
        body.ToLower().Should().NotContain("stack");
        body.ToLower().Should().NotContain("trace");
        body.ToLower().Should().NotContain("at ");
    }
}
```

---

## Further Reading

- [ASP.NET Core Security](https://learn.microsoft.com/en-us/aspnet/core/security/)
- [OWASP .NET](https://cheatsheetseries.owasp.org/cheatsheets/ASP_NET_Core_Security_Cheat_Sheet.html)
- [FluentValidation](https://fluentvalidation.net/)
- [BCrypt.NET](https://github.com/BcryptNet/bcrypt.net)
- [Argon2](https://github.com/kmaragon/Konscious.Security.Cryptography)

---

*.NET 8+ has secure defaults: minimal APIs, built-in rate limiting, native AOT, great DI. Use EF Core parameters. Validate with FluentValidation. Hash with BCrypt/Argon2. JWT with short expiry. Test with WebApplicationFactory.*