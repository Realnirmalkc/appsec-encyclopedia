# Java & Kotlin Security

Secure patterns for Spring Boot, Quarkus, Micronaut, and Kotlin.

---

## Quick Wins

```bash
# 1. Dependency scanning (OWASP)
./gradlew dependencyCheckAnalyze
# or Maven: mvn org.owasp:dependency-check-maven:check

# 2. Static analysis
# SpotBugs + FindSecBugs
./gradlew spotbugsMain

# 3. Secret detection
./gradlew truffleHog

# 4. SonarQube / SonarCloud
./gradlew sonarqube

# 5. Pin versions in gradle.properties / pom.xml
# NO dynamic versions: implementation 'org.springframework.boot:spring-boot-starter-web:+'
```

---

## Spring Boot: Secure by Default

### Security Configuration

```java
// config/SecurityConfig.java
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true, securedEnabled = true, jsr250Enabled = true)
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // Security headers
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp
                    .policyDirectives("default-src 'self'; " +
                        "script-src 'self' 'nonce-{nonce}'; " +
                        "style-src 'self' 'nonce-{nonce}'; " +
                        "img-src 'self' data: https:; " +
                        "font-src 'self'; " +
                        "connect-src 'self'; " +
                        "frame-ancestors 'none'; " +
                        "base-uri 'self'; " +
                        "form-action 'self'; " +
                        "object-src 'none'; " +
                        "upgrade-insecure-requests")
                )
                .frameOptions(FrameOptionsConfig::deny)
                .contentTypeOptions(ContentTypeOptionsConfig::disable)
                .httpStrictTransportSecurity(hsts -> hsts
                    .maxAgeInSeconds(31536000)
                    .includeSubDomains(true)
                    .preload(true)
                )
                .referrerPolicy(ReferrerPolicyConfig::strictOriginWhenCrossOrigin)
                .permissionsPolicy(permissions -> permissions
                    .policy("geolocation=(), microphone=(), camera=()")
                )
            )
            // CSRF - enabled by default for stateful, configure for stateless
            .csrf(csrf -> csrf
                .ignoringRequestMatchers("/api/public/**")  // Public endpoints
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            )
            // CORS
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            // Session management
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS)  // For JWT
                .maximumSessions(1)
                .maxSessionsPreventsLogin(false)
            )
            // Authorization
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health").permitAll()
                .requestMatchers("/api/auth/**").permitAll()
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated()
            )
            // Exception handling - no stack traces
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint((request, response, authException) -> {
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    response.getWriter().write("{\"error\":\"Unauthorized\"}");
                })
                .accessDeniedHandler((request, response, accessDeniedException) -> {
                    response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    response.getWriter().write("{\"error\":\"Access denied\"}");
                })
            );

        return http.build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of("https://app.example.com"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-CSRF-Token"));
        config.setExposedHeaders(List.of("X-Request-ID"));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
```

### JWT Authentication

```java
// security/JwtAuthenticationFilter.java
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenProvider tokenProvider;
    private final UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        
        String token = extractToken(request);
        
        if (token != null && tokenProvider.validateToken(token)) {
            String username = tokenProvider.getUsername(token);
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);
            
            UsernamePasswordAuthenticationToken authentication = 
                new UsernamePasswordAuthenticationToken(
                    userDetails, null, userDetails.getAuthorities()
                );
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(authentication);
        }
        
        filterChain.doFilter(request, response);
    }

    private String extractToken(HttpServletRequest request) {
        String bearer = request.getHeader("Authorization");
        if (bearer != null && bearer.startsWith("Bearer ")) {
            return bearer.substring(7);
        }
        return null;
    }
}
```

```java
// security/JwtTokenProvider.java
@Component
@RequiredArgsConstructor
public class JwtTokenProvider {

    @Value("${app.jwt.secret}")
    private String secret;
    
    @Value("${app.jwt.expiration-ms:900000}")  // 15 min
    private long expirationMs;

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
    }

    public String generateToken(UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("roles", userDetails.getAuthorities().stream()
            .map(GrantedAuthority::getAuthority)
            .toList());
        
        return Jwts.builder()
            .claims(claims)
            .subject(userDetails.getUsername())
            .issuer("myapp")
            .audience().add("myapp-api").and()
            .issuedAt(new Date())
            .expiration(new Date(System.currentTimeMillis() + expirationMs))
            .id(UUID.randomUUID().toString())
            .signWith(getSigningKey(), Jwts.SIG.HS256)
            .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                .verifyWith(getSigningKey())
                .requireIssuer("myapp")
                .requireAudience("myapp-api")
                .build()
                .parseSignedClaims(token);
            return true;
        } catch (JwtException | IllegalArgumentException e) {
            return false;
        }
    }

    public String getUsername(String token) {
        return Jwts.parser()
            .verifyWith(getSigningKey())
            .build()
            .parseSignedClaims(token)
            .getPayload()
            .getSubject();
    }
}
```

### Parameterized Queries (JPA/Hibernate)

```java
// repository/UserRepository.java
@Repository
public interface UserRepository extends JpaRepository<User, UUID> {
    
    // SAFE - parameterized by Spring Data
    Optional<User> findByEmailAndIsActiveTrue(String email);
    
    // SAFE - @Query with named parameters
    @Query("SELECT u FROM User u WHERE u.email LIKE %:pattern% OR u.name LIKE %:pattern%")
    Page<User> search(@Param("pattern") String pattern, Pageable pageable);
    
    // SAFE - native query with parameters
    @Query(value = "SELECT * FROM users WHERE email = :email AND is_active = true", nativeQuery = true)
    Optional<User> findByEmailNative(@Param("email") String email);
}
```

```java
// DANGEROUS - NEVER DO THIS
@Query("SELECT u FROM User u WHERE u.email = '" + email + "'")  // STRING CONCATENATION!
User findByEmail(String email);

// SAFE ALTERNATIVE - if you MUST use dynamic queries
public Optional<User> findByEmailSafe(String email) {
    CriteriaBuilder cb = entityManager.getCriteriaBuilder();
    CriteriaQuery<User> query = cb.createQuery(User.class);
    Root<User> user = query.from(User.class);
    query.select(user).where(cb.equal(user.get("email"), email));
    return entityManager.createQuery(query).getResultStream().findFirst();
}
```

### Input Validation (Bean Validation)

```java
// dto/CreateUserRequest.java
@Data
@Validated
public class CreateUserRequest {
    
    @NotBlank
    @Email
    @Size(max = 254)
    private String email;
    
    @NotBlank
    @Size(min = 12, max = 128)
    @Pattern(regexp = "^(?=.*[A-Z])(?=.*[a-z])(?=.*\\d)(?=.*[!@#$%^&*]).+$", 
             message = "Password must contain upper, lower, digit, special")
    private String password;
    
    @NotBlank
    @Size(min = 1, max = 100)
    @Pattern(regexp = "^[^<>]*$", message = "No HTML tags allowed")
    private String name;
}
```

```java
// controller/AuthController.java
@RestController
@RequestMapping("/api/auth")
@Validated
public class AuthController {

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody CreateUserRequest request) {
        // Validation happens automatically via @Valid
        // MethodArgumentNotValidException thrown if invalid
        return ResponseEntity.ok(authService.register(request));
    }
}
```

### Password Encoding

```java
// config/PasswordConfig.java
@Configuration
public class PasswordConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        // Argon2id (Spring Security 5.8+)
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
        // Or explicit:
        // return new Argon2PasswordEncoder(16, 32, 3, 65536, 4);
    }
}
```

```java
// service/UserService.java
@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public User register(CreateUserRequest request) {
        // Check if exists (race condition handled by DB unique constraint)
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new EmailAlreadyExistsException();
        }
        
        User user = User.builder()
            .email(request.getEmail())
            .passwordHash(passwordEncoder.encode(request.getPassword()))
            .name(request.getName())
            .role(Role.USER)
            .isActive(true)
            .build();
        
        return userRepository.save(user);
    }
    
    public boolean verifyPassword(String rawPassword, String encodedPassword) {
        return passwordEncoder.matches(rawPassword, encodedPassword);
    }
}
```

---

## Kotlin Specifics

### Data Classes + Validation

```kotlin
// dto/CreateUserRequest.kt
data class CreateUserRequest(
    @field:NotBlank @field:Email @field:Size(max = 254)
    val email: String,
    
    @field:NotBlank @field:Size(min = 12, max = 128)
    @field:Pattern(regexp = "^(?=.*[A-Z])(?=.*[a-z])(?=.*\\d)(?=.*[!@#$%^&*]).+\$")
    val password: String,
    
    @field:NotBlank @field:Size(min = 1, max = 100)
    @field:Pattern(regexp = "^[^<>]*\$")
    val name: String
)

// Coroutines + R2DBC (reactive, non-blocking)
@Repository
interface UserRepository : CoroutineCrudRepository<User, UUID> {
    suspend fun findByEmailAndIsActiveTrue(email: String): User?
    
    @Query("SELECT * FROM users WHERE email = \$1 AND is_active = true")
    suspend fun findByEmailNative(email: String): User?
}
```

### Sealed Classes for Error Handling

```kotlin
// common/Result.kt
sealed interface Result<out T> {
    data class Success<T>(val value: T) : Result<T>
    data class Failure(val error: AppError) : Result<Nothing>
}

sealed class AppError(
    val code: String,
    val message: String,
    val status: HttpStatus
) {
    object NotFound : AppError("NOT_FOUND", "Resource not found", HttpStatus.NOT_FOUND)
    object Unauthorized : AppError("UNAUTHORIZED", "Authentication required", HttpStatus.UNAUTHORIZED)
    object Forbidden : AppError("FORBIDDEN", "Access denied", HttpStatus.FORBIDDEN)
    data class ValidationError(val errors: Map<String, List<String>>) : 
        AppError("VALIDATION_ERROR", "Invalid input", HttpStatus.BAD_REQUEST)
    object Internal : AppError("INTERNAL_ERROR", "Internal server error", HttpStatus.INTERNAL_SERVER_ERROR)
}

// Global exception handler
@RestControllerAdvice
class GlobalExceptionHandler {
    @ExceptionHandler
    fun handleAppError(e: AppError): ResponseEntity<ErrorResponse> = 
        ResponseEntity.status(e.status).body(ErrorResponse(e.code, e.message))
    
    @ExceptionHandler
    fun handleMethodArgumentNotValid(e: MethodArgumentNotValidException): ResponseEntity<AppError> {
        val errors = e.bindingResult.fieldErrors
            .groupBy { it.field }
            .mapValues { (_, errs) -> errs.map { it.defaultMessage!! } }
        return ResponseEntity.badRequest().body(AppError.ValidationError(errors))
    }
}
```

---

## Testing

```java
// UserRepositoryTest.java
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Testcontainers
class UserRepositoryTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16")
        .withDatabaseName("test")
        .withUsername("test")
        .withPassword("test");

    @Autowired
    private UserRepository userRepository;

    @Test
    void sqlInjectionBlocked() {
        // Injection attempts return empty, not error
        assertThat(userRepository.findByEmailAndIsActiveTrue("admin' --")).isEmpty();
        assertThat(userRepository.findByEmailAndIsActiveTrue("' OR '1'='1")).isEmpty();
        assertThat(userRepository.findByEmailAndIsActiveTrue("'; DROP TABLE users; --")).isEmpty();
    }
}
```

```java
// SecurityIntegrationTest.java
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
class SecurityIntegrationTest {

    @Autowired
    private TestRestTemplate restTemplate;

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16");

    @Test
    void rateLimitOnAuth() {
        for (int i = 0; i < 5; i++) {
            restTemplate.postForEntity("/api/auth/login", 
                new LoginRequest("test@test.com", "wrong"), String.class);
        }
        
        ResponseEntity<String> response = restTemplate.postForEntity("/api/auth/login",
            new LoginRequest("test@test.com", "wrong"), String.class);
        
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
    }

    @Test
    void cspHeaderPresent() {
        ResponseEntity<String> response = restTemplate.getForEntity("/", String.class);
        assertThat(response.getHeaders().getFirst("Content-Security-Policy"))
            .contains("nonce-");
    }

    @Test
    void noStackTracesInErrors() {
        ResponseEntity<String> response = restTemplate.getForEntity("/api/nonexistent", String.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(response.getBody().toLowerCase()).doesNotContain("trace");
        assertThat(response.getBody().toLowerCase()).doesNotContain("at ");
    }
}
```

---

## Kotlin Testing (Kotest)

```kotlin
// SecuritySpec.kt
class SecuritySpec : FunSpec({
    test("SQL injection blocked") {
        val repo = userRepository()
        repo.findByEmailAndIsActiveTrue("admin' --") shouldBe null
        repo.findByEmailAndIsActiveTrue("' OR '1'='1") shouldBe null
        repo.findByEmailAndIsActiveTrue("'; DROP TABLE users; --") shouldBe null
    }

    test("Password hashing uses Argon2id") {
        val hash = passwordEncoder.encode("StrongPass123!")
        hash.shouldStartWith("$argon2id$")
        passwordEncoder.matches("StrongPass123!", hash) shouldBe true
        passwordEncoder.matches("wrong", hash) shouldBe false
    }

    test("Rate limit on auth") {
        repeat(5) { client.post("/api/auth/login").body(LoginRequest("x", "x")) }
        val response = client.post("/api/auth/login").body(LoginRequest("x", "x"))
        response.statusCode shouldBe HttpStatus.TOO_MANY_REQUESTS.value()
    }
})
```

---

## Further Reading

- [Spring Security](https://spring.io/projects/spring-security)
- [OWASP Java](https://cheatsheetseries.owasp.org/cheatsheets/Java_Security_Cheat_Sheet.html)
- [OWASP Dependency Check](https://owasp.org/www-project-dependency-check/)
- [SpotBugs + FindSecBugs](https://find-sec-bugs.github.io/)
- [Kotlin Security](https://kotlinlang.org/docs/security.html)

---

*Spring Boot + Java/Kotlin: secure defaults, strong types, great ecosystem. Use JPA parameters. Validate with Bean Validation. Encode with Argon2id. JWT with short expiry + rotation. Test with Testcontainers.*