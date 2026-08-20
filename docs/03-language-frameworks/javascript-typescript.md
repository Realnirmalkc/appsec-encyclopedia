# JavaScript / TypeScript Security

Secure patterns for Node.js, Express, Next.js, React, and the npm ecosystem.

---

## Quick Wins (Do These First)

```bash
# 1. Enable strict mode everywhere
# tsconfig.json
{
  "compilerOptions": {
    "strict": true,
    "noImplicitAny": true,
    "strictNullChecks": true,
    "noUncheckedIndexedAccess": true
  }
}

# 2. Audit dependencies weekly
npm audit --audit-level=high
# Or: npx audit-ci --config audit-ci.json

# 3. Pin exact versions
# package.json - no ^ or ~
"dependencies": {
  "express": "4.18.2",
  "helmet": "7.1.0"
}

# 4. Use npm ci in CI (fails on lockfile drift)
# .github/workflows/ci.yml
- run: npm ci
```

---

## Express.js / Node.js

### Security Middleware Stack

```typescript
// security/middleware.ts
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { body, validationResult, ValidationChain } from 'express-validator';
import csrf from 'csurf';
import { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';

// CSP nonce per request
export function cspNonce(req: Request, res: Response, next: NextFunction) {
  res.locals.cspNonce = crypto.randomBytes(16).toString('base64');
  next();
}

// Trust proxy for correct IPs behind load balancer
export function trustProxy(req: Request, res: Response, next: NextFunction) {
  req.app.set('trust proxy', 1);
  next();
}

// Helmet with strict CSP
export const helmetConfig = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", (req: Request, res: Response) => `'nonce-${res.locals.cspNonce}'`],
      styleSrc: ["'self'", (req: Request, res: Response) => `'nonce-${res.locals.cspNonce}'`],
      imgSrc: ["'self'", "data:", "https:"],
      fontSrc: ["'self'"],
      connectSrc: ["'self'"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: []
    }
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  permissionsPolicy: {
    features: {
      geolocation: [], microphone: [], camera: [], payment: [], usb: []
    }
  },
  crossOriginEmbedderPolicy: true,
  crossOriginOpenerPolicy: { policy: 'same-origin' },
  crossOriginResourcePolicy: { policy: 'same-origin' },
  dnsPrefetchControl: { allow: false },
  expectCt: { maxAge: 86400, enforce: true },
  frameguard: { action: 'deny' },
  hidePoweredBy: true,
  ieNoOpen: true,
  noSniff: true,
  originAgentCluster: true,
  xssFilter: true
});

// Rate limiting - global
export const globalRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests' }
});

// Stricter rate limit on auth
export const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: 'Too many login attempts' },
  skip: (req) => !['/api/auth/login', '/api/auth/register'].includes(req.path)
});

// Body parsing with size limits
export const bodyParsers = [
  express.json({ limit: '100kb' }),
  express.urlencoded({ extended: true, limit: '100kb' })
];

// CSRF protection (disable for API with Bearer tokens)
export const csrfProtection = csrf({
  cookie: { httpOnly: true, secure: true, sameSite: 'strict' }
});

export function conditionalCsrf(req: Request, res: Response, next: NextFunction) {
  if (req.path.startsWith('/api/') && req.headers.authorization?.startsWith('Bearer ')) {
    return next();
  }
  csrfProtection(req, res, next);
}

// Validation error handler
export function handleValidationErrors(req: Request, res: Response, next: NextFunction) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }
  next();
}

// Compose all security middleware
export const securityMiddleware = [
  trustProxy,
  helmetConfig,
  cspNonce,
  globalRateLimit,
  authRateLimit,
  ...bodyParsers,
  conditionalCsrf
];
```

### Secure Route Patterns

```typescript
// routes/users.ts
import { Router, Request, Response } from 'express';
import { body, param } from 'express-validator';
import { securityMiddleware, handleValidationErrors } from '../security/middleware';
import { UserService } from '../services/userService';
import { requireAuth, requireRole } from '../auth/middleware';

const router = Router();
const userService = new UserService();

// Validation chains
const createUserValidation = [
  body('email').isEmail().normalizeEmail().withMessage('Valid email required'),
  body('password')
    .isLength({ min: 12 })
    .matches(/[A-Z]/).withMessage('Uppercase required')
    .matches(/[a-z]/).withMessage('Lowercase required')
    .matches(/\d/).withMessage('Number required')
    .matches(/[!@#$%^&*]/).withMessage('Special char required'),
  body('name').trim().isLength({ min: 1, max: 100 }).escape(),
  handleValidationErrors
];

const updateUserValidation = [
  param('id').isUUID().withMessage('Valid UUID required'),
  body('name').optional().trim().isLength({ max: 100 }).escape(),
  body('email').optional().isEmail().normalizeEmail(),
  handleValidationErrors
];

// Routes with security middleware
router.post('/users', securityMiddleware, createUserValidation, async (req: Request, res: Response) => {
  try {
    const user = await userService.create(req.body);
    res.status(201).json(user);
  } catch (error) {
    if (error.code === 'P2002') { // Prisma unique constraint
      return res.status(409).json({ error: 'Email already exists' });
    }
    throw error;
  }
});

router.get('/users/:id', securityMiddleware, updateUserValidation, requireAuth, async (req: Request, res: Response) => {
  const user = await userService.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'Not found' });

  // Authorization: users can only see own data unless admin
  if (user.id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Access denied' });
  }

  res.json(user);
});

router.patch('/users/:id', securityMiddleware, updateUserValidation, requireAuth, async (req: Request, res: Response) => {
  // Same authorization check
  if (req.params.id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Access denied' });
  }

  const user = await userService.update(req.params.id, req.body);
  res.json(user);
});

export default router;
```

### Database: Prisma (Parameterized by Default)

```typescript
// services/userService.ts
import { PrismaClient, Prisma } from '@prisma/client';

const prisma = new PrismaClient({
  log: process.env.NODE_ENV === 'development' ? ['query', 'error', 'warn'] : ['error']
});

export class UserService {
  async create(data: { email: string; password: string; name: string }) {
    const passwordHash = await bcrypt.hash(data.password, 12);
    return prisma.user.create({
      data: {
        email: data.email,
        passwordHash,
        name: data.name,
        role: 'user'
      },
      select: { id: true, email: true, name: true, role: true, createdAt: true }
    });
  }

  async findById(id: string) {
    return prisma.user.findUnique({
      where: { id },
      select: { id: true, email: true, name: true, role: true, createdAt: true }
    });
  }

  async findByEmail(email: string) {
    return prisma.user.findUnique({ where: { email } });
  }

  async update(id: string, data: Partial<{ name: string; email: string }>) {
    return prisma.user.update({
      where: { id },
      data,
      select: { id: true, email: true, name: true, role: true }
    });
  }

  // Raw query - STILL parameterized!
  async searchUsers(query: string) {
    return prisma.$queryRaw`
      SELECT id, email, name FROM users
      WHERE email ILIKE ${`%${query}%`} OR name ILIKE ${`%${query}%`}
      LIMIT 20
    `;
  }
}
```

---

## Next.js (App Router)

### Secure Configuration

```javascript
// next.config.js
/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,

  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-DNS-Prefetch-Control', value: 'off' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'geolocation=(), microphone=(), camera=()' }
        ]
      }
    ];
  },

  serverActions: {
    allowedOrigins: ['myapp.com', '*.myapp.com']
  },

  experimental: {
    serverActions: true
  }
};

module.exports = nextConfig;
```

```typescript
// middleware.ts
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

export function middleware(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64');
  const response = NextResponse.next();

  const csp = `
    default-src 'self';
    script-src 'self' 'nonce-${nonce}';
    style-src 'self' 'nonce-${nonce}';
    img-src 'self' data: https:;
    font-src 'self';
    connect-src 'self';
    frame-ancestors 'none';
    base-uri 'self';
    form-action 'self';
    object-src 'none';
    upgrade-insecure-requests;
  `.replace(/\s+/g, ' ').trim();

  response.headers.set('Content-Security-Policy', csp);
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  response.headers.set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  response.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  response.headers.set('Cross-Origin-Opener-Policy', 'same-origin');
  response.headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  response.headers.set('X-CSP-Nonce', nonce);

  return response;
}

export const config = {
  matcher: [
    '/((?!api|_next/static|_next/image|favicon.ico|robots.txt|sitemap.xml).*)'
  ]
};
```

### Server Actions (Secure by Default)

```typescript
// actions/userActions.ts
'use server';

import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { prisma } from '@/lib/prisma';
import { getSession } from '@/lib/auth';
import { hashPassword } from '@/lib/crypto';

const UpdateProfileSchema = z.object({
  name: z.string().min(1).max(100),
  email: z.string().email()
});

export async function updateProfile(formData: FormData) {
  const session = await getSession();
  if (!session) throw new Error('Unauthorized');

  const parsed = UpdateProfileSchema.safeParse({
    name: formData.get('name'),
    email: formData.get('email')
  });

  if (!parsed.success) {
    return { error: 'Invalid input', issues: parsed.error.flatten() };
  }

  // Authorization: users can only update own profile
  const user = await prisma.user.update({
    where: { id: session.user.id },
    data: { name: parsed.data.name, email: parsed.data.email },
    select: { id: true, name: true, email: true }
  });

  revalidatePath('/profile');
  return { user };
}

export async function changePassword(formData: FormData) {
  const session = await getSession();
  if (!session) throw new Error('Unauthorized');

  const currentPassword = formData.get('currentPassword') as string;
  const newPassword = formData.get('newPassword') as string;

  // Validate
  if (newPassword.length < 12) throw new Error('Password too short');

  // Verify current password
  const user = await prisma.user.findUnique({ where: { id: session.user.id } });
  const valid = await bcrypt.compare(currentPassword, user!.passwordHash);
  if (!valid) throw new Error('Current password incorrect');

  // Update
  await prisma.user.update({
    where: { id: session.user.id },
    data: { passwordHash: await hashPassword(newPassword) }
  });

  return { success: true };
}
```

---

## React (Client-Side)

### XSS Prevention

```tsx
// components/Comment.tsx - SAFE by default
interface CommentProps {
  text: string;
  allowHtml?: boolean;
}

export function Comment({ text, allowHtml = false }: CommentProps) {
  if (allowHtml) {
    // MUST sanitize first!
    import DOMPurify from 'dompurify';
    const clean = DOMPurify.sanitize(text, {
      ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a'],
      ALLOWED_ATTR: ['href']
    });
    return <div dangerouslySetInnerHTML={{ __html: clean }} />;
  }

  // Default: React escapes automatically
  return <div className="comment">{text}</div>;
}

// components/SearchResults.tsx - SAFE
export function SearchResults({ query, results }: { query: string; results: string[] }) {
  return (
    <div>
      <p>Results for: {query}</p>  {/* Auto-escaped */}
      <ul>
        {results.map(r => <li key={r}>{r}</li>)}  {/* Auto-escaped */}
      </ul>
    </div>
  );
}
```

### Secure Props Pattern

```tsx
// types/security.ts
type SafeString = string & { __brand: 'safe' };

function safeString(s: string): SafeString {
  return s as SafeString;
}

// components/Button.tsx
interface ButtonProps {
  onClick: () => void;
  children: React.ReactNode;
  variant?: 'primary' | 'secondary' | 'danger';
  // Never accept onClick as string!
}

export function Button({ onClick, children, variant = 'primary' }: ButtonProps) {
  return (
    <button
      className={`btn btn-${variant}`}
      onClick={onClick}
    >
      {children}
    </button>
  );
}
```

---

## npm Security

### Package.json Hardening

```json
{
  "scripts": {
    "audit": "npm audit --audit-level=high",
    "audit:fix": "npm audit fix --force",
    "prepare": "husky install",
    "prepublishOnly": "npm run audit && npm test"
  },
  "engines": {
    "node": ">=20.0.0"
  },
  "packageManager": "npm@10.2.0"
}
```

### Dependency Policy

```markdown
# DEPENDENCY_POLICY.md

## Adding Dependencies
1. Check: `npm view <pkg> time.modified` - recent maintenance?
2. Check: `npm view <pkg> maintainers` - multiple maintainers?
3. Check: `npm view <pkg> dependencies` - minimal deps?
4. Check: `npm audit <pkg>` - no known vulns?
5. Prefer: Native Node.js APIs over packages
6. Document: Why this package? Alternatives considered?

## Updating Dependencies
- Weekly: `npm audit --audit-level=high`
- Monthly: `npm outdated` → review each major
- Before deploy: `npm ci && npm audit`
- Pin exact versions in package.json
- Use `npm ci` in CI (fails on lockfile drift)

## Supply Chain
- Enable 2FA on npm account
- Use `npm publish --access=restricted` for private
- Monitor: `npm subscribe <pkg>` for security advisories
- Consider: Socket.dev, Snyk, GitHub Dependabot
```

---

## TypeScript Security Patterns

### Branded Types for Validation

```typescript
// types/branded.ts
type Brand<T, B> = T & { __brand: B };

type Email = Brand<string, 'Email'>;
type UUID = Brand<string, 'UUID'>;
type SafeHtml = Brand<string, 'SafeHtml'>;

function validateEmail(input: string): Email {
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input)) {
    throw new Error('Invalid email');
  }
  return input as Email;
}

function validateUUID(input: string): UUID {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input)) {
    throw new Error('Invalid UUID');
  }
  return input as UUID;
}

// Usage - compiler prevents mixing
function sendEmail(to: Email, body: SafeHtml) { ... }

// sendEmail("not-an-email", "<script>"); // TypeError!
// sendEmail(validateEmail("user@test.com"), sanitize(html)); // OK
```

### Zod for Runtime Validation

```typescript
// schemas/user.ts
import { z } from 'zod';

export const CreateUserSchema = z.object({
  email: z.string().email(),
  password: z.string()
    .min(12, 'Password must be at least 12 characters')
    .regex(/[A-Z]/, 'Must contain uppercase')
    .regex(/[a-z]/, 'Must contain lowercase')
    .regex(/\d/, 'Must contain number')
    .regex(/[!@#$%^&*]/, 'Must contain special character'),
  name: z.string().min(1).max(100).transform(s => s.trim())
});

export type CreateUserInput = z.infer<typeof CreateUserSchema>;

// In route
app.post('/users', async (req, res) => {
  const result = CreateUserSchema.safeParse(req.body);
  if (!result.success) {
    return res.status(400).json({ errors: result.error.flatten() });
  }
  // result.data is typed and validated
  const user = await userService.create(result.data);
  res.status(201).json(user);
});
```

---

## Testing Security

```typescript
// tests/security.test.ts
import request from 'supertest';
import { app } from '../app';

describe('Security', () => {
  test('SQL injection in login blocked', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: "admin' --", password: 'x' });
    expect(res.status).toBe(401);
  });

  test('XSS payload sanitized', async () => {
    const res = await request(app)
      .post('/api/comments')
      .send({ text: '<script>alert(1)</script>' });
    expect(res.body.text).not.toContain('<script>');
  });

  test('IDOR blocked', async () => {
    const res = await request(app)
      .get('/api/users/other-user-id/orders')
      .set('Authorization', `Bearer ${user1Token}`);
    expect(res.status).toBe(403);
  });

  test('Rate limiting works', async () => {
    for (let i = 0; i < 6; i++) {
      await request(app).post('/api/auth/login').send({ email: 'x', password: 'x' });
    }
    const res = await request(app).post('/api/auth/login').send({ email: 'x', password: 'x' });
    expect(res.status).toBe(429);
  });
});
```

---

## Further Reading

- [Node.js Security Best Practices](https://github.com/goldbergyoni/nodebestpractices#security)
- [OWASP Node.js](https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html)
- [Next.js Security](https://nextjs.org/docs/advanced-features/security)
- [React Security](https://react.dev/learn/security)
- [Zod](https://zod.dev/)
- [DOMPurify](https://github.com/cure53/DOMPurify)

---

*JavaScript ecosystem moves fast. Pin versions. Audit weekly. Trust nothing from npm without verification.*