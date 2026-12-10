import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname);
const PORT = Number(process.env.PORT || 3000);

const ALLOWED_ROLES = new Set(['ROLE_LIBRARIAN', 'ROLE_MEMBER']);
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{3,64}$/;
const ISBN_REGEX = /^(?:\d{10}|\d{13})$/;
const SAFE_REQUEST_ID_REGEX = /^[a-zA-Z0-9._-]{8,64}$/;

const JWT_ISSUER = process.env.JWT_ISSUER || 'library-auth-service';
const JWT_AUDIENCE = process.env.JWT_AUDIENCE || 'library-api';
const DEFAULT_TTL_SECONDS = clampInt(Number(process.env.JWT_EXPIRATION_SECONDS || 3600), 60, 86400);
const CLOCK_SKEW_SECONDS = clampInt(Number(process.env.JWT_CLOCK_SKEW_SECONDS || 30), 0, 300);
const MAX_TOKEN_LENGTH = clampInt(Number(process.env.JWT_MAX_TOKEN_LENGTH || 4096), 256, 16384);
const REQUIRE_CONFIGURED_SECRET = process.env.JWT_REQUIRE_CONFIGURED_SECRET === 'true';

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, Math.trunc(value)));
}

function resolveSigningKey(): Buffer {
  const configured = process.env.JWT_SECRET?.trim();
  if (!configured) {
    if (REQUIRE_CONFIGURED_SECRET) {
      throw new Error('JWT_SECRET must be configured when JWT_REQUIRE_CONFIGURED_SECRET=true.');
    }
    return crypto.randomBytes(32);
  }
  if (Buffer.byteLength(configured, 'utf8') < 32) {
    throw new Error('JWT_SECRET must be at least 32 bytes (256 bits) for HS256.');
  }
  return Buffer.from(configured, 'utf8');
}

const SIGNING_KEY = resolveSigningKey();

interface JwtClaims {
  subject: string;
  role: string;
  issuer: string;
  audience: string;
  issuedAt: string;
  expiresAt: string;
  tokenId: string;
}

interface AuthenticatedRequest extends Request {
  jwtClaims?: JwtClaims;
  requestId?: string;
}

interface BookRecord {
  id: number;
  title: string;
  author: string;
  isbn: string;
  copiesAvailable: number;
  addedBy: string;
  createdAt: string;
}

interface LoanRecord {
  loanId: number;
  bookId: number;
  bookTitle: string;
  borrower: string;
  durationDays: number;
  borrowedAt: string;
  dueAt: string;
}

const books = new Map<number, BookRecord>();
const loans = new Map<number, LoanRecord>();
let nextBookId = 1;
let nextLoanId = 1;

function seedCatalog(): void {
  const seeds = [
    { title: 'Distributed Systems Architecture', author: 'Elena Rostova', isbn: '9780134190440', copies: 4 },
    { title: 'Stateless API Security Patterns', author: 'Marcus Vance', isbn: '9780134685991', copies: 3 },
    { title: 'Applied Symmetric Cryptography', author: 'Nadia Chen', isbn: '9780201633610', copies: 2 },
  ];
  for (const seed of seeds) {
    const id = nextBookId++;
    books.set(id, {
      id,
      title: seed.title,
      author: seed.author,
      isbn: seed.isbn,
      copiesAvailable: seed.copies,
      addedBy: 'system',
      createdAt: new Date().toISOString(),
    });
  }
}
seedCatalog();

function toBase64Url(data: Buffer | string): string {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return buf.toString('base64url');
}

function fromBase64Url(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error('Malformed base64url segment.');
  }
  return Buffer.from(segment, 'base64url');
}

function computeHmac(signingInput: string): Buffer {
  return crypto.createHmac('sha256', SIGNING_KEY).update(signingInput, 'utf8').digest();
}

function generateJwt(username: string, role: string, ttlSeconds: number) {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + ttlSeconds;
  const jti = crypto.randomUUID();

  const headerB64 = toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadB64 = toBase64Url(
    JSON.stringify({
      sub: username,
      role,
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      iat: nowSec,
      nbf: nowSec,
      exp: expSec,
      jti,
    }),
  );

  const signingInput = `${headerB64}.${payloadB64}`;
  const sigB64 = toBase64Url(computeHmac(signingInput));

  return {
    token: `${signingInput}.${sigB64}`,
    tokenType: 'Bearer',
    issuedAt: new Date(nowSec * 1000).toISOString(),
    expiresAt: new Date(expSec * 1000).toISOString(),
    subject: username,
    role,
  };
}

class JwtVerifyError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function verifyJwt(token: string): JwtClaims {
  if (!token || token.trim().length === 0) {
    throw new JwtVerifyError('AUTH_TOKEN_MISSING', 'Bearer token is missing.');
  }
  if (token.length > MAX_TOKEN_LENGTH) {
    throw new JwtVerifyError('AUTH_TOKEN_MALFORMED', 'Token exceeds maximum allowed length.');
  }

  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new JwtVerifyError('AUTH_TOKEN_MALFORMED', 'Malformed JWT structure.');
  }

  let header: Record<string, unknown>;
  try {
    header = JSON.parse(fromBase64Url(parts[0]).toString('utf8'));
  } catch {
    throw new JwtVerifyError('AUTH_TOKEN_MALFORMED', 'Malformed JWT header.');
  }

  if (header.alg !== 'HS256' || header.typ !== 'JWT') {
    throw new JwtVerifyError('AUTH_ALGORITHM_UNSUPPORTED', 'Unsupported JWT header algorithm or type.');
  }

  let providedSig: Buffer;
  try {
    providedSig = fromBase64Url(parts[2]);
  } catch {
    throw new JwtVerifyError('AUTH_TOKEN_MALFORMED', 'Malformed JWT signature encoding.');
  }

  const expectedSig = computeHmac(`${parts[0]}.${parts[1]}`);
  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(expectedSig, providedSig)) {
    throw new JwtVerifyError('AUTH_SIGNATURE_INVALID', 'Invalid JWT signature.');
  }

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(fromBase64Url(parts[1]).toString('utf8'));
  } catch {
    throw new JwtVerifyError('AUTH_TOKEN_MALFORMED', 'Malformed JWT payload.');
  }

  if (payload.iss !== JWT_ISSUER) {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'Invalid token issuer.');
  }
  if (payload.aud !== JWT_AUDIENCE) {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'Invalid token audience.');
  }
  if (typeof payload.sub !== 'string' || !USERNAME_REGEX.test(payload.sub)) {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'Invalid token subject.');
  }
  if (typeof payload.role !== 'string' || !ALLOWED_ROLES.has(payload.role)) {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'Disallowed role claim.');
  }
  if (typeof payload.jti !== 'string' || payload.jti.trim().length === 0) {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'Missing or invalid JWT claim: jti');
  }
  if (typeof payload.iat !== 'number' || typeof payload.exp !== 'number') {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'Missing or invalid numeric JWT claim.');
  }

  const nbfSec = typeof payload.nbf === 'number' ? payload.nbf : payload.iat;
  const nowSec = Math.floor(Date.now() / 1000);

  if (nowSec >= payload.exp) {
    throw new JwtVerifyError('AUTH_TOKEN_EXPIRED', 'JWT token has expired.');
  }
  if (nbfSec > nowSec + CLOCK_SKEW_SECONDS) {
    throw new JwtVerifyError('AUTH_TOKEN_NOT_ACTIVE', 'JWT token is not active yet.');
  }
  if (payload.iat > nowSec + CLOCK_SKEW_SECONDS) {
    throw new JwtVerifyError('AUTH_CLAIM_INVALID', 'JWT issued-at timestamp is invalid.');
  }

  return {
    subject: payload.sub,
    role: payload.role,
    issuer: payload.iss,
    audience: payload.aud,
    issuedAt: new Date(payload.iat * 1000).toISOString(),
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    tokenId: payload.jti,
  };
}

interface FieldViolation {
  field: string;
  message: string;
}

function sendError(
  req: AuthenticatedRequest,
  res: Response,
  status: number,
  error: string,
  code: string,
  message: string,
  violations: FieldViolation[] = [],
): void {
  const requestId = req.requestId || 'unknown';
  console.warn(`[${requestId}] ${status} ${code} ${req.method} ${req.path} - ${message}`);
  res.status(status).json({
    timestamp: new Date().toISOString(),
    status,
    error,
    code,
    message,
    path: req.path,
    requestId,
    violations,
  });
}

function correlationIdMiddleware(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const incoming = req.header('X-Request-Id');
  const requestId = incoming && SAFE_REQUEST_ID_REGEX.test(incoming) ? incoming : crypto.randomUUID();
  req.requestId = requestId;
  res.setHeader('X-Request-Id', requestId);
  next();
}

function jwtAuthMiddleware(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.header('Authorization');
  if (!authHeader || authHeader.trim().length === 0) {
    sendError(req, res, 401, 'Unauthorized', 'AUTH_REQUIRED', 'Authentication is required to access this resource.');
    return;
  }
  if (!authHeader.startsWith('Bearer ')) {
    sendError(req, res, 401, 'Unauthorized', 'AUTH_SCHEME_INVALID', 'Authorization header must use Bearer scheme.');
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  try {
    req.jwtClaims = verifyJwt(token);
    next();
  } catch (err) {
    const code = err instanceof JwtVerifyError ? err.code : 'AUTH_TOKEN_INVALID';
    const message = err instanceof Error ? err.message : 'Invalid JWT token.';
    sendError(req, res, 401, 'Unauthorized', code, message);
  }
}

function requireRole(...roles: string[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const role = req.jwtClaims?.role;
    if (!role || !roles.includes(role)) {
      sendError(req, res, 403, 'Forbidden', 'AUTH_FORBIDDEN', 'Insufficient role permissions to perform this action.');
      return;
    }
    next();
  };
}

const ALLOWLISTED_SOURCE_FILES = [
  'pom.xml',
  'README.md',
  'src/main/resources/application.yml',
  'src/main/resources/application-prod.yml',
  'src/main/java/com/library/security/LibraryAuthApplication.java',
  'src/main/java/com/library/security/security/CorrelationIdFilter.java',
  'src/main/java/com/library/security/security/JwtProperties.java',
  'src/main/java/com/library/security/security/JwtClaims.java',
  'src/main/java/com/library/security/security/JwtAuthenticationException.java',
  'src/main/java/com/library/security/security/JwtService.java',
  'src/main/java/com/library/security/security/JwtAuthFilter.java',
  'src/main/java/com/library/security/security/RestAuthenticationEntryPoint.java',
  'src/main/java/com/library/security/security/RestAccessDeniedHandler.java',
  'src/main/java/com/library/security/security/SecurityConfig.java',
  'src/main/java/com/library/security/validation/AllowedRole.java',
  'src/main/java/com/library/security/validation/AllowedRoleValidator.java',
  'src/main/java/com/library/security/dto/ApiErrorResponse.java',
  'src/main/java/com/library/security/dto/TokenRequest.java',
  'src/main/java/com/library/security/dto/TokenRenewRequest.java',
  'src/main/java/com/library/security/dto/TokenResponse.java',
  'src/main/java/com/library/security/dto/BookRequest.java',
  'src/main/java/com/library/security/dto/BookResponse.java',
  'src/main/java/com/library/security/dto/LoanRequest.java',
  'src/main/java/com/library/security/dto/LoanResponse.java',
  'src/main/java/com/library/security/dto/AuditSummaryResponse.java',
  'src/main/java/com/library/security/service/LibraryCatalogService.java',
  'src/main/java/com/library/security/controller/AuthController.java',
  'src/main/java/com/library/security/controller/LibraryController.java',
  'src/main/java/com/library/security/exception/ResourceNotFoundException.java',
  'src/main/java/com/library/security/exception/GlobalExceptionHandler.java',
  'src/test/java/com/library/security/security/JwtServiceTest.java',
  'src/test/java/com/library/security/controller/AuthControllerMockMvcTest.java',
  'src/test/java/com/library/security/controller/LibrarySecurityMockMvcTest.java',
  'src/test/java/com/library/security/controller/ExternalizedConfigAndErrorHandlingTest.java',
];

async function startServer() {
  const app = express();
  app.use(correlationIdMiddleware);
  app.use(express.json({ limit: '64kb' }));

  app.use((err: unknown, req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (err instanceof SyntaxError) {
      sendError(req, res, 400, 'Bad Request', 'MALFORMED_JSON', 'Malformed JSON request payload.');
      return;
    }
    next(err);
  });

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'UP' });
  });

  app.get('/api/source-files', async (_req, res) => {
    const entries = await Promise.all(
      ALLOWLISTED_SOURCE_FILES.map(async (relPath) => {
        const resolved = path.resolve(ROOT_DIR, relPath);
        if (!resolved.startsWith(ROOT_DIR + path.sep)) {
          return null;
        }
        try {
          const content = await fs.readFile(resolved, 'utf8');
          return { path: relPath, content };
        } catch {
          return null;
        }
      }),
    );
    res.json(entries.filter(Boolean));
  });

  app.post('/api/auth/token', (req: AuthenticatedRequest, res) => {
    const body = req.body ?? {};
    const violations: FieldViolation[] = [];

    const rawUsername = typeof body.username === 'string' ? body.username.trim() : '';
    if (!rawUsername) {
      violations.push({ field: 'username', message: 'Username is required.' });
    } else if (rawUsername.length < 3 || rawUsername.length > 64) {
      violations.push({ field: 'username', message: 'Username must be between 3 and 64 characters.' });
    } else if (!USERNAME_REGEX.test(rawUsername)) {
      violations.push({ field: 'username', message: "Username may only contain letters, numbers, '.', '_', or '-'." });
    }

    const role = body.role;
    if (typeof role !== 'string' || role.trim().length === 0) {
      violations.push({ field: 'role', message: 'Role is required.' });
    } else if (!ALLOWED_ROLES.has(role)) {
      violations.push({ field: 'role', message: 'Role must be either ROLE_LIBRARIAN or ROLE_MEMBER.' });
    }

    let ttlSeconds = DEFAULT_TTL_SECONDS;
    if (body.ttlSeconds !== undefined && body.ttlSeconds !== null) {
      if (typeof body.ttlSeconds !== 'number' || !Number.isInteger(body.ttlSeconds)) {
        violations.push({ field: 'ttlSeconds', message: 'ttlSeconds must be an integer.' });
      } else if (body.ttlSeconds < 60 || body.ttlSeconds > 86400) {
        violations.push({ field: 'ttlSeconds', message: 'ttlSeconds must be between 60 and 86400.' });
      } else {
        ttlSeconds = body.ttlSeconds;
      }
    }

    if (violations.length > 0) {
      sendError(req, res, 400, 'Bad Request', 'VALIDATION_FAILED', 'Input validation failed.', violations);
      return;
    }

    res.json(generateJwt(rawUsername, role as string, ttlSeconds));
  });

  app.post('/api/auth/renew', jwtAuthMiddleware, requireRole('ROLE_MEMBER', 'ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const current = req.jwtClaims!;
    const body = req.body ?? {};
    const violations: FieldViolation[] = [];

    let requestedRole: string | undefined;
    if (body.requestedRole !== undefined && body.requestedRole !== null && body.requestedRole !== '') {
      if (typeof body.requestedRole !== 'string' || !ALLOWED_ROLES.has(body.requestedRole)) {
        violations.push({ field: 'requestedRole', message: 'Role must be either ROLE_LIBRARIAN or ROLE_MEMBER.' });
      } else {
        requestedRole = body.requestedRole;
      }
    }

    let ttlSeconds = DEFAULT_TTL_SECONDS;
    if (body.ttlSeconds !== undefined && body.ttlSeconds !== null) {
      if (typeof body.ttlSeconds !== 'number' || !Number.isInteger(body.ttlSeconds)) {
        violations.push({ field: 'ttlSeconds', message: 'ttlSeconds must be an integer.' });
      } else if (body.ttlSeconds < 60 || body.ttlSeconds > 86400) {
        violations.push({ field: 'ttlSeconds', message: 'ttlSeconds must be between 60 and 86400.' });
      } else {
        ttlSeconds = body.ttlSeconds;
      }
    }

    if (violations.length > 0) {
      sendError(req, res, 400, 'Bad Request', 'VALIDATION_FAILED', 'Input validation failed.', violations);
      return;
    }

    const effectiveRole = requestedRole ?? current.role;
    if (current.role === 'ROLE_MEMBER' && effectiveRole === 'ROLE_LIBRARIAN') {
      sendError(
        req,
        res,
        403,
        'Forbidden',
        'AUTH_FORBIDDEN',
        'Members cannot elevate their role to ROLE_LIBRARIAN during token renewal.',
      );
      return;
    }

    res.json(generateJwt(current.subject, effectiveRole, ttlSeconds));
  });

  app.get('/api/auth/claims', jwtAuthMiddleware, requireRole('ROLE_MEMBER', 'ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    res.json(req.jwtClaims);
  });

  app.get('/api/books', jwtAuthMiddleware, requireRole('ROLE_MEMBER', 'ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const violations: FieldViolation[] = [];
    const offsetRaw = req.query.offset ?? '0';
    const limitRaw = req.query.limit ?? '20';

    const offset = Number(offsetRaw);
    const limit = Number(limitRaw);

    if (!Number.isInteger(offset) || offset < 0 || offset > 1000) {
      violations.push({ field: 'offset', message: 'offset must be an integer between 0 and 1000.' });
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      violations.push({ field: 'limit', message: 'limit must be an integer between 1 and 100.' });
    }

    if (violations.length > 0) {
      sendError(req, res, 400, 'Bad Request', 'PARAMETER_INVALID', 'Request parameter validation failed.', violations);
      return;
    }

    const list = Array.from(books.values())
      .sort((a, b) => a.id - b.id)
      .slice(offset, offset + limit);
    res.json(list);
  });

  app.get('/api/books/:id', jwtAuthMiddleware, requireRole('ROLE_MEMBER', 'ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1 || id > 100000) {
      sendError(req, res, 400, 'Bad Request', 'PARAMETER_INVALID', 'Request parameter validation failed.', [
        { field: 'id', message: 'id must be an integer between 1 and 100000.' },
      ]);
      return;
    }

    const book = books.get(id);
    if (!book) {
      sendError(req, res, 404, 'Not Found', 'RESOURCE_NOT_FOUND', `Book ${id} was not found.`);
      return;
    }
    res.json(book);
  });

  app.post('/api/books', jwtAuthMiddleware, requireRole('ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const body = req.body ?? {};
    const violations: FieldViolation[] = [];

    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const author = typeof body.author === 'string' ? body.author.trim() : '';
    const isbn = typeof body.isbn === 'string' ? body.isbn.trim() : '';
    const copies = body.copies;

    if (!title || title.length > 120) {
      violations.push({ field: 'title', message: 'Title must be between 1 and 120 characters.' });
    }
    if (!author || author.length < 2 || author.length > 80) {
      violations.push({ field: 'author', message: 'Author must be between 2 and 80 characters.' });
    }
    if (!ISBN_REGEX.test(isbn)) {
      violations.push({ field: 'isbn', message: 'ISBN must be a 10- or 13-digit number.' });
    }
    if (typeof copies !== 'number' || !Number.isInteger(copies) || copies < 1 || copies > 500) {
      violations.push({ field: 'copies', message: 'Copies must be an integer between 1 and 500.' });
    }

    if (violations.length > 0) {
      sendError(req, res, 400, 'Bad Request', 'VALIDATION_FAILED', 'Input validation failed.', violations);
      return;
    }

    const id = nextBookId++;
    const created: BookRecord = {
      id,
      title,
      author,
      isbn,
      copiesAvailable: copies,
      addedBy: req.jwtClaims!.subject,
      createdAt: new Date().toISOString(),
    };
    books.set(id, created);
    res.status(201).json(created);
  });

  app.delete('/api/books/:id', jwtAuthMiddleware, requireRole('ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1 || id > 100000) {
      sendError(req, res, 400, 'Bad Request', 'PARAMETER_INVALID', 'Request parameter validation failed.', [
        { field: 'id', message: 'id must be an integer between 1 and 100000.' },
      ]);
      return;
    }

    if (!books.delete(id)) {
      sendError(req, res, 404, 'Not Found', 'RESOURCE_NOT_FOUND', `Book ${id} was not found.`);
      return;
    }
    res.json({ deleted: true, bookId: id });
  });

  app.post('/api/loans', jwtAuthMiddleware, requireRole('ROLE_MEMBER', 'ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const body = req.body ?? {};
    const violations: FieldViolation[] = [];

    const bookId = body.bookId;
    const days = body.days;

    if (typeof bookId !== 'number' || !Number.isInteger(bookId) || bookId < 1 || bookId > 100000) {
      violations.push({ field: 'bookId', message: 'bookId must be between 1 and 100000.' });
    }
    if (typeof days !== 'number' || !Number.isInteger(days) || days < 1 || days > 30) {
      violations.push({ field: 'days', message: 'days must be between 1 and 30.' });
    }

    if (violations.length > 0) {
      sendError(req, res, 400, 'Bad Request', 'VALIDATION_FAILED', 'Input validation failed.', violations);
      return;
    }

    const book = books.get(bookId);
    if (!book) {
      sendError(req, res, 404, 'Not Found', 'RESOURCE_NOT_FOUND', `Book ${bookId} was not found.`);
      return;
    }
    if (book.copiesAvailable <= 0) {
      sendError(req, res, 409, 'Conflict', 'RESOURCE_CONFLICT', `No copies currently available for book ${bookId}.`);
      return;
    }

    book.copiesAvailable -= 1;
    const loanId = nextLoanId++;
    const now = new Date();
    const due = new Date(now.getTime() + days * 86400 * 1000);
    const loan: LoanRecord = {
      loanId,
      bookId: book.id,
      bookTitle: book.title,
      borrower: req.jwtClaims!.subject,
      durationDays: days,
      borrowedAt: now.toISOString(),
      dueAt: due.toISOString(),
    };
    loans.set(loanId, loan);
    res.status(201).json(loan);
  });

  app.get('/api/admin/audit-summary', jwtAuthMiddleware, requireRole('ROLE_LIBRARIAN'), (req: AuthenticatedRequest, res) => {
    const totalCopies = Array.from(books.values()).reduce((sum, b) => sum + b.copiesAvailable, 0);
    res.json({
      totalTitles: books.size,
      totalAvailableCopies: totalCopies,
      activeLoans: loans.size,
      requestedBy: req.jwtClaims!.subject,
      generatedAt: new Date().toISOString(),
    });
  });

  app.use((err: unknown, req: AuthenticatedRequest, res: Response, _next: NextFunction) => {
    const requestId = req.requestId || 'unknown';
    console.error(`[${requestId}] Unhandled error on ${req.method} ${req.path}`, err);
    sendError(
      req,
      res,
      500,
      'Internal Server Error',
      'INTERNAL_ERROR',
      `An unexpected error occurred. Reference requestId ${requestId} when reporting this issue.`,
    );
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Library Security Workbench listening on http://localhost:${PORT} (issuer=${JWT_ISSUER}, audience=${JWT_AUDIENCE})`);
  });
}

startServer();
