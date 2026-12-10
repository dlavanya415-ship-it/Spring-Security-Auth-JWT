import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Play, RefreshCw, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';

type ActiveTab = 'lab' | 'matrix' | 'source' | 'tests';

interface SourceFile {
  path: string;
  content: string;
}

interface HttpLogEntry {
  id: string;
  method: string;
  url: string;
  status: number;
  statusText: string;
  durationMs: number;
  requestId: string;
  body: unknown;
  timestamp: string;
}

interface PresetScenario {
  id: string;
  label: string;
  method: 'GET' | 'POST' | 'DELETE';
  url: string;
  body: string;
  expectedNote: string;
}

const PRESETS: PresetScenario[] = [
  {
    id: 'list-books',
    label: 'List Books (Member / Librarian)',
    method: 'GET',
    url: '/api/books?offset=0&limit=20',
    body: '',
    expectedNote: '200 OK with valid token, 401 when missing/tampered',
  },
  {
    id: 'borrow-book',
    label: 'Create Loan (Member / Librarian)',
    method: 'POST',
    url: '/api/loans',
    body: JSON.stringify({ bookId: 1, days: 14 }, null, 2),
    expectedNote: '201 Created for Member or Librarian',
  },
  {
    id: 'create-book',
    label: 'Add Catalog Book (Librarian Only)',
    method: 'POST',
    url: '/api/books',
    body: JSON.stringify(
      {
        title: 'Zero Trust Network Engineering',
        author: 'Devon Brooks',
        isbn: '9780134190999',
        copies: 4,
      },
      null,
      2,
    ),
    expectedNote: '201 Created for ROLE_LIBRARIAN, 403 Forbidden for ROLE_MEMBER',
  },
  {
    id: 'audit-summary',
    label: 'Audit Summary (Librarian Only)',
    method: 'GET',
    url: '/api/admin/audit-summary',
    body: '',
    expectedNote: '200 OK for ROLE_LIBRARIAN, 403 Forbidden for ROLE_MEMBER',
  },
  {
    id: 'inspect-claims',
    label: 'Inspect Verified Claims',
    method: 'GET',
    url: '/api/auth/claims',
    body: '',
    expectedNote: '200 OK with verified iss/sub/exp/jti claims',
  },
  {
    id: 'range-path-fail',
    label: 'Out-of-Range Path ID (0)',
    method: 'GET',
    url: '/api/books/0',
    body: '',
    expectedNote: '400 Bad Request from @Min(1) path constraint',
  },
  {
    id: 'range-query-fail',
    label: 'Out-of-Range Limit (250)',
    method: 'GET',
    url: '/api/books?offset=0&limit=250',
    body: '',
    expectedNote: '400 Bad Request from @Max(100) query constraint',
  },
  {
    id: 'invalid-role-token',
    label: 'Disallowed Role (ROLE_ADMIN)',
    method: 'POST',
    url: '/api/auth/token',
    body: JSON.stringify({ username: 'test.user', role: 'ROLE_ADMIN', ttlSeconds: 600 }, null, 2),
    expectedNote: '400 Bad Request from @AllowedRole allowlist validation',
  },
  {
    id: 'not-found-book',
    label: 'Missing Book ID (404)',
    method: 'GET',
    url: '/api/books/99999',
    body: '',
    expectedNote: '404 Not Found with RESOURCE_NOT_FOUND code and X-Request-Id',
  },
];

const ENDPOINT_MATRIX = [
  {
    endpoint: 'POST /api/auth/token',
    securityRule: 'permitAll() · @Valid TokenRequest',
    allowedRoles: 'Public',
    validation: '@NotBlank username (3–64), @AllowedRole, ttlSeconds 60–86400',
    codes: '200 / 400',
  },
  {
    endpoint: 'POST /api/auth/renew',
    securityRule: "authenticated() · @PreAuthorize(\"hasAnyRole('MEMBER','LIBRARIAN')\")",
    allowedRoles: 'ROLE_MEMBER, ROLE_LIBRARIAN',
    validation: '@AllowedRole, ttlSeconds 60–86400, blocks Member escalation',
    codes: '200 / 400 / 401 / 403',
  },
  {
    endpoint: 'GET /api/auth/claims',
    securityRule: "authenticated() · @PreAuthorize(\"hasAnyRole('MEMBER','LIBRARIAN')\")",
    allowedRoles: 'ROLE_MEMBER, ROLE_LIBRARIAN',
    validation: 'Constant-time HS256 + iss/sub/exp/nbf/jti check',
    codes: '200 / 401',
  },
  {
    endpoint: 'GET /api/books',
    securityRule: "authenticated() · @PreAuthorize(\"hasAnyRole('MEMBER','LIBRARIAN')\")",
    allowedRoles: 'ROLE_MEMBER, ROLE_LIBRARIAN',
    validation: 'offset 0–1000, limit 1–100',
    codes: '200 / 400 / 401',
  },
  {
    endpoint: 'GET /api/books/{id}',
    securityRule: "authenticated() · @PreAuthorize(\"hasAnyRole('MEMBER','LIBRARIAN')\")",
    allowedRoles: 'ROLE_MEMBER, ROLE_LIBRARIAN',
    validation: 'id 1–100000',
    codes: '200 / 400 / 401 / 404',
  },
  {
    endpoint: 'POST /api/books',
    securityRule: "authenticated() · @PreAuthorize(\"hasRole('LIBRARIAN')\")",
    allowedRoles: 'ROLE_LIBRARIAN',
    validation: 'title 1–120, author 2–80, 10/13-digit ISBN, copies 1–500',
    codes: '201 / 400 / 401 / 403',
  },
  {
    endpoint: 'DELETE /api/books/{id}',
    securityRule: "authenticated() · @PreAuthorize(\"hasRole('LIBRARIAN')\")",
    allowedRoles: 'ROLE_LIBRARIAN',
    validation: 'id 1–100000',
    codes: '200 / 400 / 401 / 403 / 404',
  },
  {
    endpoint: 'POST /api/loans',
    securityRule: "authenticated() · @PreAuthorize(\"hasAnyRole('MEMBER','LIBRARIAN')\")",
    allowedRoles: 'ROLE_MEMBER, ROLE_LIBRARIAN',
    validation: 'bookId 1–100000, days 1–30',
    codes: '201 / 400 / 401 / 404 / 409',
  },
  {
    endpoint: 'GET /api/admin/audit-summary',
    securityRule: "authenticated() · @PreAuthorize(\"hasRole('LIBRARIAN')\")",
    allowedRoles: 'ROLE_LIBRARIAN',
    validation: 'Bearer JWT + ROLE_LIBRARIAN required',
    codes: '200 / 401 / 403',
  },
];

function decodeJwtSegment(segment: string): string {
  try {
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const json = atob(normalized + pad);
    return JSON.stringify(JSON.parse(json), null, 2);
  } catch {
    return 'Unable to decode segment';
  }
}

function encodeBase64Url(str: string): string {
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function statusClass(status: number): string {
  if (status >= 200 && status < 300) return 'text-emerald-700 bg-emerald-50 border-emerald-200';
  if (status >= 400 && status < 500) return 'text-red-700 bg-red-50 border-red-200';
  return 'text-slate-700 bg-slate-100 border-slate-200';
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('lab');

  const [username, setUsername] = useState('maya.member');
  const [role, setRole] = useState<'ROLE_MEMBER' | 'ROLE_LIBRARIAN'>('ROLE_MEMBER');
  const [ttlSeconds, setTtlSeconds] = useState('1800');
  const [token, setToken] = useState('');
  const [authNotice, setAuthNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [issuing, setIssuing] = useState(false);

  const [selectedPresetId, setSelectedPresetId] = useState<string>(PRESETS[0].id);
  const [reqMethod, setReqMethod] = useState<'GET' | 'POST' | 'DELETE'>(PRESETS[0].method);
  const [reqUrl, setReqUrl] = useState(PRESETS[0].url);
  const [reqBody, setReqBody] = useState(PRESETS[0].body);
  const [sending, setSending] = useState(false);
  const [history, setHistory] = useState<HttpLogEntry[]>([]);

  const [sourceFiles, setSourceFiles] = useState<SourceFile[]>([]);
  const [sourceLoading, setSourceLoading] = useState(false);
  const [selectedFilePath, setSelectedFilePath] = useState('src/main/java/com/library/security/security/JwtService.java');
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  useEffect(() => {
    setSourceLoading(true);
    fetch('/api/source-files')
      .then((res) => res.json())
      .then((files: SourceFile[]) => {
        setSourceFiles(files);
      })
      .catch(() => {
        setSourceFiles([]);
      })
      .finally(() => setSourceLoading(false));
  }, []);

  const decodedParts = useMemo(() => {
    if (!token.trim()) return null;
    const parts = token.trim().split('.');
    if (parts.length !== 3) {
      return { header: 'Malformed structure (expected 3 segments)', payload: '', sig: '' };
    }
    return {
      header: decodeJwtSegment(parts[0]),
      payload: decodeJwtSegment(parts[1]),
      sig: parts[2],
    };
  }, [token]);

  const testFiles = useMemo(
    () => sourceFiles.filter((f) => f.path.startsWith('src/test/')),
    [sourceFiles],
  );

  const activeSourceFile = useMemo(
    () => sourceFiles.find((f) => f.path === selectedFilePath) ?? sourceFiles[0],
    [sourceFiles, selectedFilePath],
  );

  const [selectedTestPath, setSelectedTestPath] = useState('src/test/java/com/library/security/security/JwtServiceTest.java');
  const activeTestFile = useMemo(
    () => testFiles.find((f) => f.path === selectedTestPath) ?? testFiles[0],
    [testFiles, selectedTestPath],
  );

  async function handleIssueToken() {
    setIssuing(true);
    setAuthNotice(null);
    try {
      const parsedTtl = Number(ttlSeconds);
      const res = await fetch('/api/auth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          role,
          ttlSeconds: Number.isNaN(parsedTtl) ? ttlSeconds : parsedTtl,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        setToken(data.token);
        setAuthNotice({ ok: true, text: `Issued ${data.role} token for ${data.subject}` });
      } else {
        const detail = data.violations?.[0]?.message || data.message || 'Token issuance failed';
        setAuthNotice({ ok: false, text: `${res.status}: ${detail}` });
      }
    } catch {
      setAuthNotice({ ok: false, text: 'Network error contacting /api/auth/token' });
    } finally {
      setIssuing(false);
    }
  }

  async function handleRenewToken(requestedRole?: 'ROLE_MEMBER' | 'ROLE_LIBRARIAN') {
    if (!token.trim()) {
      setAuthNotice({ ok: false, text: 'Issue or paste a Bearer token before renewing.' });
      return;
    }
    setIssuing(true);
    setAuthNotice(null);
    const t0 = performance.now();
    try {
      const parsedTtl = Number(ttlSeconds);
      const payload: Record<string, unknown> = {
        ttlSeconds: Number.isNaN(parsedTtl) ? 1800 : parsedTtl,
      };
      if (requestedRole) {
        payload.requestedRole = requestedRole;
      }
      const res = await fetch('/api/auth/renew', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token.trim()}`,
        },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      const durationMs = Math.round(performance.now() - t0);
      const requestId = res.headers.get('X-Request-Id') ?? 'none';
      setHistory((prev) => [
        {
          id: crypto.randomUUID(),
          method: 'POST',
          url: '/api/auth/renew',
          status: res.status,
          statusText: res.statusText,
          durationMs,
          requestId,
          body: data,
          timestamp: new Date().toLocaleTimeString(),
        },
        ...prev.slice(0, 14),
      ]);
      if (res.ok) {
        setToken(data.token);
        setAuthNotice({ ok: true, text: `Renewed token with role ${data.role}` });
      } else {
        setAuthNotice({ ok: false, text: `${res.status}: ${data.message}` });
      }
    } catch {
      setAuthNotice({ ok: false, text: 'Network error contacting /api/auth/renew' });
    } finally {
      setIssuing(false);
    }
  }

  function tamperSignature() {
    const parts = token.trim().split('.');
    if (parts.length !== 3) return;
    const sig = parts[2];
    const flipped = (sig.endsWith('A') ? 'B' : 'A');
    setToken(`${parts[0]}.${parts[1]}.${sig.slice(0, -1)}${flipped}`);
    setAuthNotice({ ok: false, text: 'Signature mutated locally; next API call should return 401.' });
  }

  function tamperPayloadRole() {
    const parts = token.trim().split('.');
    if (parts.length !== 3) return;
    try {
      const parsed = JSON.parse(decodeJwtSegment(parts[1]));
      parsed.role = 'ROLE_LIBRARIAN';
      const forgedPayload = encodeBase64Url(JSON.stringify(parsed));
      setToken(`${parts[0]}.${forgedPayload}.${parts[2]}`);
      setAuthNotice({ ok: false, text: 'Payload role mutated to ROLE_LIBRARIAN without re-signing.' });
    } catch {
      setAuthNotice({ ok: false, text: 'Cannot mutate malformed token payload.' });
    }
  }

  function tamperAlgNone() {
    const parts = token.trim().split('.');
    if (parts.length !== 3) return;
    const noneHeader = encodeBase64Url(JSON.stringify({ alg: 'none', typ: 'JWT' }));
    setToken(`${noneHeader}.${parts[1]}.${parts[2]}`);
    setAuthNotice({ ok: false, text: 'Header switched to alg:none; server enforces HS256 pinning.' });
  }

  function selectPreset(preset: PresetScenario) {
    setSelectedPresetId(preset.id);
    setReqMethod(preset.method);
    setReqUrl(preset.url);
    setReqBody(preset.body);
  }

  async function sendApiRequest() {
    setSending(true);
    const t0 = performance.now();
    try {
      const headers: Record<string, string> = {};
      if (token.trim()) {
        headers.Authorization = `Bearer ${token.trim()}`;
      }
      if (reqMethod === 'POST') {
        headers['Content-Type'] = 'application/json';
      }
      const res = await fetch(reqUrl, {
        method: reqMethod,
        headers,
        body: reqMethod === 'POST' ? reqBody : undefined,
      });
      const text = await res.text();
      let parsed: unknown = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // Keep plain text fallback
      }
      const durationMs = Math.round(performance.now() - t0);
      const requestId = res.headers.get('X-Request-Id') ?? 'none';
      setHistory((prev) => [
        {
          id: crypto.randomUUID(),
          method: reqMethod,
          url: reqUrl,
          status: res.status,
          statusText: res.statusText,
          durationMs,
          requestId,
          body: parsed,
          timestamp: new Date().toLocaleTimeString(),
        },
        ...prev.slice(0, 14),
      ]);
    } catch (err) {
      setHistory((prev) => [
        {
          id: crypto.randomUUID(),
          method: reqMethod,
          url: reqUrl,
          status: 0,
          statusText: 'Network Error',
          durationMs: 0,
          requestId: 'none',
          body: { message: err instanceof Error ? err.message : 'Request failed' },
          timestamp: new Date().toLocaleTimeString(),
        },
        ...prev.slice(0, 14),
      ]);
    } finally {
      setSending(false);
    }
  }

  function handleResetSession() {
    setToken('');
    setHistory([]);
    setAuthNotice(null);
    setUsername('maya.member');
    setRole('ROLE_MEMBER');
    setTtlSeconds('1800');
  }

  async function copyContent(text: string, pathKey: string) {
    await navigator.clipboard.writeText(text);
    setCopiedPath(pathKey);
    setTimeout(() => setCopiedPath(null), 1500);
  }

  const latestResponse = history[0] ?? null;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-20 bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('lab');
            }}
            className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            Library Auth Workbench
          </a>

          <nav className="flex items-center gap-6 overflow-x-auto" aria-label="Primary">
            {(
              [
                ['lab', 'Interactive Lab'],
                ['matrix', 'Endpoint Matrix'],
                ['source', 'Java Source'],
                ['tests', 'Test Suite'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setActiveTab(key)}
                className={`py-2 text-sm font-medium whitespace-nowrap shrink-0 border-b-2 transition-colors cursor-pointer ${
                  activeTab === key
                    ? 'border-blue-600 text-slate-900'
                    : 'border-transparent text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          <button
            type="button"
            onClick={handleResetSession}
            className="px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Reset Session
          </button>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8">
        <section className="mb-8 flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-slate-200">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 max-w-2xl">
              Stateless JWT Authentication and Role Middleware
            </h1>
            <p className="mt-1.5 text-sm text-slate-600 max-w-2xl">
              Inspect constant-time HS256 verification, issuer/subject/expiration claim validation, token renewal escalation guards, and upfront request validation.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span>Spring Security 6</span>
            <span aria-hidden="true">·</span>
            <span>Java 21 + Maven</span>
            <span aria-hidden="true">·</span>
            <span>HS256 Constant-Time</span>
            <span aria-hidden="true">·</span>
            <span>MockMvc Verified</span>
          </div>
        </section>

        {activeTab === 'lab' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Left Column: Token Issuer, Renewal, and Tamper Controls */}
            <div className="lg:col-span-5 space-y-6">
              <div className="bg-white border border-slate-200 rounded-xl p-6">
                <h2 className="font-display text-base font-semibold text-slate-900">
                  01. Issue & Renew Token
                </h2>
                <p className="mt-1 text-xs text-slate-500">
                  Mint an HS256 token via POST /api/auth/token or renew an active session.
                </p>

                <div className="mt-5 space-y-4">
                  <div>
                    <label htmlFor="username" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Username (3–64 chars, letters/digits/._-)
                    </label>
                    <input
                      id="username"
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 font-mono"
                      placeholder="maya.member"
                    />
                  </div>

                  <div>
                    <span className="block text-xs font-medium text-slate-700 mb-1.5">
                      Role Allowlist
                    </span>
                    <div className="grid grid-cols-2 gap-2 p-1 bg-slate-100 rounded-lg">
                      {(['ROLE_MEMBER', 'ROLE_LIBRARIAN'] as const).map((r) => (
                        <button
                          key={r}
                          type="button"
                          onClick={() => setRole(r)}
                          className={`py-2 px-3 text-xs font-mono font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                            role === r
                              ? 'bg-white text-slate-900 shadow-sm'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {r}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label htmlFor="ttl" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Expiration TTL (60–86400 seconds)
                    </label>
                    <input
                      id="ttl"
                      type="number"
                      value={ttlSeconds}
                      onChange={(e) => setTtlSeconds(e.target.value)}
                      className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 font-mono"
                    />
                  </div>

                  <div className="flex flex-wrap gap-2 pt-1">
                    <button
                      type="button"
                      disabled={issuing}
                      onClick={handleIssueToken}
                      className="flex-1 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      {issuing ? 'Working...' : 'Issue Token'}
                    </button>
                    <button
                      type="button"
                      disabled={issuing || !token.trim()}
                      onClick={() => handleRenewToken()}
                      className="px-4 py-2 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-40 rounded-lg transition-colors whitespace-nowrap inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Renew
                    </button>
                  </div>

                  {token.trim() && (
                    <button
                      type="button"
                      disabled={issuing}
                      onClick={() => handleRenewToken('ROLE_LIBRARIAN')}
                      className="w-full px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                    >
                      Attempt Renewal With ROLE_LIBRARIAN
                    </button>
                  )}

                  {authNotice && (
                    <div
                      className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                        authNotice.ok
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                          : 'bg-red-50 border-red-200 text-red-800'
                      }`}
                    >
                      {authNotice.ok ? (
                        <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                      )}
                      <span>{authNotice.text}</span>
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl p-6">
                <div className="flex items-center justify-between gap-4">
                  <h2 className="font-display text-base font-semibold text-slate-900">
                    02. Active Bearer Token
                  </h2>
                  {token.trim() && (
                    <button
                      type="button"
                      onClick={() => setToken('')}
                      className="text-xs font-medium text-slate-500 hover:text-slate-900 cursor-pointer"
                    >
                      Clear
                    </button>
                  )}
                </div>

                <textarea
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  rows={4}
                  placeholder="Issue a token above or paste a raw JWT to test signature & claim verification..."
                  className="mt-3 w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600 break-all"
                />

                <div className="mt-3 flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={!token.trim()}
                    onClick={tamperSignature}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-40 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                  >
                    Flip Signature Byte
                  </button>
                  <button
                    type="button"
                    disabled={!token.trim()}
                    onClick={tamperPayloadRole}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-40 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                  >
                    Forge Role in Payload
                  </button>
                  <button
                    type="button"
                    disabled={!token.trim()}
                    onClick={tamperAlgNone}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-40 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                  >
                    Switch to alg:none
                  </button>
                </div>

                {decodedParts && (
                  <div className="mt-4 pt-4 border-t border-slate-200 space-y-3">
                    <div>
                      <span className="text-xs font-medium text-slate-500">Decoded Header</span>
                      <pre className="mt-1 p-2.5 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto text-slate-800">
                        {decodedParts.header}
                      </pre>
                    </div>
                    {decodedParts.payload && (
                      <div>
                        <span className="text-xs font-medium text-slate-500">Decoded Claims (Unverified Preview)</span>
                        <pre className="mt-1 p-2.5 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg overflow-x-auto text-slate-800">
                          {decodedParts.payload}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Right Column: Live Endpoint Runner & Response Log */}
            <div className="lg:col-span-7 space-y-6">
              <div className="bg-white border border-slate-200 rounded-xl p-6">
                <h2 className="font-display text-base font-semibold text-slate-900">
                  03. Endpoint Security Probe
                </h2>
                <p className="mt-1 text-xs text-slate-500">
                  Test live role enforcement, upfront validation rules, and tampered-token rejections against the Express mirror.
                </p>

                <div className="mt-4 flex flex-wrap gap-1.5">
                  {PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => selectPreset(preset)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                        selectedPresetId === preset.id
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>

                <div className="mt-5 flex flex-col sm:flex-row gap-2">
                  <select
                    aria-label="HTTP Method"
                    value={reqMethod}
                    onChange={(e) => setReqMethod(e.target.value as 'GET' | 'POST' | 'DELETE')}
                    className="px-3 py-2 text-sm font-mono font-medium bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:border-blue-600"
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="DELETE">DELETE</option>
                  </select>
                  <input
                    aria-label="Request URL"
                    type="text"
                    value={reqUrl}
                    onChange={(e) => setReqUrl(e.target.value)}
                    className="flex-1 px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  />
                  <button
                    type="button"
                    disabled={sending}
                    onClick={sendApiRequest}
                    className="px-5 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap inline-flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {sending ? 'Sending...' : 'Send Request'}
                  </button>
                </div>

                <p className="mt-2 text-xs text-slate-500">
                  {PRESETS.find((p) => p.id === selectedPresetId)?.expectedNote}
                </p>

                {reqMethod === 'POST' && (
                  <div className="mt-4">
                    <label htmlFor="req-body" className="block text-xs font-medium text-slate-700 mb-1.5">
                      JSON Request Body
                    </label>
                    <textarea
                      id="req-body"
                      rows={5}
                      value={reqBody}
                      onChange={(e) => setReqBody(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                    />
                  </div>
                )}

                <div className="mt-6 pt-6 border-t border-slate-200">
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-xs font-semibold text-slate-700">Latest Server Response</span>
                    {latestResponse && (
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                        <span className={`px-2 py-0.5 rounded border font-semibold ${statusClass(latestResponse.status)}`}>
                          {latestResponse.status} {latestResponse.statusText}
                        </span>
                        <span className="text-slate-500">X-Request-Id: {latestResponse.requestId.slice(0, 14)}</span>
                        <span className="text-slate-500">{latestResponse.durationMs} ms</span>
                      </div>
                    )}
                  </div>

                  {latestResponse ? (
                    <pre className="mt-3 p-4 text-xs font-mono bg-slate-900 text-slate-100 rounded-lg overflow-x-auto max-h-80">
                      {JSON.stringify(latestResponse.body, null, 2)}
                    </pre>
                  ) : (
                    <div className="mt-3 p-6 text-center bg-slate-50 border border-dashed border-slate-200 rounded-lg text-xs text-slate-500">
                      Send a request with or without a Bearer token to inspect the live response and HTTP status code.
                    </div>
                  )}
                </div>
              </div>

              {history.length > 0 && (
                <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                  <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                    <h3 className="font-display text-sm font-semibold text-slate-900">
                      Request Audit Trail
                    </h3>
                    <span className="text-xs text-slate-500 tabular-nums">{history.length} calls</span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                        <tr>
                          <th className="py-2.5 px-4 font-medium">Method</th>
                          <th className="py-2.5 px-4 font-medium">Path</th>
                          <th className="py-2.5 px-4 font-medium">Status</th>
                          <th className="py-2.5 px-4 font-medium text-right">Time</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 font-mono">
                        {history.map((item) => (
                          <tr key={item.id} className="hover:bg-slate-50">
                            <td className="py-2.5 px-4 font-semibold text-slate-800">{item.method}</td>
                            <td className="py-2.5 px-4 text-slate-600">{item.url}</td>
                            <td className="py-2.5 px-4">
                              <span className={`px-2 py-0.5 rounded border font-semibold ${statusClass(item.status)}`}>
                                {item.status} {item.statusText}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 text-right text-slate-500">{item.durationMs} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'matrix' && (
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-6 py-5 border-b border-slate-200">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Endpoint Access & Validation Matrix
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Every route under /api/** enforces SecurityFilterChain authentication first, followed by @PreAuthorize role checks and Bean Validation.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="py-3 px-6 font-medium">Endpoint</th>
                    <th className="py-3 px-4 font-medium">Middleware Rule</th>
                    <th className="py-3 px-4 font-medium">Allowed Roles</th>
                    <th className="py-3 px-4 font-medium">Upfront Validation</th>
                    <th className="py-3 px-6 font-medium text-right">HTTP Codes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {ENDPOINT_MATRIX.map((row) => (
                    <tr key={row.endpoint} className="hover:bg-slate-50">
                      <td className="py-3.5 px-6 font-mono font-semibold text-slate-900 whitespace-nowrap">
                        {row.endpoint}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-600">{row.securityRule}</td>
                      <td className="py-3.5 px-4 text-slate-700 whitespace-nowrap">{row.allowedRoles}</td>
                      <td className="py-3.5 px-4 text-slate-600">{row.validation}</td>
                      <td className="py-3.5 px-6 font-mono text-right text-slate-800 whitespace-nowrap">
                        {row.codes}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'source' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <aside className="lg:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-4 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Maven Project Files
                </h2>
                <span className="text-xs text-slate-500 tabular-nums">{sourceFiles.length} files</span>
              </div>
              <div className="max-h-[640px] overflow-y-auto divide-y divide-slate-100">
                {sourceLoading ? (
                  <div className="p-4 text-xs text-slate-500">Loading workspace files...</div>
                ) : (
                  sourceFiles.map((file) => {
                    const shortName = file.path.split('/').pop() ?? file.path;
                    const active = activeSourceFile?.path === file.path;
                    return (
                      <button
                        key={file.path}
                        type="button"
                        onClick={() => setSelectedFilePath(file.path)}
                        className={`w-full text-left px-4 py-2.5 transition-colors cursor-pointer ${
                          active ? 'bg-blue-50 text-blue-900' : 'hover:bg-slate-50 text-slate-700'
                        }`}
                      >
                        <div className="text-xs font-mono font-medium truncate">{shortName}</div>
                        <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                          {file.path}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </aside>

            <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl overflow-hidden">
              {activeSourceFile ? (
                <>
                  <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
                    <span className="text-xs font-mono font-medium text-slate-800 truncate">
                      {activeSourceFile.path}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyContent(activeSourceFile.content, activeSourceFile.path)}
                      className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      {copiedPath === activeSourceFile.path ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-600" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          Copy File
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="p-5 text-xs font-mono bg-slate-900 text-slate-100 overflow-x-auto max-h-[640px] leading-relaxed">
                    {activeSourceFile.content}
                  </pre>
                </>
              ) : (
                <div className="p-8 text-center text-xs text-slate-500">Select a file to inspect.</div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'tests' && (
          <div className="space-y-6">
            <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  JUnit 5 & MockMvc Verification Suite
                </h2>
                <p className="mt-1 text-xs text-slate-600">
                  Run the full Java 21 Spring Security test suite locally with Maven to verify every claim, role, renewal, tamper, and validation case.
                </p>
              </div>
              <div className="flex items-center gap-2 px-4 py-2.5 bg-slate-900 text-slate-100 rounded-lg font-mono text-xs shrink-0">
                <Terminal className="w-4 h-4 text-slate-400" />
                <span>mvn test</span>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              <div className="lg:col-span-4 space-y-3">
                {testFiles.map((file) => {
                  const name = file.path.split('/').pop() ?? file.path;
                  const selected = activeTestFile?.path === file.path;
                  return (
                    <button
                      key={file.path}
                      type="button"
                      onClick={() => setSelectedTestPath(file.path)}
                      className={`w-full text-left p-4 rounded-xl border transition-colors cursor-pointer ${
                        selected
                          ? 'bg-white border-blue-600 ring-1 ring-blue-600'
                          : 'bg-white border-slate-200 hover:border-slate-300'
                      }`}
                    >
                      <div className="text-sm font-mono font-semibold text-slate-900">{name}</div>
                      <div className="mt-1 text-xs text-slate-500 font-mono truncate">{file.path}</div>
                    </button>
                  );
                })}
              </div>

              <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl overflow-hidden">
                {activeTestFile ? (
                  <>
                    <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
                      <span className="text-xs font-mono font-medium text-slate-800 truncate">
                        {activeTestFile.path}
                      </span>
                      <button
                        type="button"
                        onClick={() => copyContent(activeTestFile.content, activeTestFile.path)}
                        className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap inline-flex items-center gap-1.5 cursor-pointer"
                      >
                        {copiedPath === activeTestFile.path ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            Copy Test
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="p-5 text-xs font-mono bg-slate-900 text-slate-100 overflow-x-auto max-h-[600px] leading-relaxed">
                      {activeTestFile.content}
                    </pre>
                  </>
                ) : (
                  <div className="p-8 text-center text-xs text-slate-500">Loading test suite...</div>
                )}
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
