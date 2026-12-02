/**
 * bKash & Nagad Agent Calculator — Cloud Auth & Multi-Device Sync API
 * Cloudflare Workers + D1 | Zero dependencies | Pure WebCrypto
 */

const SERVICE_NAME = "bkash-nagad-calc-api";
const JWT_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
const PBKDF2_ITERATIONS = 100000;
const PBKDF2_SALT_BYTES = 16;
const PBKDF2_KEY_BITS = 256;
const MAX_AUTH_BODY_BYTES = 16 * 1024; // 16 KB
const MAX_DATA_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DUMMY_SALT_BYTES = new Uint8Array(PBKDF2_SALT_BYTES);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ---------- CORS & HTTP helpers ----------

function parseAllowedOrigins(env) {
  const raw = String(env.ALLOWED_ORIGINS || "");
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim().replace(/\/+$/, ""))
      .filter(Boolean)
  );
}

function buildCorsContext(request, env) {
  const origin = request.headers.get("Origin");
  const headers = new Headers({
    Vary: "Origin",
    "X-Content-Type-Options": "nosniff",
  });

  if (!origin) {
    return { headers, originPresent: false, originAllowed: true };
  }

  const normalizedOrigin = origin.trim().replace(/\/+$/, "");
  const allowed = parseAllowedOrigins(env);
  if (allowed.has(normalizedOrigin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    headers.set("Access-Control-Max-Age", "86400");
    return { headers, originPresent: true, originAllowed: true };
  }

  return { headers, originPresent: true, originAllowed: false };
}

function jsonResponse(body, status, corsHeaders, extraHeaders = null) {
  const headers = new Headers(corsHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

async function readBoundedText(request, maxBytes) {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsedLength = Number(contentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new HttpError(413, `Payload exceeds maximum size of ${maxBytes} bytes.`);
    }
  }
  if (!request.body) {
    return "";
  }
  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch (_) {}
        throw new HttpError(413, `Payload exceeds maximum size of ${maxBytes} bytes.`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(combined);
}

async function readJsonObject(request, maxBytes) {
  const raw = await readBoundedText(request, maxBytes);
  if (!raw.trim()) {
    throw new HttpError(400, "Request body is required.");
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (_) {
    throw new HttpError(400, "Invalid JSON payload.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "Request body must be a JSON object.");
  }
  return parsed;
}

// ---------- Encoding helpers (UTF-8 safe) ----------

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(b64url) {
  if (typeof b64url !== "string" || !/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new Error("Invalid base64url encoding");
  }
  let b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const mod = b64.length % 4;
  if (mod === 2) b64 += "==";
  else if (mod === 3) b64 += "=";
  else if (mod === 1) throw new Error("Invalid base64url length");
  return base64ToBytes(b64);
}

function encodeJsonBase64Url(obj) {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

function decodeJsonBase64Url(b64url) {
  const bytes = base64UrlToBytes(b64url);
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

// ---------- WebCrypto PBKDF2 password hashing ----------

async function derivePbkdf2(password, saltBytes, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    PBKDF2_KEY_BITS
  );
  return new Uint8Array(bits);
}

async function hashPassword(password) {
  const salt = new Uint8Array(PBKDF2_SALT_BYTES);
  crypto.getRandomValues(salt);
  const derived = await derivePbkdf2(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2$${PBKDF2_ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(derived)}`;
}

async function verifyPassword(password, storedHash) {
  if (typeof storedHash !== "string") return false;
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 10000 || iterations > 100000) {
    return false;
  }
  let saltBytes;
  let expectedBytes;
  try {
    saltBytes = base64ToBytes(parts[2]);
    expectedBytes = base64ToBytes(parts[3]);
  } catch (_) {
    return false;
  }
  if (saltBytes.byteLength !== PBKDF2_SALT_BYTES || expectedBytes.byteLength !== PBKDF2_KEY_BITS / 8) {
    return false;
  }
  const derivedBytes = await derivePbkdf2(password, saltBytes, iterations);
  return crypto.subtle.timingSafeEqual(derivedBytes, expectedBytes);
}

// ---------- WebCrypto HS256 JWT ----------

async function importJwtHmacKey(secret) {
  if (typeof secret !== "string" || secret.length < 32) {
    throw new Error("Server JWT_SECRET is missing or too short.");
  }
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
}

async function signJwt(claims, secret) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    sub: claims.sub,
    email: claims.email,
    provider: claims.provider,
    iat: nowSec,
    exp: nowSec + JWT_TTL_SECONDS,
  };
  const headerB64 = encodeJsonBase64Url({ alg: "HS256", typ: "JWT" });
  const payloadB64 = encodeJsonBase64Url(payload);
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await importJwtHmacKey(secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signingInput));
  const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64}`;
}

async function verifyJwt(token, secret) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  let sigBytes;
  try {
    header = decodeJsonBase64Url(headerB64);
    payload = decodeJsonBase64Url(payloadB64);
    sigBytes = base64UrlToBytes(sigB64);
  } catch (_) {
    return null;
  }
  if (!header || header.alg !== "HS256" || !payload || typeof payload.sub !== "string" || !payload.sub) {
    return null;
  }
  const key = await importJwtHmacKey(secret);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${headerB64}.${payloadB64}`))
  );
  if (sigBytes.byteLength !== expectedSig.byteLength) {
    return null;
  }
  if (!crypto.subtle.timingSafeEqual(sigBytes, expectedSig)) {
    return null;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    return null;
  }
  return payload;
}

function serializeUser(row, providerOverride = null) {
  const provider =
    providerOverride ||
    (row.google_sub && !row.password_hash ? "google" : "password");
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    picture: row.picture || "",
    provider,
  };
}

async function authenticateRequest(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const match = authHeader.match(/^Bearer\s+(\S+)$/i);
  if (!match) {
    throw new HttpError(401, "Authentication required.");
  }
  const claims = await verifyJwt(match[1], env.JWT_SECRET);
  if (!claims) {
    throw new HttpError(401, "Invalid or expired session token.");
  }
  const userRow = await env.DB.prepare(
    "SELECT id, email, name, picture, password_hash, google_sub FROM users WHERE id = ?"
  )
    .bind(claims.sub)
    .first();
  if (!userRow) {
    throw new HttpError(401, "Account no longer exists.");
  }
  const provider =
    claims.provider === "google" || claims.provider === "password"
      ? claims.provider
      : userRow.google_sub && !userRow.password_hash
        ? "google"
        : "password";
  return { userRow, provider };
}

// ---------- Google One Tap RS256 ID Token verification ----------

function parseMaxAgeSeconds(cacheControl) {
  const match = String(cacheControl || "").match(/max-age=(\d+)/i);
  if (!match) return 3600;
  const parsed = Number(match[1]);
  if (!Number.isFinite(parsed)) return 3600;
  return Math.max(300, Math.min(21600, parsed));
}

async function fetchGoogleJwks(ctx, forceRefresh = false) {
  const cacheKey = new Request(GOOGLE_JWKS_URL, { method: "GET" });
  let edgeCache = null;
  try {
    edgeCache = caches.default;
  } catch (_) {
    edgeCache = null;
  }

  if (!forceRefresh && edgeCache) {
    try {
      const cached = await edgeCache.match(cacheKey);
      if (cached && cached.ok) {
        const data = await cached.json();
        if (data && Array.isArray(data.keys)) {
          return data.keys;
        }
      }
    } catch (_) {}
  }

  const res = await fetch(GOOGLE_JWKS_URL, {
    cf: forceRefresh
      ? { cacheTtl: 0, cacheEverything: false }
      : { cacheTtl: 3600, cacheEverything: true },
  });
  if (!res.ok) {
    throw new HttpError(502, "Failed to fetch Google signing certificates.");
  }
  const maxAge = parseMaxAgeSeconds(res.headers.get("Cache-Control"));
  const bodyText = await res.text();
  let data;
  try {
    data = JSON.parse(bodyText);
  } catch (_) {
    throw new HttpError(502, "Invalid Google JWKS response.");
  }
  if (!data || !Array.isArray(data.keys)) {
    throw new HttpError(502, "Unexpected Google JWKS structure.");
  }

  if (edgeCache) {
    const cacheable = new Response(bodyText, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": `public, max-age=${maxAge}`,
      },
    });
    ctx.waitUntil(edgeCache.put(cacheKey, cacheable).catch(() => {}));
  }

  return data.keys;
}

async function verifyGoogleIdToken(credential, expectedClientId, ctx) {
  if (typeof credential !== "string") {
    throw new HttpError(400, "Missing Google credential token.");
  }
  const parts = credential.trim().split(".");
  if (parts.length !== 3) {
    throw new HttpError(400, "Malformed Google ID token.");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  let sigBytes;
  try {
    header = decodeJsonBase64Url(headerB64);
    payload = decodeJsonBase64Url(payloadB64);
    sigBytes = base64UrlToBytes(sigB64);
  } catch (_) {
    throw new HttpError(400, "Malformed Google ID token encoding.");
  }

  if (!header || header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid) {
    throw new HttpError(401, "Unsupported Google ID token header.");
  }

  let keys = await fetchGoogleJwks(ctx, false);
  let jwk = keys.find((k) => k && k.kid === header.kid && k.kty === "RSA");
  if (!jwk) {
    keys = await fetchGoogleJwks(ctx, true);
    jwk = keys.find((k) => k && k.kid === header.kid && k.kty === "RSA");
  }
  if (!jwk) {
    throw new HttpError(401, "Google signing key not found.");
  }

  let publicKey;
  try {
    publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
  } catch (_) {
    throw new HttpError(401, "Failed to load Google signing key.");
  }

  const validSig = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    sigBytes,
    new TextEncoder().encode(`${headerB64}.${payloadB64}`)
  );
  if (!validSig) {
    throw new HttpError(401, "Invalid Google ID token signature.");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!GOOGLE_ISSUERS.has(payload.iss)) {
    throw new HttpError(401, "Invalid Google token issuer.");
  }
  if (payload.aud !== expectedClientId) {
    throw new HttpError(401, "Google token audience mismatch.");
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw new HttpError(401, "Google token has expired.");
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 60) {
    throw new HttpError(401, "Google token is not yet valid.");
  }
  if (payload.email_verified !== true) {
    throw new HttpError(401, "Google account email is not verified.");
  }
  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new HttpError(401, "Google token missing subject.");
  }
  const email = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
  if (!EMAIL_REGEX.test(email) || email.length > 254) {
    throw new HttpError(401, "Google token contains invalid email.");
  }

  return {
    sub: payload.sub,
    email,
    name: String(payload.name || email.split("@")[0] || "User").trim().slice(0, 80),
    picture: typeof payload.picture === "string" ? payload.picture.trim().slice(0, 500) : "",
  };
}

// ---------- Route handlers ----------

async function handleRegister(request, env, corsHeaders) {
  const body = await readJsonObject(request, MAX_AUTH_BODY_BYTES);
  const email = String(body.email || "").trim().toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";
  const rawName = typeof body.name === "string" ? body.name.trim() : "";

  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) {
    throw new HttpError(400, "Please enter a valid email address.");
  }
  if (password.length < 6 || password.length > 128) {
    throw new HttpError(400, "Password must be between 6 and 128 characters.");
  }

  const name = (rawName || email.split("@")[0] || "Agent").slice(0, 80);
  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  const now = Date.now();

  try {
    await env.DB.prepare(
      "INSERT INTO users (id, email, name, picture, password_hash, google_sub, created_at, updated_at) VALUES (?, ?, ?, '', ?, NULL, ?, ?)"
    )
      .bind(id, email, name, passwordHash, now, now)
      .run();
  } catch (err) {
    const msg = String(err instanceof Error ? err.message : err);
    if (msg.includes("UNIQUE") || msg.includes("constraint")) {
      throw new HttpError(409, "An account with this email already exists.");
    }
    throw err;
  }

  const user = { id, email, name, picture: "", provider: "password" };
  const token = await signJwt({ sub: id, email, provider: "password" }, env.JWT_SECRET);
  return jsonResponse({ ok: true, token, user }, 201, corsHeaders);
}

async function handleLogin(request, env, corsHeaders) {
  const body = await readJsonObject(request, MAX_AUTH_BODY_BYTES);
  const email = String(body.email || "").trim().toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";

  if (!email || !password) {
    throw new HttpError(400, "Email and password are required.");
  }

  const userRow = await env.DB.prepare(
    "SELECT id, email, name, picture, password_hash, google_sub FROM users WHERE email = ?"
  )
    .bind(email)
    .first();

  if (!userRow) {
    // Perform dummy PBKDF2 derivation to mitigate account-enumeration timing differences
    await derivePbkdf2(password, DUMMY_SALT_BYTES, PBKDF2_ITERATIONS);
    throw new HttpError(401, "Invalid email or password.");
  }

  if (!userRow.password_hash) {
    await derivePbkdf2(password, DUMMY_SALT_BYTES, PBKDF2_ITERATIONS);
    throw new HttpError(401, "This account uses Google Sign-In. Please continue with Google.");
  }

  const matched = await verifyPassword(password, userRow.password_hash);
  if (!matched) {
    throw new HttpError(401, "Invalid email or password.");
  }

  const user = serializeUser(userRow, "password");
  const token = await signJwt({ sub: user.id, email: user.email, provider: "password" }, env.JWT_SECRET);
  return jsonResponse({ ok: true, token, user }, 200, corsHeaders);
}

async function handleGoogleAuth(request, env, ctx, corsHeaders) {
  const googleClientId = String(env.GOOGLE_CLIENT_ID || "").trim();
  if (!googleClientId) {
    return jsonResponse(
      { ok: false, error: "Google One Tap is not configured yet on this server." },
      503,
      corsHeaders
    );
  }

  const body = await readJsonObject(request, MAX_AUTH_BODY_BYTES);
  const profile = await verifyGoogleIdToken(body.credential, googleClientId, ctx);
  const now = Date.now();

  let existing = await env.DB.prepare(
    "SELECT id, email, name, picture, password_hash, google_sub FROM users WHERE google_sub = ?"
  )
    .bind(profile.sub)
    .first();

  if (!existing) {
    existing = await env.DB.prepare(
      "SELECT id, email, name, picture, password_hash, google_sub FROM users WHERE email = ?"
    )
      .bind(profile.email)
      .first();
  }

  let userRow;
  if (existing) {
    const nextName = profile.name || existing.name;
    const nextPicture = profile.picture || existing.picture || "";
    await env.DB.prepare(
      "UPDATE users SET google_sub = ?, name = ?, picture = ?, updated_at = ? WHERE id = ?"
    )
      .bind(profile.sub, nextName, nextPicture, now, existing.id)
      .run();
    userRow = {
      id: existing.id,
      email: existing.email,
      name: nextName,
      picture: nextPicture,
      password_hash: existing.password_hash,
      google_sub: profile.sub,
    };
  } else {
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO users (id, email, name, picture, password_hash, google_sub, created_at, updated_at) VALUES (?, ?, ?, ?, '', ?, ?, ?)"
    )
      .bind(id, profile.email, profile.name, profile.picture, profile.sub, now, now)
      .run();
    userRow = {
      id,
      email: profile.email,
      name: profile.name,
      picture: profile.picture,
      password_hash: "",
      google_sub: profile.sub,
    };
  }

  const user = serializeUser(userRow, "google");
  const token = await signJwt({ sub: user.id, email: user.email, provider: "google" }, env.JWT_SECRET);
  return jsonResponse({ ok: true, token, user }, 200, corsHeaders);
}

async function handleGetMe(request, env, corsHeaders) {
  const { userRow, provider } = await authenticateRequest(request, env);
  return jsonResponse({ ok: true, user: serializeUser(userRow, provider) }, 200, corsHeaders);
}

async function handleDeleteMe(request, env, corsHeaders) {
  const { userRow } = await authenticateRequest(request, env);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM user_ledgers WHERE user_id = ?").bind(userRow.id),
    env.DB.prepare("DELETE FROM users WHERE id = ?").bind(userRow.id),
  ]);
  return jsonResponse({ ok: true }, 200, corsHeaders);
}

async function handleGetData(request, env, corsHeaders) {
  const { userRow } = await authenticateRequest(request, env);
  const row = await env.DB.prepare(
    "SELECT payload, updated_at FROM user_ledgers WHERE user_id = ?"
  )
    .bind(userRow.id)
    .first();

  let data = null;
  if (row && row.payload) {
    try {
      data = JSON.parse(row.payload);
    } catch (_) {
      data = null;
    }
  }
  return jsonResponse(
    { ok: true, data, updatedAt: row ? Number(row.updated_at) || 0 : 0 },
    200,
    corsHeaders
  );
}

async function handlePutData(request, env, corsHeaders) {
  const { userRow } = await authenticateRequest(request, env);
  const payloadObj = await readJsonObject(request, MAX_DATA_BODY_BYTES);

  if (!Array.isArray(payloadObj.entries)) {
    throw new HttpError(400, "Ledger payload must be a JSON object containing an 'entries' array.");
  }

  const serialized = JSON.stringify(payloadObj);
  if (new TextEncoder().encode(serialized).byteLength > MAX_DATA_BODY_BYTES) {
    throw new HttpError(413, "Ledger payload exceeds 2 MB limit.");
  }

  const updatedAt = Date.now();
  await env.DB.prepare(
    `INSERT INTO user_ledgers (user_id, payload, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET
       payload = excluded.payload,
       updated_at = excluded.updated_at`
  )
    .bind(userRow.id, serialized, updatedAt)
    .run();

  return jsonResponse({ ok: true, updatedAt }, 200, corsHeaders);
}

// ---------- Main Fetch Handler ----------

export default {
  async fetch(request, env, ctx) {
    const cors = buildCorsContext(request, env);
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      if (cors.originPresent && !cors.originAllowed) {
        return jsonResponse({ ok: false, error: "Origin not allowed." }, 403, cors.headers);
      }
      return new Response(null, { status: 204, headers: cors.headers });
    }

    try {
      if (pathname === "/api/health") {
        if (method !== "GET") {
          return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "GET, OPTIONS" });
        }
        return jsonResponse({ ok: true, service: SERVICE_NAME }, 200, cors.headers);
      }

      if (pathname === "/api/config") {
        if (method !== "GET") {
          return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "GET, OPTIONS" });
        }
        const googleClientId = String(env.GOOGLE_CLIENT_ID || "").trim();
        return jsonResponse(
          {
            ok: true,
            googleClientId,
            authModes: {
              emailPassword: true,
              googleOneTap: Boolean(googleClientId),
            },
          },
          200,
          cors.headers
        );
      }

      if (pathname === "/api/auth/register") {
        if (method !== "POST") {
          return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "POST, OPTIONS" });
        }
        return await handleRegister(request, env, cors.headers);
      }

      if (pathname === "/api/auth/login") {
        if (method !== "POST") {
          return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "POST, OPTIONS" });
        }
        return await handleLogin(request, env, cors.headers);
      }

      if (pathname === "/api/auth/google") {
        if (method !== "POST") {
          return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "POST, OPTIONS" });
        }
        return await handleGoogleAuth(request, env, ctx, cors.headers);
      }

      if (pathname === "/api/auth/me") {
        if (method === "GET") {
          return await handleGetMe(request, env, cors.headers);
        }
        if (method === "DELETE") {
          return await handleDeleteMe(request, env, cors.headers);
        }
        return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "GET, DELETE, OPTIONS" });
      }

      if (pathname === "/api/data") {
        if (method === "GET") {
          return await handleGetData(request, env, cors.headers);
        }
        if (method === "PUT") {
          return await handlePutData(request, env, cors.headers);
        }
        return jsonResponse({ ok: false, error: "Method not allowed." }, 405, cors.headers, { Allow: "GET, PUT, OPTIONS" });
      }

      return jsonResponse({ ok: false, error: "Not found." }, 404, cors.headers);
    } catch (err) {
      if (err instanceof HttpError) {
        return jsonResponse({ ok: false, error: err.message }, err.status, cors.headers);
      }
      const message = err instanceof Error ? err.message : String(err);
      console.error(
        JSON.stringify({
          event: "unhandled_error",
          service: SERVICE_NAME,
          method,
          path: pathname,
          error: message,
        })
      );
      return jsonResponse({ ok: false, error: "Internal server error." }, 500, cors.headers);
    }
  },
};
