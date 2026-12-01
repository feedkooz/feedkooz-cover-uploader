// src/index.js — FeedKooz Cover Photo Upload Worker

const GOOGLE_CERTS_URL =
  "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";

const rateLimitMap = new Map();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 12;
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;

function jsonResponse(payload, status = 200, corsHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders
    }
  });
}

function buildCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowedOrigins = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const isAllowed = allowedOrigins.includes(origin);
  return {
    "Access-Control-Allow-Origin": isAllowed ? origin : allowedOrigins[0] || "",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin"
  };
}

function base64UrlDecodeToBytes(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(str.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function base64UrlDecodeToJson(str) {
  const bytes = base64UrlDecodeToBytes(str);
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text);
}

function x509PemToDer(pem) {
  const b64 = pem
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function readAsn1Element(bytes, pos) {
  const tag = bytes[pos];
  let cursor = pos + 1;
  let len = bytes[cursor++];
  if (len & 0x80) {
    const numBytes = len & 0x7f;
    len = 0;
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | bytes[cursor++];
    }
  }
  const start = cursor;
  const end = start + len;
  return { tag, len, start, end, headerStart: pos };
}

function extractSubjectPublicKeyInfoFromX509(bytes) {
  const certSeq = readAsn1Element(bytes, 0);
  const tbsSeq = readAsn1Element(bytes, certSeq.start);
  let p = tbsSeq.start;

  // Optional [0] EXPLICIT version
  if (bytes[p] === 0xa0) {
    p = readAsn1Element(bytes, p).end;
  }
  // serialNumber
  p = readAsn1Element(bytes, p).end;
  // signature algorithm
  p = readAsn1Element(bytes, p).end;
  // issuer
  p = readAsn1Element(bytes, p).end;
  // validity
  p = readAsn1Element(bytes, p).end;
  // subject
  p = readAsn1Element(bytes, p).end;

  // subjectPublicKeyInfo (full TLV including tag + length)
  const spki = readAsn1Element(bytes, p);
  return bytes.slice(spki.headerStart, spki.end).buffer;
}

async function getGooglePublicKeys() {
  const cache = caches.default;
  const cacheKey = new Request(GOOGLE_CERTS_URL);
  let res = await cache.match(cacheKey);

  if (!res) {
    res = await fetch(GOOGLE_CERTS_URL);
    if (!res.ok) {
      throw new Error(`Failed to fetch Firebase public certificates (HTTP ${res.status})`);
    }
    const headers = new Headers(res.headers);
    headers.set("Cache-Control", "public, max-age=3600");
    res = new Response(res.body, { status: res.status, headers });
    await cache.put(cacheKey, res.clone());
  }

  return res.json();
}

async function verifyFirebaseIdToken(token, projectId) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed token");
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const header = base64UrlDecodeToJson(headerB64);
  const payload = base64UrlDecodeToJson(payloadB64);

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Unsupported token header");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw new Error("Token expired");
  }
  if (typeof payload.iat !== "number" || payload.iat > nowSec + 60) {
    throw new Error("Invalid issued-at claim");
  }
  if (payload.aud !== projectId) {
    throw new Error(`Invalid token audience: ${payload.aud}`);
  }
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) {
    throw new Error(`Invalid token issuer: ${payload.iss}`);
  }
  if (typeof payload.sub !== "string" || payload.sub.length === 0) {
    throw new Error("Missing token subject UID");
  }

  const certs = await getGooglePublicKeys();
  const certPem = certs[header.kid];
  if (!certPem) {
    throw new Error("Matching signing certificate not found");
  }

  const derBytes = x509PemToDer(certPem);
  const spkiDer = extractSubjectPublicKeyInfoFromX509(derBytes);

  const cryptoKey = await crypto.subtle.importKey(
    "spki",
    spkiDer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const signedData = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signatureBytes = base64UrlDecodeToBytes(sigB64);

  const isValidSig = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    signatureBytes,
    signedData
  );

  if (!isValidSig) {
    throw new Error("Invalid token signature");
  }

  return payload;
}

async function fetchFirestoreUserProfile(uid, projectId, apiKey) {
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    projectId
  )}/databases/(default)/documents/users/${encodeURIComponent(uid)}?key=${encodeURIComponent(apiKey)}`;

  const res = await fetch(url, { method: "GET" });
  if (res.status === 404) {
    return { exists: false };
  }
  if (!res.ok) {
    const errBody = await res.text().catch(() => "");
    throw new Error(`Firestore read failed (HTTP ${res.status}): ${errBody.slice(0, 120)}`);
  }

  const docJson = await res.json();
  const suspended = Boolean(docJson.fields?.suspended?.booleanValue);
  return { exists: true, suspended };
}

function checkRateLimit(uid) {
  const now = Date.now();
  const entry = rateLimitMap.get(uid);
  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(uid, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }
  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    return false;
  }
  entry.count += 1;
  return true;
}

function sanitizeBaseFilename(rawName) {
  const withoutExt = String(rawName || "cover")
    .replace(/\.[^/.]+$/, "")
    .toLowerCase();
  const sanitized = withoutExt
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return sanitized || "cover";
}

function generateCoverObjectKey(originalFilename) {
  const timestamp = Date.now();
  const randomBytes = new Uint8Array(4);
  crypto.getRandomValues(randomBytes);
  const randomSuffix = Array.from(randomBytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const safeBase = sanitizeBaseFilename(originalFilename);
  const generatedFilename = `${timestamp}-${randomSuffix}-${safeBase}.jpg`;
  const objectKey = `COVER/${generatedFilename}`;
  return { generatedFilename, objectKey };
}

function isJpegBytes(bytes) {
  return bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
}

export default {
  async fetch(request, env) {
    const corsHeaders = buildCorsHeaders(request, env);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== "POST") {
      return jsonResponse({ success: false, message: "Method not allowed" }, 405, corsHeaders);
    }

    let stage = "init";

    try {
      stage = "auth_header";
      const authHeader = request.headers.get("Authorization") || "";
      if (!authHeader.startsWith("Bearer ")) {
        return jsonResponse({ success: false, message: "Unauthorized" }, 401, corsHeaders);
      }

      const idToken = authHeader.slice(7).trim();
      if (!idToken) {
        return jsonResponse({ success: false, message: "Unauthorized" }, 401, corsHeaders);
      }

      stage = "env_check";
      if (!env.FIREBASE_PROJECT_ID || !env.FIREBASE_API_KEY || !env.R2_PUBLIC_BASE_URL || !env.COVER_BUCKET) {
        return jsonResponse({ success: false, message: "Server configuration error" }, 500, corsHeaders);
      }

      stage = "verify_token";
      const decodedToken = await verifyFirebaseIdToken(idToken, env.FIREBASE_PROJECT_ID);
      const uid = decodedToken.sub;

      if (decodedToken.email_verified !== true) {
        return jsonResponse({ success: false, message: "Email not verified" }, 403, corsHeaders);
      }

      stage = "rate_limit";
      if (!checkRateLimit(uid)) {
        return jsonResponse({ success: false, message: "Too many requests" }, 429, corsHeaders);
      }

      stage = "firestore_check";
      const profile = await fetchFirestoreUserProfile(uid, env.FIREBASE_PROJECT_ID, env.FIREBASE_API_KEY);
      if (!profile.exists) {
        return jsonResponse({ success: false, message: "User profile not found" }, 403, corsHeaders);
      }
      if (profile.suspended) {
        return jsonResponse({ success: false, message: "Account suspended" }, 403, corsHeaders);
      }

      stage = "parse_formdata";
      const formData = await request.formData();
      const purpose = formData.get("purpose");
      if (purpose !== "coverPhoto") {
        return jsonResponse({ success: false, message: "Invalid upload purpose" }, 400, corsHeaders);
      }

      const imageField = formData.get("image");
      if (!imageField || typeof imageField.arrayBuffer !== "function") {
        return jsonResponse({ success: false, message: "Image file is required" }, 400, corsHeaders);
      }

      if (imageField.size <= 0 || imageField.size > MAX_UPLOAD_BYTES) {
        return jsonResponse({ success: false, message: "Invalid image file size" }, 400, corsHeaders);
      }

      const fileBuffer = await imageField.arrayBuffer();
      const fileBytes = new Uint8Array(fileBuffer);

      if (imageField.type !== "image/jpeg" || !isJpegBytes(fileBytes)) {
        return jsonResponse({ success: false, message: "Only JPEG image is allowed" }, 400, corsHeaders);
      }

      stage = "r2_put";
      const { objectKey } = generateCoverObjectKey(imageField.name || "cover.jpg");
      const uploadedAt = new Date().toISOString();

      await env.COVER_BUCKET.put(objectKey, fileBuffer, {
        httpMetadata: {
          contentType: "image/jpeg",
          cacheControl: "public, max-age=31536000, immutable"
        },
        customMetadata: {
          ownerUid: uid,
          purpose: "coverPhoto",
          uploadedAt
        }
      });

      const baseUrl = String(env.R2_PUBLIC_BASE_URL).replace(/\/+$/, "");
      const imageUrl = `${baseUrl}/${objectKey}`;

      return jsonResponse(
        {
          success: true,
          message: "Cover photo uploaded successfully",
          imageUrl,
          objectKey
        },
        200,
        corsHeaders
      );
    } catch (err) {
      console.error(`Worker upload error at [${stage}]:`, err);
      const detail = String(err?.message || "Unknown error").slice(0, 140);
      const isAuthError =
        stage === "verify_token" ||
        /token|signature|expired|audience|issuer|certificate/i.test(detail);

      return jsonResponse(
        {
          success: false,
          stage,
          message: isAuthError
            ? `Authentication failed (${detail})`
            : `Image upload failed [${stage}]: ${detail}`
        },
        isAuthError ? 401 : 500,
        corsHeaders
      );
    }
  }
};
