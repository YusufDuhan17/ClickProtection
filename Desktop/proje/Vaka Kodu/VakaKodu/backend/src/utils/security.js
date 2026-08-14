const CASE_SLUG_PATTERN = /^vaka-\d+$/;
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function normalizeCaseSlug(value) {
  const raw = String(value || "").trim().toLowerCase();
  if (!CASE_SLUG_PATTERN.test(raw)) {
    throw new Error("Gecersiz vaka kimligi");
  }

  return raw;
}

export function normalizePaidSlugs(rawPaid) {
  if (!rawPaid) return [];

  const source = Array.isArray(rawPaid)
    ? rawPaid.flatMap((item) => String(item).split(","))
    : String(rawPaid).split(",");

  return Array.from(
    new Set(
      source
        .map((item) => String(item || "").trim().toLowerCase())
        .filter((item) => CASE_SLUG_PATTERN.test(item))
    )
  );
}

export function normalizeUsername(value) {
  const normalized = String(value || "").trim().toLowerCase();
  if (!USERNAME_PATTERN.test(normalized)) {
    throw new Error("Kullanici adi 3-32 karakter olmali ve sadece harf, rakam, nokta, tire, alt cizgi icermelidir");
  }

  return normalized;
}

export function normalizeEmail(value) {
  const normalized = String(value || "").trim().toLowerCase();
  if (!normalized || normalized.length > 254 || !EMAIL_PATTERN.test(normalized)) {
    throw new Error("Gecerli bir e-posta girin");
  }

  return normalized;
}

export function validateRegistrationPassword(value) {
  const password = String(value || "");
  if (password.length < 8 || password.length > 128) {
    throw new Error("Sifre 8-128 karakter arasinda olmali");
  }

  return password;
}

export function normalizeLoginPassword(value) {
  const password = String(value || "");
  if (!password || password.length > 128) {
    throw new Error("Kullanici adi veya sifre hatali");
  }

  return password;
}

export function buildCorsOptions(env) {
  const allowAnyOrigin = env.frontendOrigin === "*" && env.nodeEnv !== "production";
  const allowedOrigins = String(env.frontendOrigin || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);

  return {
    origin(origin, callback) {
      if (!origin) {
        return callback(null, true);
      }

      if (allowAnyOrigin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }

      return callback(new Error("Origin not allowed by CORS"));
    },
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"]
  };
}

export function applySecurityHeaders(_req, res, next) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
      "form-action 'self'",
      "img-src 'self' data: https:",
      "font-src 'self' https://fonts.gstatic.com data:",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net",
      "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
      "connect-src 'self' http://localhost:3000 https:",
      "media-src 'self' data: blob:",
      "object-src 'none'"
    ].join("; ")
  );

  return next();
}