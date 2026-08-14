import crypto from "node:crypto";
import { env } from "../config/env.js";
import { createUser, findUserByEmail, findUserByUsername } from "./userRepository.js";
import {
  normalizeEmail,
  normalizeLoginPassword,
  normalizeUsername,
  validateRegistrationPassword
} from "../utils/security.js";

const TOKEN_TTL_SECONDS = 60 * 60 * 24 * 30;

function toBase64Url(input) {
  return Buffer.from(input).toString("base64url");
}

function fromBase64Url(input) {
  return Buffer.from(input, "base64url").toString("utf8");
}

function signPayload(encodedPayload) {
  return crypto.createHmac("sha256", env.authSecret).update(encodedPayload).digest("base64url");
}

function createToken(payload) {
  const encodedPayload = toBase64Url(JSON.stringify(payload));
  const signature = signPayload(encodedPayload);
  return `${encodedPayload}.${signature}`;
}

export function verifyAccessToken(token) {
  try {
    const [encodedPayload, signature] = String(token || "").split(".");
    if (!encodedPayload || !signature) return null;

    const expected = signPayload(encodedPayload);
    const signatureBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);
    if (signatureBuffer.length !== expectedBuffer.length) return null;
    if (!crypto.timingSafeEqual(signatureBuffer, expectedBuffer)) {
      return null;
    }

    const payload = JSON.parse(fromBase64Url(encodedPayload));
    if (!payload?.sub || !payload?.username || !payload?.exp) return null;
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;

    return {
      id: payload.sub,
      username: payload.username,
      email: payload.email || ""
    };
  } catch {
    return null;
  }
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const digest = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${digest}`;
}

function verifyPassword(password, storedHash) {
  const [salt, digest] = String(storedHash || "").split(":");
  if (!salt || !digest) return false;
  const inputDigest = crypto.scryptSync(password, salt, 64).toString("hex");
  const storedBuffer = Buffer.from(digest, "hex");
  const inputBuffer = Buffer.from(inputDigest, "hex");
  if (storedBuffer.length !== inputBuffer.length) return false;
  return crypto.timingSafeEqual(storedBuffer, inputBuffer);
}

function sanitizeUser(user) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    createdAt: user.createdAt
  };
}

export async function registerUser({ username, email, password }) {
  const normalizedUsername = normalizeUsername(username);
  const normalizedEmail = normalizeEmail(email);
  const normalizedPassword = validateRegistrationPassword(password);

  const usernameExists = await findUserByUsername(normalizedUsername);
  if (usernameExists) {
    throw new Error("Bu kullanıcı adı zaten kullanılıyor");
  }

  const emailExists = await findUserByEmail(normalizedEmail);
  if (emailExists) {
    throw new Error("Bu e-posta zaten kullanılıyor");
  }

  const user = await createUser({
    id: `user-${crypto.randomUUID()}`,
    username: normalizedUsername,
    email: normalizedEmail,
    passwordHash: hashPassword(normalizedPassword),
    createdAt: new Date().toISOString()
  });

  const now = Math.floor(Date.now() / 1000);
  const token = createToken({
    sub: user.id,
    username: user.username,
    email: user.email,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS
  });

  return {
    token,
    user: sanitizeUser(user)
  };
}

export async function loginUser({ username, password }) {
  const normalizedUsername = normalizeUsername(username);
  const normalizedPassword = normalizeLoginPassword(password);

  const user = await findUserByUsername(normalizedUsername);
  if (!user || !verifyPassword(normalizedPassword, user.passwordHash)) {
    throw new Error("Kullanıcı adı veya şifre hatalı");
  }

  const now = Math.floor(Date.now() / 1000);
  const token = createToken({
    sub: user.id,
    username: user.username,
    email: user.email,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS
  });

  return {
    token,
    user: sanitizeUser(user)
  };
}
