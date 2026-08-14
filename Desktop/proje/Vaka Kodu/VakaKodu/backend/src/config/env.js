import dotenv from "dotenv";

dotenv.config();

const rawNodeEnv = process.env.NODE_ENV || "development";
const allowedEnvs = ["development", "test", "production"];
const nodeEnv = allowedEnvs.includes(rawNodeEnv) ? rawNodeEnv : "development";

const port = Number(process.env.PORT || 3000);
if (!Number.isFinite(port) || port <= 0) {
  throw new Error("Invalid PORT value in environment.");
}

const authSecret = process.env.AUTH_SECRET || "vakakodu-dev-secret";
const weakSecrets = new Set(["vakakodu-dev-secret", "change-me-in-production", ""]);
if (nodeEnv === "production" && weakSecrets.has(authSecret)) {
  throw new Error("AUTH_SECRET must be a unique production value.");
}

export const env = {
  nodeEnv,
  port,
  frontendOrigin: process.env.FRONTEND_ORIGIN || (nodeEnv === "production" ? "" : "*"),
  devAdminKey: process.env.DEV_ADMIN_KEY || "dev-admin",
  authSecret,
  allowMockAuth: process.env.ALLOW_MOCK_AUTH
    ? process.env.ALLOW_MOCK_AUTH === "true"
    : nodeEnv !== "production"
};

