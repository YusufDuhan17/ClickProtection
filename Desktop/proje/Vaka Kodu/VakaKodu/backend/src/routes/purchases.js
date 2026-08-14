import { Router } from "express";
import { env } from "../config/env.js";
import { normalizePaidSlugs } from "../utils/security.js";

const router = Router();

router.get("/", (req, res) => {
  if (!req.user) {
    return res.status(401).json({ ok: false, error: "Login required" });
  }

  const purchasedCaseSlugs = env.allowMockAuth ? normalizePaidSlugs(req.query?.paid) : [];

  return res.json({
    ok: true,
    data: {
      purchasedCaseSlugs
    }
  });
});

export default router;
