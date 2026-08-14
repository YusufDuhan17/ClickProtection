import { Router } from "express";
import { findCaseBySlug, listCases } from "../services/caseService.js";
import { gradeCaseSelection, sanitizeCaseForClient } from "../services/caseSanitize.js";
import { getLockReason, getMockAuthContext, hasCaseAccess } from "../services/entitlementService.js";
import { normalizeCaseSlug } from "../utils/security.js";

const router = Router();

router.get("/", async (req, res, next) => {
  try {
    const cases = await listCases();
    const context = getMockAuthContext(req);

    const response = cases.map((item) => ({
      slug: item.slug,
      title: item.title,
      summary: item.summary,
      accessLevel: item.accessLevel,
      isAccessible: hasCaseAccess(item.accessLevel, context, item.slug),
      lockReason: getLockReason(item.accessLevel, context, item.slug)
    }));

    return res.json({
      ok: true,
      data: response
    });
  } catch (err) {
    return next(err);
  }
});

router.get("/:slug", async (req, res, next) => {
  try {
    const slug = normalizeCaseSlug(req.params.slug);
    const caseData = await findCaseBySlug(slug);

    if (!caseData || !caseData.sections) {
      return res.status(404).json({
        ok: false,
        error: "Vaka icerigi bulunamadi"
      });
    }

    const context = getMockAuthContext(req);
    const allowed = hasCaseAccess(caseData.accessLevel, context, caseData.slug);

    if (!allowed) {
      return res.status(403).json({
        ok: false,
        error: "Bu vakaya erisim izniniz yok",
        data: {
          slug: caseData.slug,
          lockReason: getLockReason(caseData.accessLevel, context, caseData.slug)
        }
      });
    }

    return res.json({
      ok: true,
      data: sanitizeCaseForClient(caseData)
    });
  } catch (err) {
    return next(err);
  }
});

router.post("/:slug/grade", async (req, res, next) => {
  try {
    const slug = normalizeCaseSlug(req.params.slug);
    const caseData = await findCaseBySlug(slug);

    if (!caseData || !caseData.sections) {
      return res.status(404).json({
        ok: false,
        error: "Vaka icerigi bulunamadi"
      });
    }

    const context = getMockAuthContext(req);
    const allowed = hasCaseAccess(caseData.accessLevel, context, caseData.slug);
    if (!allowed) {
      return res.status(403).json({
        ok: false,
        error: "Bu vakaya erisim izniniz yok"
      });
    }

    return res.json({
      ok: true,
      data: gradeCaseSelection(caseData, req.body?.selectedKillers)
    });
  } catch (err) {
    return next(err);
  }
});

export default router;
