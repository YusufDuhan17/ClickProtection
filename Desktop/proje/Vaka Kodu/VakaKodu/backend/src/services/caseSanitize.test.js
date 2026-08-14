import assert from "node:assert/strict";
import test from "node:test";
import { buildVerdictUi, gradeCaseSelection, sanitizeCaseForClient } from "./caseSanitize.js";

const sampleCase = {
  slug: "vaka-1",
  title: "Test",
  summary: "Ozet",
  coverImage: "",
  accessLevel: "public",
  sections: {
    solution: { killer: "A ve B", motive: "gizli" },
    verdict: {
      correctKiller: "fatma-demir,serkan-yavuz",
      epilog: { "fatma-demir": "ceza" }
    },
    sourceCase: { correctKiller: "fatma-demir,serkan-yavuz" },
    decisionBoard: { caseNumber: "1", solution: { killer: "gizli" } },
    suspects: []
  }
};

test("sanitizeCaseForClient hides spoilers", () => {
  const sanitized = sanitizeCaseForClient(sampleCase);
  assert.equal(sanitized.verdictUi.selectionMode, "multiple");
  assert.equal(sanitized.sections.solution, undefined);
  assert.equal(sanitized.sections.verdict, undefined);
  assert.equal(sanitized.sections.sourceCase, undefined);
  assert.equal(sanitized.sections.decisionBoard.solution, undefined);
});

test("gradeCaseSelection accepts unordered correct pair", () => {
  const result = gradeCaseSelection(sampleCase, ["serkan-yavuz", "fatma-demir"]);
  assert.equal(result.isCorrect, true);
  assert.deepEqual(result.correctKillerIds, ["fatma-demir", "serkan-yavuz"]);
  assert.equal(result.solution.motive, "gizli");
});

test("gradeCaseSelection rejects partial or extra picks", () => {
  assert.equal(gradeCaseSelection(sampleCase, ["fatma-demir"]).isCorrect, false);
  assert.equal(gradeCaseSelection(sampleCase, ["fatma-demir", "sema-karam"]).isCorrect, false);
  assert.equal(buildVerdictUi(sampleCase).selectionMode, "multiple");
});
