function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

export function getCorrectKillerIds(caseData) {
  const sections = asObject(caseData?.sections);
  const raw = String(sections.verdict?.correctKiller || "").trim();
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export function buildVerdictUi(caseData) {
  const ids = getCorrectKillerIds(caseData);
  const allowNone = ids.length === 1 && ids[0] === "__NONE__";
  return {
    selectionMode: ids.length > 1 ? "multiple" : "single",
    allowNone
  };
}

export function sanitizeCaseForClient(caseData) {
  const sections = { ...asObject(caseData?.sections) };
  delete sections.sourceCase;
  delete sections.solution;
  delete sections.verdict;

  if (sections.decisionBoard && typeof sections.decisionBoard === "object") {
    const decisionBoard = { ...sections.decisionBoard };
    delete decisionBoard.solution;
    delete decisionBoard.epilog;
    sections.decisionBoard = decisionBoard;
  }

  return {
    slug: caseData.slug,
    title: caseData.title,
    summary: caseData.summary,
    coverImage: caseData.coverImage,
    accessLevel: caseData.accessLevel,
    verdictUi: buildVerdictUi(caseData),
    sections
  };
}

export function gradeCaseSelection(caseData, selectedKillers = []) {
  const expected = getCorrectKillerIds(caseData);
  const selected = Array.from(
    new Set(
      (Array.isArray(selectedKillers) ? selectedKillers : [])
        .map((item) => String(item || "").trim())
        .filter(Boolean)
    )
  );

  const expectedSet = new Set(expected);
  const selectedSet = new Set(selected);
  const isCorrect =
    expected.length > 0 &&
    selectedSet.size === expectedSet.size &&
    expected.every((id) => selectedSet.has(id));

  if (!isCorrect) {
    return { isCorrect: false };
  }

  const sections = asObject(caseData?.sections);
  return {
    isCorrect: true,
    correctKillerIds: expected,
    solution: sections.solution || {},
    epilog: sections.verdict?.epilog || sections.decisionBoard?.epilog || {},
    nonKillers: sections.verdict?.nonKillers || {}
  };
}
