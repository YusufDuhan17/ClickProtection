(function () {
  var API_BASE = (function () {
    var override = String(window.__VAKAKODU_API_BASE__ || "").trim().replace(/\/$/, "");
    if (override) return override;
    if (window.location.protocol === "file:") return "http://localhost:3000/api";
    return window.location.origin + "/api";
  })();

  function getCaseSlugFromUrl() {
    var params = new URLSearchParams(window.location.search || "");
    return normalizeCaseSlug(params.get("case") || "vaka-1");
  }

  function normalizeCaseSlug(slug) {
    var raw = String(slug || "vaka-1").trim().toLowerCase();
    var match = raw.match(/(\d+)/);
    var n = match ? Number(match[1]) : 1;
    if (!Number.isFinite(n) || n < 1) n = 1;
    return "vaka-" + String(n);
  }

  function toLegacyCaseKey(slug) {
    return normalizeCaseSlug(slug).replace(/-/g, "");
  }

  function buildApiUrl(slug) {
    var normalizedSlug = normalizeCaseSlug(slug);
    var params = new URLSearchParams(window.location.search || "");
    params.delete("case");
    var query = params.toString();
    if (!query) return API_BASE + "/cases/" + encodeURIComponent(normalizedSlug);
    return API_BASE + "/cases/" + encodeURIComponent(normalizedSlug) + "?" + query;
  }

  function arr(value) {
    return Array.isArray(value) ? value : [];
  }

  function obj(value) {
    return value && typeof value === "object" && !Array.isArray(value) ? value : {};
  }

  function mapBackendToLegacy(data, slug) {
    var sections = obj(data.sections);
    var sourceCase = obj(sections.sourceCase);
    var fileSummary = obj(sections.fileSummary);
    var decisionBoard = obj(sections.decisionBoard);

    var legacy = {
      caseId: sourceCase.caseId || toLegacyCaseKey(slug),
      caseNumber: sourceCase.caseNumber || decisionBoard.caseNumber || data.slug || slug,
      title: data.title || sourceCase.title || "Dava Dosyasi",
      date: sourceCase.date || decisionBoard.date || "",
      location: sourceCase.location || decisionBoard.location || "",
      caseType: sourceCase.caseType || decisionBoard.caseType || "",
      victim: sourceCase.victim || decisionBoard.victim || {},
      secondaryVictim: sourceCase.secondaryVictim || decisionBoard.secondaryVictim || null,
      summary: data.summary || sourceCase.summary || fileSummary.summary || "",
      crimeScene: sourceCase.crimeScene || fileSummary.crimeScene || {},
      timeWindow: sourceCase.timeWindow || fileSummary.timeWindow || null,
      suspects: arr(sections.suspects).length ? arr(sections.suspects) : arr(sourceCase.suspects),
      evidence: arr(sections.evidence).length ? arr(sections.evidence) : arr(sourceCase.evidence),
      reports: arr(fileSummary.reports).length ? arr(fileSummary.reports) : arr(sourceCase.reports),
      officialRecords: fileSummary.officialRecords || decisionBoard.officialRecords || sourceCase.officialRecords || null,
      whatsappConversations: arr(obj(sections.conversations).whatsappConversations).length
        ? arr(obj(sections.conversations).whatsappConversations)
        : arr(sourceCase.whatsappConversations),
      phoneCalls: arr(obj(sections.conversations).phoneCalls).length
        ? arr(obj(sections.conversations).phoneCalls)
        : arr(sourceCase.phoneCalls),
      digitalLogs: arr(obj(sections.conversations).digitalLogs).length
        ? arr(obj(sections.conversations).digitalLogs)
        : arr(sourceCase.digitalLogs),
      btkRecords: arr(obj(sections.btk).btkRecords).length
        ? arr(obj(sections.btk).btkRecords)
        : arr(sourceCase.btkRecords),
      btkPuzzles: arr(obj(sections.btk).btkPuzzles).length
        ? arr(obj(sections.btk).btkPuzzles)
        : arr(sourceCase.btkPuzzles),
      adliTipReports: arr(obj(sections.adliTip).adliTipReports).length
        ? arr(obj(sections.adliTip).adliTipReports)
        : arr(sourceCase.adliTipReports),
      adliTipPuzzles: arr(obj(sections.adliTip).adliTipPuzzles).length
        ? arr(obj(sections.adliTip).adliTipPuzzles)
        : arr(sourceCase.adliTipPuzzles),
      crossExaminationMenu: obj(sections.crossExamination).menu || sourceCase.crossExaminationMenu || null,
      crossExamination: sections.crossExamination || {},
      correctKiller: "",
      secondKiller: null,
      nonKillers: [],
      verdictUi: data.verdictUi || { selectionMode: "single", allowNone: false },
      solution: null,
      epilog: ""
    };

    if (typeof legacy.epilog === "string") {
      var epilogMap = {};
      arr(legacy.suspects).forEach(function (suspect) {
        if (suspect && suspect.id) epilogMap[suspect.id] = legacy.epilog;
      });
      legacy.epilog = epilogMap;
    }

    return legacy;
  }

  function bootstrapCaseData() {
    var slug = getCaseSlugFromUrl();
    var key = toLegacyCaseKey(slug);
    var xhr = new XMLHttpRequest();
    var token = null;

    try {
      token = JSON.parse(localStorage.getItem("vakakodu.mockToken") || "null");
    } catch (_parseError) {
      token = null;
    }

    try {
      xhr.open("GET", buildApiUrl(slug), false);
      if (token) {
        xhr.setRequestHeader("Authorization", "Bearer " + token);
      }
      xhr.send();

      if (xhr.status >= 200 && xhr.status < 300) {
        var payload = JSON.parse(xhr.responseText || "{}");
        var mapped = mapBackendToLegacy(payload.data || {}, slug);
        window.caseData = window.caseData || {};
        window.caseData[slug] = mapped;
        window.caseData[key] = mapped;
        window.caseData[key.replace("vaka", "vaka-")] = mapped;
        return;
      }
    } catch (_error) {
      // Fallback below.
    }

    window.caseData = window.caseData || {};
    window.caseData[slug] = window.caseData[slug] || null;
    window.caseData[key] = window.caseData[key] || null;
  }

  bootstrapCaseData();
})();
