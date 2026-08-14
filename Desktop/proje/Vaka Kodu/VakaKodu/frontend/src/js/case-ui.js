// Global game state
let currentCase = 'vaka1';
let caseData = null;
let slides = [];
let currentSlideIndex = 0;
let unlockedConversations = {};
let unlockedReports = {};
let unlockedEvidence = {};
let evidenceNotes = [];
let connectionNotes = [];
let evidenceConnections = [];
let crossExamCache = {};
let crossExamHistory = {};
let boardItems = {};
let visualConnections = [];
let connectingFrom = null;
let connectingFromType = null;
let mojibakeObserverStarted = false;
let activeTabId = 'overview';
const VIEWER_PROGRESS_TOKEN_KEY = 'vakakodu.mockToken';
let viewerProgressHydrating = false;
let viewerProgressSyncTimer = null;

function normalizeCaseSlug(caseId) {
    const value = String(caseId || 'vaka-1').trim().toLowerCase();
    return value.replace(/^vaka(?=\d)/, 'vaka-');
}

function getViewerAuthToken() {
    try {
        return JSON.parse(localStorage.getItem(VIEWER_PROGRESS_TOKEN_KEY) || 'null');
    } catch (_error) {
        return null;
    }
}

function canUseBackendProgress() {
    const params = new URLSearchParams(window.location.search);
    return Boolean(getViewerAuthToken() || params.get('mockUser') === '1');
}

function buildViewerProgressUrl() {
    const params = new URLSearchParams(window.location.search);
    const query = params.toString();
    const slug = encodeURIComponent(normalizeCaseSlug(currentCase));
    return `/api/progress/${slug}${query ? `?${query}` : ''}`;
}

async function requestViewerProgress(method = 'GET', state) {
    const headers = {
        'Content-Type': 'application/json'
    };
    const token = getViewerAuthToken();

    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    const response = await fetch(buildViewerProgressUrl(), {
        method,
        headers,
        cache: 'no-store',
        body: state ? JSON.stringify({ state }) : undefined
    });

    if (!response.ok) {
        throw new Error(`Viewer progress request failed: ${response.status}`);
    }

    const payload = await response.json();
    return payload?.data || null;
}

async function gradeViewerSolution(selectedKillers) {
    const headers = {
        'Content-Type': 'application/json'
    };
    const token = getViewerAuthToken();
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    const params = new URLSearchParams(window.location.search);
    params.delete('case');
    const query = params.toString();
    const slug = encodeURIComponent(normalizeCaseSlug(currentCase));
    const response = await fetch(`/api/cases/${slug}/grade${query ? `?${query}` : ''}`, {
        method: 'POST',
        headers,
        cache: 'no-store',
        body: JSON.stringify({ selectedKillers })
    });

    const payload = await response.json().catch(() => ({}));
    if (!response.ok || !payload?.ok) {
        throw new Error(payload?.error || 'Karar kaydı gönderilemedi');
    }

    return payload.data || {};
}

function escapeHtml(value) {
    return String(value || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/\"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function firstConversationLine(value) {
    return String(value || '')
        .split('\n')
        .map((line) => line.trim())
        .find(Boolean) || '';
}

function getSafeConversationTitle(item, kind) {
    const displayTitle = firstConversationLine(item?.displayTitle);
    if (displayTitle) return displayTitle;

    const date = String(item?.date || '').trim();
    if (kind === 'whatsapp') {
        return date ? `WhatsApp · ${date}` : 'WhatsApp görüşmesi';
    }

    const duration = String(item?.duration || '').trim();
    if (date && duration) return `GSM · ${date} · ${duration}`;
    if (date) return `GSM · ${date}`;
    return 'GSM kaydı';
}

function shouldShowCallReport(report) {
    const text = String(report || '').trim();
    if (!text) return false;
    if (/^önemli döküm/i.test(text)) return false;
    return true;
}

function sanitizeCaseDataForRendering(value, key = '') {
    if (Array.isArray(value)) {
        return value.map((item) => sanitizeCaseDataForRendering(item, key));
    }

    if (value && typeof value === 'object') {
        return Object.fromEntries(
            Object.entries(value).map(([entryKey, entryValue]) => [
                entryKey,
                sanitizeCaseDataForRendering(entryValue, entryKey)
            ])
        );
    }

    if (typeof value !== 'string') {
        return value;
    }

    if (key === 'html' || key === 'footer') {
        return value;
    }

    return decodeHtmlEntities(decodeMojibakeText(value));
}

function decodeMojibakeText(text) {
    if (typeof text !== 'string' || !text) return text;

    let fixed = text;
    if (/[ÃÂÄÅâð]/.test(fixed) || fixed.includes('�')) {
        for (let i = 0; i < 2; i += 1) {
            try {
                const decoded = decodeURIComponent(escape(fixed));
                if (decoded === fixed) break;
                fixed = decoded;
            } catch (_error) {
                break;
            }
        }
    }
    const replacements = [
        ['Ã§', 'ç'], ['Ã‡', 'Ç'], ['ÄŸ', 'ğ'], ['Äž', 'Ğ'],
        ['Ä±', 'ı'], ['Ä°', 'İ'], ['Ã¶', 'ö'], ['Ã–', 'Ö'],
        ['ÅŸ', 'ş'], ['Åž', 'Ş'], ['Ã¼', 'ü'], ['Ãœ', 'Ü'],
        ['â€™', "'"], ['â€œ', '"'], ['â€\u009d', '"'], ['â€¦', '...'],
        ['âœ…', '✅'], ['âŒ', '❌'], ['âš ï¸', '⚠️'], ['â“', '❓'],
        ['ðŸ”’', '🔒'], ['ðŸ§©', '🧩'], ['ðŸ“Œ', '📌'], ['ðŸ“', '📝'], ['ðŸ”', '🔍'],
        ['ðŸ”¬', '🔬'], ['ðŸ”¥', '🔥'], ['ðŸ“„', '📄'], ['ðŸ‘‰', '👉'],
        ['ðŸ“ž', '📞'], ['ðŸ¥', '🏥'], ['ðŸ’»', '💻'], ['ðŸ’¬', '💬'], ['ðŸ“‹', '📋'],
        ['ðŸ”‘', '🔑'], ['ðŸ“Š', '📊'], ['ðŸ’¾', '💾'], ['ðŸ“§', '📧'], ['ðŸ“±', '📱'],
        ['ðŸ‘¥', '👥'], ['ðŸ•µï¸', '🕵️'], ['ðŸ§ ', '🧠'], ['ðŸŽ‰', '🎉'], ['ðŸŽ¨', '🎨'],
        ['âš–ï¸', '⚖️'], ['âš¡', '⚡'],
        ['Ã¢â€žÂ¹Ã¯Â¸Â Ãƒâ€¡apraz', 'ℹ️ Çapraz'],
        ['Rapor DetaylarÃ„Â±', 'Rapor Detayları'],
        ['Ã°Å¸â€œâ€ž', '📄'], ['Ã°Å¸â€Â', '🔍'], ['Ã°Å¸â€™Â»', '💻']
    ];

    replacements.forEach(([broken, normalized]) => {
        fixed = fixed.split(broken).join(normalized);
    });

    fixed = decodeHtmlEntities(fixed);

    return fixed;
}

function decodeHtmlEntities(text) {
    if (typeof text !== 'string' || !text.includes('&')) {
        return text;
    }

    const parser = document.createElement('textarea');
    parser.innerHTML = text;
    return parser.value;
}

function getCurrentCaseNumber() {
    const match = String(currentCase || '').match(/(\d+)/);
    return match ? match[1] : '1';
}

function getTabDisplayName(tabId) {
    const names = {
        'overview': 'Dosya Özeti',
        'suspects': 'Şüpheliler',
        'btk': 'BTK Kayıtları',
        'conversations': 'Görüşmeler',
        'adli-tip': 'Adli Tıp',
        'evidence': 'Deliller',
        'cross-examination': 'Çapraz Sorgu',
        'board': 'Dedektif Panosu',
        'notes': 'Notlarım',
        'solution-section': 'Karar Aşaması'
    };

    return names[tabId] || 'Dosya Özeti';
}

function getBoardProgressSnapshot() {
    const boardStateKey = `visual-board-state-${currentCase}`;
    const connectionNotesKey = `connection-notes-${currentCase}`;

    let savedBoardItems = {};
    let savedVisualConnections = [];
    let savedConnectionNotes = [];

    try {
        const boardState = JSON.parse(localStorage.getItem(boardStateKey) || '{}');
        savedBoardItems = boardState.items || {};
        savedVisualConnections = boardState.connections || [];
    } catch (_error) {
        savedBoardItems = {};
        savedVisualConnections = [];
    }

    try {
        savedConnectionNotes = JSON.parse(localStorage.getItem(connectionNotesKey) || '[]');
        if (!Array.isArray(savedConnectionNotes)) {
            savedConnectionNotes = [];
        }
    } catch (_error) {
        savedConnectionNotes = [];
    }

    const validBoardItemIds = Object.keys(savedBoardItems).filter((itemId) => itemId.startsWith('suspect-') || itemId.startsWith('evidence-'));

    return {
        placedCardCount: validBoardItemIds.length,
        visualConnectionCount: savedVisualConnections.length,
        noteConnectionCount: savedConnectionNotes.length,
        savedVisualConnections,
        savedConnectionNotes,
        savedBoardItems
    };
}

function updateCaseCommandDeck() {
    const activeTabEl = document.getElementById('command-active-tab');
    const statusEl = document.getElementById('command-case-status');
    const caseTypeEl = document.getElementById('command-case-type');
    const locationEl = document.getElementById('command-location');
    const victimEl = document.getElementById('command-victim');
    const notesStatEl = document.getElementById('command-notes-stat');
    const evidenceStatEl = document.getElementById('command-evidence-stat');
    const reportsStatEl = document.getElementById('command-reports-stat');
    const boardStatEl = document.getElementById('command-board-stat');

    if (!caseData) return;

    const notes = (localStorage.getItem(`case-notes-${currentCase}`) || '').trim();
    const totalEvidence = Array.isArray(caseData.evidence) ? caseData.evidence.length : 0;
    const totalReports = Array.isArray(caseData.reports) ? caseData.reports.length : 0;
    const openedEvidence = Object.keys(unlockedEvidence || {}).filter((key) => unlockedEvidence[key]).length;
    const openedReports = Object.keys(unlockedReports || {}).filter((key) => unlockedReports[key]).length;
    const boardSnapshot = getBoardProgressSnapshot();

    if (activeTabEl) {
        activeTabEl.textContent = getTabDisplayName(activeTabId);
    }

    if (statusEl) {
        const stageScore = [Boolean(notes), openedEvidence > 0, openedReports > 0, boardSnapshot.visualConnectionCount + boardSnapshot.noteConnectionCount > 0]
            .filter(Boolean).length;
        const stageText = ['Yeni dosya', 'İlk teori', 'İpuçları açılıyor', 'Karara yakın', 'Hazır'][stageScore] || 'Yeni dosya';
        statusEl.textContent = stageText;
    }

    if (caseTypeEl) caseTypeEl.textContent = caseData.caseType || 'Vaka Türü';
    if (locationEl) locationEl.textContent = caseData.location || 'Konum yok';
    if (victimEl) victimEl.textContent = caseData?.victim?.name || 'Maktul bilgisi';
    if (notesStatEl) notesStatEl.textContent = notes ? `${Math.min(notes.length, 999)} karakter` : 'Not yok';
    if (evidenceStatEl) evidenceStatEl.textContent = `${openedEvidence} / ${totalEvidence}`;
    if (reportsStatEl) reportsStatEl.textContent = `${openedReports} / ${totalReports}`;
    if (boardStatEl) {
        const totalConnections = boardSnapshot.visualConnectionCount + boardSnapshot.noteConnectionCount;
        boardStatEl.textContent = totalConnections > 0
            ? `${totalConnections} bağlantı`
            : 'Boş';
    }
}

function countCompletedCrossExaminations() {
    if (!caseData || !Array.isArray(caseData.suspects)) return 0;
    return caseData.suspects.filter((suspect) => isCrossExaminationUsed(suspect.id)).length;
}

function getOpenedConversationCount() {
    return Object.keys(unlockedConversations || {}).filter((key) => unlockedConversations[key]).length;
}

function getInvestigationProfile() {
    const totalEvidence = Array.isArray(caseData?.evidence) ? caseData.evidence.length : 0;
    const totalSuspects = Array.isArray(caseData?.suspects) ? caseData.suspects.length : 0;
    const totalReports = Array.isArray(caseData?.reports) ? new Set(caseData.reports.map((report) => report?.type).filter(Boolean)).size : 0;
    const normalizedCase = normalizeCaseSlug(currentCase);

    const caseOverrides = {
        'vaka-1': {
            checkpoints: {
                crossValidation: {
                    evidence: Math.max(2, Math.ceil(totalEvidence * 0.3)),
                    conversations: 1,
                    boardConnections: 1,
                    crossExaminations: 1
                },
                prosecutorBrief: {
                    evidence: Math.max(4, Math.ceil(totalEvidence * 0.55)),
                    conversations: 2,
                    boardConnections: 2,
                    crossExaminations: 2,
                    notesLength: 70
                }
            },
            revealLimits: {
                btk: [2, Math.max(4, Math.ceil(totalSuspects * 0.55)), totalSuspects],
                evidence: [2, Math.max(4, Math.ceil(totalEvidence * 0.55)), totalEvidence],
                reports: [1, 2, totalReports || Number.MAX_SAFE_INTEGER],
                conversationEntries: [2, 4, Number.MAX_SAFE_INTEGER]
            }
        },
        'vaka-2': {
            checkpoints: {
                crossValidation: {
                    evidence: Math.max(3, Math.ceil(totalEvidence * 0.4)),
                    reports: 2,
                    conversations: 2,
                    boardConnections: 1,
                    crossExaminations: 1
                },
                prosecutorBrief: {
                    evidence: Math.max(5, Math.ceil(totalEvidence * 0.6)),
                    reports: 2,
                    conversations: 3,
                    boardConnections: 2,
                    crossExaminations: 2,
                    notesLength: 90
                }
            },
            revealLimits: {
                btk: [3, Math.max(5, Math.ceil(totalSuspects * 0.65)), totalSuspects],
                evidence: [3, Math.max(5, Math.ceil(totalEvidence * 0.65)), totalEvidence],
                reports: [1, 2, totalReports || Number.MAX_SAFE_INTEGER],
                conversationEntries: [3, 5, Number.MAX_SAFE_INTEGER]
            }
        },
        'vaka-3': {
            checkpoints: {
                crossValidation: {
                    evidence: Math.max(3, Math.ceil(totalEvidence * 0.35)),
                    reports: 1,
                    conversations: 2,
                    boardConnections: 1,
                    crossExaminations: 1
                },
                prosecutorBrief: {
                    evidence: Math.max(4, Math.ceil(totalEvidence * 0.55)),
                    reports: 2,
                    conversations: 3,
                    boardConnections: 2,
                    crossExaminations: 2,
                    notesLength: 80
                }
            },
            revealLimits: {
                btk: [2, Math.max(5, Math.ceil(totalSuspects * 0.6)), totalSuspects],
                evidence: [3, Math.max(5, Math.ceil(totalEvidence * 0.6)), totalEvidence],
                reports: [1, 2, totalReports || Number.MAX_SAFE_INTEGER],
                conversationEntries: [2, 5, Number.MAX_SAFE_INTEGER]
            }
        }
    };

    const overrides = caseOverrides[normalizedCase] || null;

    return {
        checkpoints: [
            {
                id: 'lead-line',
                title: 'İlk Hat Kuruldu',
                text: 'Dosyanın omurgası için ilk delil, ilk rapor ve ilk iletişim hattı birlikte görülmeli.',
                requirements: {
                    evidence: 1,
                    reports: 1,
                    conversations: 1
                }
            },
            {
                id: 'cross-validation',
                    title: 'Karşılaştırma',
                text: 'Tek bir bulgu yetmez; delil, rapor ve iletişim aynı akışta birbirini doğrulamalı.',
                requirements: {
                    evidence: Math.max(2, Math.ceil(totalEvidence * 0.35)),
                    reports: 1,
                    conversations: 2,
                    boardConnections: 1,
                    crossExaminations: 1,
                    ...(overrides?.checkpoints?.crossValidation || {})
                }
            },
            {
                id: 'prosecutor-brief',
                title: 'Savcılık Dosyası',
                text: 'Karar öncesi motive, yöntem ve delil zinciri savunulabilecek olgunluğa gelmeli.',
                requirements: {
                    evidence: Math.max(3, Math.ceil(totalEvidence * 0.55)),
                    reports: 2,
                    conversations: Math.min(Math.max(2, Math.ceil(totalSuspects * 0.25)), 3),
                    boardConnections: 2,
                    crossExaminations: 2,
                    notesLength: 80,
                    ...(overrides?.checkpoints?.prosecutorBrief || {})
                }
            }
        ],
        revealLimits: overrides?.revealLimits || {
            btk: [2, Math.max(3, Math.ceil(totalSuspects * 0.5)), totalSuspects],
            evidence: [3, Math.max(4, Math.ceil(totalEvidence * 0.6)), totalEvidence],
            reports: [1, Math.max(2, Math.ceil(totalReports * 0.7)), totalReports || Number.MAX_SAFE_INTEGER],
            conversationEntries: [2, 5, Number.MAX_SAFE_INTEGER]
        }
    };
}

function isCheckpointSatisfied(checkpoint, state) {
    const requirements = checkpoint?.requirements || {};
    return Object.entries(requirements).every(([key, minValue]) => {
        const currentValue = state[key] || 0;
        return currentValue >= minValue;
    });
}

function getInvestigationProgressState() {
    const boardSnapshot = getBoardProgressSnapshot();
    const notes = (localStorage.getItem(`case-notes-${currentCase}`) || '').trim();
    const state = {
        evidence: Object.keys(unlockedEvidence || {}).filter((key) => unlockedEvidence[key]).length,
        reports: Object.keys(unlockedReports || {}).filter((key) => unlockedReports[key]).length,
        conversations: getOpenedConversationCount(),
        crossExaminations: countCompletedCrossExaminations(),
        boardConnections: boardSnapshot.visualConnectionCount + boardSnapshot.noteConnectionCount,
        notesLength: notes.length
    };

    const profile = getInvestigationProfile();
    const completedCheckpointIds = profile.checkpoints
        .filter((checkpoint) => isCheckpointSatisfied(checkpoint, state))
        .map((checkpoint) => checkpoint.id);

    return {
        ...state,
        profile,
        boardSnapshot,
        completedCheckpointIds,
        stageIndex: completedCheckpointIds.length
    };
}

function getRevealLimit(type) {
    const progressState = getInvestigationProgressState();
    const limits = progressState.profile.revealLimits[type] || [];
    const stageSlot = Math.max(0, Math.min(progressState.stageIndex, limits.length - 1));
    return limits[stageSlot] ?? Number.MAX_SAFE_INTEGER;
}

function getCheckpointCompletionCount(checkpoint, progressState) {
    const requirements = checkpoint?.requirements || {};
    const total = Object.keys(requirements).length;
    const done = Object.entries(requirements).filter(([key, minValue]) => (progressState[key] || 0) >= minValue).length;
    return { done, total };
}

function getNextCheckpoint(progressState) {
    return progressState.profile.checkpoints.find((checkpoint) => !progressState.completedCheckpointIds.includes(checkpoint.id)) || null;
}

function getRevealHint(type, progressState) {
    const nextCheckpoint = getNextCheckpoint(progressState);
    if (!nextCheckpoint) {
        return 'Bu bölümdeki tüm içerikler açık. Karar öncesi notlarını ve bağlantılarını güçlendirin.';
    }

    const map = {
        btk: 'Yeni iletişim kayıtları için biraz daha delil ve rapor toplayın.',
        evidence: 'Yeni deliller için mevcut delil ve rapor sayısını artırın.',
        reports: 'Yeni raporlar için soruşturmayı biraz daha ilerletin.',
        conversations: 'Yeni görüşmeler, iletişim kayıtları ve deliller arttıkça açılır.',
        cross: 'Yeni sorgular için önce delil, rapor ve bağlantı sayısını yükseltin.'
    };

    return `${map[type] || 'Bu içerik, gerekli ilerleme tamamlanınca açılır.'} Sonraki adım: ${nextCheckpoint.title}.`;
}

function buildSectionIntelCards(cards) {
    return cards.map((card) => `
        <article class="section-intel-card ${card.tone ? `section-intel-card--${card.tone}` : ''}">
            <div class="section-intel-card__top">
                <span class="section-intel-card__label">${card.label}</span>
                ${card.kicker ? `<span class="section-intel-card__kicker">${card.kicker}</span>` : ''}
            </div>
            <strong class="section-intel-card__value">${card.value}</strong>
            ${card.supportingValue ? `<p class="section-intel-card__supporting">${card.supportingValue}</p>` : ''}
            <p class="section-intel-card__text">${card.text}</p>
            ${card.tags?.length ? `
                <div class="section-intel-card__tags">
                    ${card.tags.map((tag) => `<span class="section-intel-tag">${tag}</span>`).join('')}
                </div>
            ` : ''}
        </article>
    `).join('');
}

function renderSectionIntelSummary(sectionId, cards) {
    const container = document.getElementById(sectionId);
    if (!container) return;
    container.innerHTML = buildSectionIntelCards(cards);
}

function buildPremiumEmptyState({ eyebrow, title, text, items = [], dark = false }) {
    return `
        <article class="premium-empty-state ${dark ? 'premium-empty-state--dark' : ''}">
            <span class="premium-empty-state__eyebrow">${eyebrow}</span>
            <h3 class="premium-empty-state__title">${title}</h3>
            <p class="premium-empty-state__text">${text}</p>
            ${items.length ? `
                <ul class="premium-empty-state__list">
                    ${items.map((item) => `<li>${item}</li>`).join('')}
                </ul>
            ` : ''}
        </article>
    `;
}

function renderInvestigationOverview() {
    return;
}

function getSuspectPressureState(suspect) {
    const progressState = getInvestigationProgressState();
    const checks = [
        {
            label: 'BTK hattı açık',
            met: !!unlockedConversations?.[suspect.id]
        },
        {
            label: 'En az iki delil açıldı',
            met: progressState.evidence >= 2
        },
        {
            label: 'En az bir rapor açıldı',
            met: progressState.reports >= 1
        }
    ];
    const metCount = checks.filter((item) => item.met).length;
    const availableQuestionCount = Math.max(1, metCount + 1);

    return {
        checks,
        metCount,
        availableQuestionCount,
        title: metCount >= 3 ? 'Baskı yüksek' : metCount === 2 ? 'Baskı kuruluyor' : 'Baskı düşük',
        text: metCount >= 3
            ? 'Şüphelinin savunması daraldı; detay sorular açıldı.'
            : metCount === 2
                ? 'Temel çelişkiler görünür oldu, birkaç detay sorusu aktif.'
                : 'Şüpheliyi kırmak için önce destekleyici veri toplanmalı.'
    };
}

function collectViewerProgressState() {
    const suspectNotes = {};
    const notes = localStorage.getItem(`case-notes-${currentCase}`) || '';

    if (Array.isArray(caseData?.suspects)) {
        caseData.suspects.forEach((suspect) => {
            const suspectNote = localStorage.getItem(`suspect-note-${currentCase}-${suspect.id}`);
            if (suspectNote) {
                suspectNotes[suspect.id] = suspectNote;
            }

        });
    }

    return {
        notes,
        suspectNotes,
        unlockedConversations,
        unlockedReports,
        unlockedEvidence,
        evidenceNotes,
        lockedItems,
        connectionNotes,
        evidenceConnections,
        board: {
            items: boardItems,
            connections: visualConnections
        },
    };
}

function hydrateViewerProgressState(state) {
    if (!state || typeof state !== 'object') return;

    viewerProgressHydrating = true;

    unlockedConversations = state.unlockedConversations && typeof state.unlockedConversations === 'object'
        ? state.unlockedConversations
        : {};
    unlockedReports = state.unlockedReports && typeof state.unlockedReports === 'object'
        ? state.unlockedReports
        : {};
    unlockedEvidence = state.unlockedEvidence && typeof state.unlockedEvidence === 'object'
        ? state.unlockedEvidence
        : {};
    evidenceNotes = Array.isArray(state.evidenceNotes) ? state.evidenceNotes : [];
    lockedItems = state.lockedItems && typeof state.lockedItems === 'object' ? state.lockedItems : {};
    connectionNotes = Array.isArray(state.connectionNotes) ? state.connectionNotes : [];
    evidenceConnections = Array.isArray(state.evidenceConnections) ? state.evidenceConnections : [];
    boardItems = state.board?.items && typeof state.board.items === 'object' ? state.board.items : {};
    visualConnections = Array.isArray(state.board?.connections) ? state.board.connections : [];

    localStorage.setItem(`case-notes-${currentCase}`, state.notes || '');
    localStorage.setItem(`unlocked-conversations-${currentCase}`, JSON.stringify(unlockedConversations));
    localStorage.setItem(`unlocked-reports-${currentCase}`, JSON.stringify(unlockedReports));
    localStorage.setItem(`unlocked-evidence-${currentCase}`, JSON.stringify(unlockedEvidence));
    localStorage.setItem(`evidence-notes-${currentCase}`, JSON.stringify(evidenceNotes));
    localStorage.setItem(`locked-items-${currentCase}`, JSON.stringify(lockedItems));
    localStorage.setItem(`connection-notes-${currentCase}`, JSON.stringify(connectionNotes));
    localStorage.setItem(`evidence-connections-${currentCase}`, JSON.stringify(evidenceConnections));
    localStorage.setItem(`visual-board-state-${currentCase}`, JSON.stringify({
        items: boardItems,
        connections: visualConnections
    }));

    if (Array.isArray(caseData?.suspects)) {
        caseData.suspects.forEach((suspect) => {
            const suspectNoteKey = `suspect-note-${currentCase}-${suspect.id}`;

            if (state.suspectNotes?.[suspect.id]) {
                localStorage.setItem(suspectNoteKey, state.suspectNotes[suspect.id]);
            } else {
                localStorage.removeItem(suspectNoteKey);
            }

        });
    }

    viewerProgressHydrating = false;
}

async function loadBackendViewerProgress() {
    if (!canUseBackendProgress()) return;

    try {
        const state = await requestViewerProgress('GET');
        hydrateViewerProgressState(state);
    } catch (error) {
        console.warn('viewer progress load skipped', error);
    }
}

function queueViewerProgressSync() {
    if (viewerProgressHydrating || !canUseBackendProgress() || !currentCase || !caseData) {
        return;
    }

    window.clearTimeout(viewerProgressSyncTimer);
    viewerProgressSyncTimer = window.setTimeout(async () => {
        try {
            await requestViewerProgress('PUT', collectViewerProgressState());
        } catch (error) {
            console.warn('viewer progress sync failed', error);
        }
    }, 180);
}

async function resetBackendViewerProgress() {
    if (!canUseBackendProgress()) return;

    try {
        await requestViewerProgress('DELETE');
    } catch (error) {
        console.warn('viewer progress reset failed', error);
    }
}

function renderProsecutorBrief() {
    const grid = document.getElementById('prosecutor-brief-grid');
    const score = document.getElementById('prosecutor-brief-score');
    if (!grid) return;

    const progressState = getInvestigationProgressState();
    const totalEvidence = Array.isArray(caseData?.evidence) ? caseData.evidence.length : 0;
    const fullNotes = (localStorage.getItem(`case-notes-${currentCase}`) || '').replace(/\s+/g, ' ').trim();
    const pillars = [
        {
            label: 'Fail Hattı',
            title: progressState.evidence >= 2 ? 'Şüpheli listesi daralıyor' : 'Şüpheli listesi geniş',
            text: progressState.evidence >= 2
                ? 'Açılan deliller ve ifadeler fail seçimini daha net savunmana yardım ediyor.'
                : 'Birkaç delil ve ifade daha açıldığında fail seçimini daha sağlam savunabilirsin.',
            badge: `${progressState.evidence} delil • ${progressState.conversations} kayıt`
        },
        {
            label: 'Kanıt Zinciri',
            title: progressState.boardConnections >= 2 ? 'Bağlantılar kurulmuş' : 'Bağlantılar seyrek',
            text: progressState.boardConnections >= 2
                ? 'Delil ve şüpheli ilişkileri pano üstünde savunulabilir durumda.'
                : 'Savcı sunumu için birkaç bağlantı daha kurulursa olay akışı çok daha net görünür.',
            badge: `${progressState.evidence}/${totalEvidence} delil • ${progressState.boardConnections} bağlantı`
        },
        {
            label: 'Sunum Dili',
            title: fullNotes.length >= 80 ? 'Anlatı hazır' : 'Özet teori eksik',
            text: fullNotes.length >= 80
                ? 'Notlar, motivasyon ve yöntem akışını taşıyacak kadar dolu.'
                : 'Kısa bir teori notu, karar ekranını gerçek bir kapanış raporuna çevirir.',
            badge: `${Math.min(fullNotes.length, 999)} karakter not`
        }
    ];

    if (score) {
        const readyCount = pillars.filter((pillar) => !/zayıf|seyrek|eksik/i.test(pillar.title)).length;
        score.textContent = readyCount >= 3 ? 'Sunum güçlü' : readyCount === 2 ? 'Sunum toparlanıyor' : 'Sunum zayıf';
    }

    grid.innerHTML = pillars.map((pillar) => `
        <article class="prosecutor-brief-card">
            <span class="prosecutor-brief-card__label">${pillar.label}</span>
            <h4 class="prosecutor-brief-card__title">${pillar.title}</h4>
            <p class="prosecutor-brief-card__text">${pillar.text}</p>
            <span class="prosecutor-brief-card__badge">${pillar.badge}</span>
        </article>
    `).join('');
}

function resolveViewerAssetPath(path) {
    if (!path) return null;
    const raw = String(path).trim();
    if (/^https?:\/\//i.test(raw)) return raw;

    let normalized = raw.replace(/\\/g, '/');
    if (normalized.startsWith('../images/')) return normalized;

    normalized = normalized.replace(/^\.?\//, '');
    normalized = normalized.replace(/^src\//i, '');
    normalized = normalized.replace(/^frontend\/src\//i, '');

    if (normalized.startsWith('images/')) {
        return `../${normalized}`;
    }

    return `../images/${normalized}`;
}

function fixMojibakeInNode(rootNode) {
    if (!rootNode) return;

    const applyFixToTextNode = (textNode) => {
        const original = textNode.nodeValue;
        const fixed = decodeMojibakeText(original);
        if (fixed !== original) {
            textNode.nodeValue = fixed;
        }
    };

    const applyFixToElementAttributes = (el) => {
        ['title', 'aria-label', 'placeholder', 'alt'].forEach((attr) => {
            const val = el.getAttribute(attr);
            if (!val) return;
            const fixed = decodeMojibakeText(val);
            if (fixed !== val) {
                el.setAttribute(attr, fixed);
            }
        });
    };

    if (rootNode.nodeType === Node.TEXT_NODE) {
        applyFixToTextNode(rootNode);
        return;
    }

    if (rootNode.nodeType !== Node.ELEMENT_NODE) return;

    applyFixToElementAttributes(rootNode);
    const walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_TEXT);
    let current = walker.nextNode();
    while (current) {
        applyFixToTextNode(current);
        current = walker.nextNode();
    }
}

function startMojibakeAutoFix() {
    if (mojibakeObserverStarted || !document.body || typeof MutationObserver === 'undefined') return;
    mojibakeObserverStarted = true;

    fixMojibakeInNode(document.body);

    const observer = new MutationObserver((mutations) => {
        mutations.forEach((mutation) => {
            if (mutation.type === 'characterData' && mutation.target) {
                fixMojibakeInNode(mutation.target);
            }

            if (mutation.addedNodes && mutation.addedNodes.length > 0) {
                mutation.addedNodes.forEach((node) => fixMojibakeInNode(node));
            }
        });
    });

    observer.observe(document.body, {
        childList: true,
        subtree: true,
        characterData: true
    });
}

if (typeof playSoundEffect !== 'function') {
    function playSoundEffect() {
        // No-op fallback when sound helpers are unavailable.
    }
}

if (typeof playSound !== 'function') {
    function playSound() {
        // No-op fallback when sound helpers are unavailable.
    }
}

if (typeof toggleVakayiAnlat !== 'function') {
    function toggleVakayiAnlat() {
        // Vaka ici muzik referanslari kaldirildi.
    }
}

// Setup slide button event listeners (as backup)
function setupSlideButtons() {
    const prevBtn = document.getElementById('prev-slide-btn');
    const nextBtn = document.getElementById('next-slide-btn');
    const startBtn = document.getElementById('start-game-btn');
    const closeBtn = document.getElementById('close-slides-btn');

    // Also add event listeners as backup (onclick should work but this is extra)
    if (prevBtn) {
        prevBtn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            goToPreviousSlide();
        });
    }

    if (nextBtn) {
        nextBtn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            goToNextSlide();
        });
    }

    if (startBtn) {
        startBtn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            startGame();
        });
    }

    if (closeBtn) {
        closeBtn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            closeSlides();
        });
    }
}

// Skip slides and go directly to game
function skipSlides() {
    const startScreen = document.getElementById('start-screen');
    if (startScreen) startScreen.style.display = 'none';
    startGame();
}

// Show slide
function showSlide(index) {

    if (!slides || slides.length === 0) {
        console.error('Slides not generated yet');
        return;
    }

    if (index < 0 || index >= slides.length) {
        console.error('Invalid slide index:', index, 'max:', slides.length - 1);
        return;
    }

    currentSlideIndex = index;
    const slideContent = document.getElementById('start-slides-content');
    const slideNumber = document.getElementById('slide-number');
    const slideTotal = document.getElementById('slide-total');
    const prevBtn = document.getElementById('prev-slide-btn');
    const nextBtn = document.getElementById('next-slide-btn');
    const startBtn = document.getElementById('start-game-btn');


    if (slideContent && slides[index]) {
        slideContent.innerHTML = slides[index].content;
    }

    if (slideNumber) {
        slideNumber.textContent = index + 1;
    }

    if (slideTotal) {
        slideTotal.textContent = slides.length;
    }

    // Show/hide buttons with inline styles to ensure they're visible
    if (prevBtn) {
        if (index > 0) {
            prevBtn.style.display = 'block';
            prevBtn.style.visibility = 'visible';
            prevBtn.style.opacity = '1';
            prevBtn.disabled = false;
        } else {
            prevBtn.style.display = 'none';
            prevBtn.disabled = true;
        }
    }

    if (nextBtn) {
        if (index < slides.length - 1) {
            nextBtn.style.display = 'block';
            nextBtn.style.visibility = 'visible';
            nextBtn.style.opacity = '1';
            nextBtn.disabled = false;
            if (startBtn) {
                startBtn.style.display = 'none';
                startBtn.disabled = true;
            }
        } else {
            // Last slide
            nextBtn.style.display = 'none';
            nextBtn.disabled = true;
            if (startBtn) {
                startBtn.style.display = 'block';
                startBtn.style.visibility = 'visible';
                startBtn.style.opacity = '1';
                startBtn.disabled = false;
            }
        }
    }

}

// Populate case information
function populateCaseInfo() {
    // Header elements (may not exist in all views)
    const caseTitleEl = document.getElementById('case-title');
    const decodedTitle = decodeHtmlEntities(caseData.title || '');
    if (caseTitleEl) caseTitleEl.textContent = decodedTitle;

    // Classic Newspaper format elements
    const newspaperHeadlineEl = document.getElementById('newspaper-headline');
    if (newspaperHeadlineEl) {
        newspaperHeadlineEl.textContent = decodedTitle.toUpperCase();
    }

    const newspaperLocationEl = document.getElementById('newspaper-location');
    if (newspaperLocationEl) {
        newspaperLocationEl.textContent = decodeHtmlEntities(caseData.location || '');
    }

    // Newspaper meta information (date, volume)
    const newspaperPubDateEl = document.getElementById('newspaper-pub-date');
    if (newspaperPubDateEl) {
        const pubDate = new Date(caseData.date);
        if (!isNaN(pubDate.getTime())) {
            const days = ['Pazar', 'Pazartesi', 'Salı', 'Çarşamba', 'Perşembe', 'Cuma', 'Cumartesi'];
            const months = ['Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz', 'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık'];
            const dayName = days[pubDate.getDay()];
            const monthName = months[pubDate.getMonth()];
            const day = pubDate.getDate();
            const year = pubDate.getFullYear();
            newspaperPubDateEl.textContent = `${dayName}, ${day} ${monthName} ${year}`;
        } else {
            newspaperPubDateEl.textContent = caseData.date;
        }
    }

    const newspaperVolumeEl = document.getElementById('newspaper-volume');
    if (newspaperVolumeEl) {
        const caseNum = getCurrentCaseNumber();
        newspaperVolumeEl.textContent = `Cilt ${caseNum} - Sayı ${caseNum}`;
    }

    // Case details (in newspaper format)
    document.querySelectorAll('#case-number, #case-number-overview').forEach((el) => {
        el.textContent = caseData.caseNumber || '';
    });

    const caseDateEl = document.getElementById('case-date');
    if (caseDateEl) caseDateEl.textContent = caseData.date;

    const decodedLocation = decodeHtmlEntities(caseData.location || '');
    const caseLocationEl = document.getElementById('case-location');
    if (caseLocationEl) caseLocationEl.textContent = decodedLocation;

    const caseTypeEl = document.getElementById('case-type');
    if (caseTypeEl) caseTypeEl.textContent = decodeHtmlEntities(caseData.caseType || '');

    const victimNameEl = document.getElementById('victim-name');
    if (victimNameEl) victimNameEl.textContent = decodeHtmlEntities(caseData.victim.name || '');

    const victimAgeEl = document.getElementById('victim-age');
    if (victimAgeEl) victimAgeEl.textContent = caseData.victim.age;

    const victimOccupationEl = document.getElementById('victim-occupation');
    if (victimOccupationEl) victimOccupationEl.textContent = decodeHtmlEntities(caseData.victim.occupation || '');

    const caseSummaryEl = document.getElementById('case-summary');
    if (caseSummaryEl) {
        // Convert \n to <br> and wrap in paragraphs for better formatting
        const formattedSummary = caseData.summary
            .split('\n\n')
            .map(para => para.trim())
            .filter(para => para.length > 0)
            .map(para => `<p>${para.replace(/\n/g, '<br>')}</p>`)
            .join('');
        caseSummaryEl.innerHTML = formattedSummary;
    }

    // Newspaper main image (case image)
    const newspaperMainImageEl = document.getElementById('newspaper-main-image');
    if (newspaperMainImageEl) {
        // Use case image from index.html naming (vaka1.jpg, Kaldirilan Vaka.jpg, etc.)
        const caseNum = getCurrentCaseNumber();
        const imagePath = resolveViewerAssetPath(`images/cases/vaka${caseNum}.jpg`);

        // Create an image element to test if image exists
        const testImg = new Image();
        testImg.onload = function () {
            newspaperMainImageEl.style.backgroundImage = `url('${imagePath}')`;
            newspaperMainImageEl.style.display = 'block';
            newspaperMainImageEl.style.minHeight = '250px';
        };
        testImg.onerror = function () {
            newspaperMainImageEl.style.display = 'none';
        };
        testImg.src = imagePath;
    }

    const crimeSceneEl = document.getElementById('crime-scene-description');
    const crimeSceneDescription = decodeHtmlEntities(String(caseData?.crimeScene?.description || '').trim());
    const crimeSceneLocationTagEl = document.getElementById('crime-scene-location-tag');
    if (crimeSceneLocationTagEl) crimeSceneLocationTagEl.textContent = decodedLocation || 'Konum doğrulanıyor';

    const crimeSceneHighlightEl = document.getElementById('crime-scene-highlight');
    if (crimeSceneHighlightEl) {
        const firstSentenceMatch = crimeSceneDescription.match(/[^.!?]+[.!?]?/);
        crimeSceneHighlightEl.textContent = firstSentenceMatch?.[0]?.trim() || crimeSceneDescription || 'Olay yeri incelemesi yükleniyor.';
    }

    if (crimeSceneEl) {
        const highlightText = crimeSceneHighlightEl?.textContent || '';
        const remainingDescription = crimeSceneDescription.startsWith(highlightText)
            ? crimeSceneDescription.slice(highlightText.length).trim()
            : crimeSceneDescription;
        crimeSceneEl.textContent = remainingDescription || crimeSceneDescription;
    }

    updateCaseCommandDeck();

}

// Get suspect image path
function getSuspectImagePath(suspect) {
    const suspectId = String(suspect.id || '').toLowerCase();
    // Special mapping for specific suspect IDs to image filenames
    const imageMapping = {
        'mehmet-kahya': 'mehmetçelik.jpg',
        'ayse-temizlikci': 'ayşeyılmaz.jpg',
        'zeynep-kilinc': 'ZeynepKilic.jpg',
        'hasan-atalay': 'hasanatalay.jpg',

        // Vaka 4: explicit mappings (IDs use capitalized first letter in data)
        'oguz-tekin': 'EmreKaya.jpg',
        'veysel-kara': 'burakdemir.jpg',
        'bora-yucel': 'LeventKarahan.jpg',
        'selim-bayraktar': 'serkanyavuz.jpg',
        'caner-isik': 'arasbulut.jpg',
        'merve-akin': 'Damlatezcan.jpg',
        'tarik-sonmez': 'MertSonmez.jpg'
    };

    // Check if there's a special mapping
    if (imageMapping[suspectId]) {
        return resolveViewerAssetPath(`images/face/${imageMapping[suspectId]}`);
    }

    // Default: convert suspect ID to image filename
    // e.g., "sema-karam" -> "semakaram.jpg", "aras-bulut" -> "arasbulut.jpg"
    const imageName = suspectId.replace(/-/g, '').toLowerCase() + '.jpg';
    return resolveViewerAssetPath(`images/face/${imageName}`);
}

// Get evidence image path
function getEvidenceImagePath(evidence) {
    // Priority: explicit image path from case data
    if (evidence.image) {
        if (evidence.image.startsWith('http://') || evidence.image.startsWith('https://') || evidence.image.startsWith('images/') || evidence.image.startsWith('../images/')) {
            return resolveViewerAssetPath(evidence.image);
        }
        return resolveViewerAssetPath(`images/delil/${evidence.image}`);
    }

    // New format: vakaXdelilY.jpg (e.g., vaka1delil1.jpg)
    if (currentCase) {
        const vakaNum = getCurrentCaseNumber();

        // Try to find evidence index in case data
        if (caseData && caseData.evidence) {
            const evidenceIndex = caseData.evidence.findIndex(e => e.id === evidence.id);
            if (evidenceIndex !== -1) {
                const delilNum = evidenceIndex + 1; // 1-based index
                const imagePath = resolveViewerAssetPath(`images/delil/vaka${vakaNum}delil${delilNum}.jpg`);
                return imagePath;
            }
        }
    }

    // Special case: evidence-photo-001 - fallback for legacy support
    if (evidence.id === 'evidence-photo-001') {
        return resolveViewerAssetPath('images/delil/vaka1delil1.jpg');
    }

    // Special mapping for specific evidence IDs to image filenames
    const imageMapping = {
        'evidence-smartwatch': 'AppleWatch.jpg',
        'evidence-voice-recording': 'ATHENASesKaydi.jpg',
        'evidence-athena-log': 'ATHENASistemKayıtları.jpg',
        'evidence-threat-note': 'Delil-023.jpg',
        'evidence-will': 'Delil-031.jpg',
        'evidence-vase-pieces': 'Foto-007.jpg', // Vazo parçaları için Foto-007.jpg (Delil-002 ile aynı görsel)
        'evidence-hidden-phone': 'Delil-024.jpg', // Çöpte bulunan telefon için Delil-024.jpg
        'evidence-email': 'E-postaMertSonmez.jpg',
        'evidence-insulin-pen': 'insulinKalemi.jpg',
        'evidence-photo-007': 'Foto-007.jpg',
        'evidence-photo-012': 'Foto-012.jpg',
        'evidence-photo-019': 'Foto-019.jpg',
        'evidence-kisir': 'KısırTabagi.jpg',
        'evidence-epipen-original': 'EpiPen.jpg',
        'evidence-epipen-used': 'EpiPen.jpg',
        'evidence-syringe': 'siringaveAmpul.jpg',
        'evidence-cooler-bag': 'MaviSogukcanta.jpg'
    };

    // Check if there's a special mapping
    if (imageMapping[evidence.id]) {
        return resolveViewerAssetPath(`images/delil/${imageMapping[evidence.id]}`);
    }

    // Pattern 1: "evidence-photo-001" -> "Foto-001.jpg"
    if (evidence.id.includes('photo')) {
        const match = evidence.id.match(/photo-(\d+)/);
        if (match) {
            const num = match[1].padStart(3, '0');
            return resolveViewerAssetPath(`images/delil/Foto-${num}.jpg`);
        }
    }

    // Pattern 2: "evidence-delil-023" or title contains "Delil-023" -> "Delil-023.jpg"
    // Special handling for Delil-025 (vase pieces) - use Delil-024.jpg
    if (evidence.id.includes('delil') || evidence.title.includes('Delil-')) {
        const match = evidence.title.match(/Delil-(\d+)/) || evidence.id.match(/delil-(\d+)/);
        if (match) {
            let num = match[1].padStart(3, '0');
            // Delil-025 doesn't exist in images, use Delil-024.jpg as fallback
            if (num === '025') {
                num = '024';
            }
            return resolveViewerAssetPath(`images/delil/Delil-${num}.jpg`);
        }
    }

    // Pattern 3: Check if title contains "Foto-" pattern
    const fotoMatch = evidence.title.match(/Foto-(\d+)/i);
    if (fotoMatch) {
        const num = fotoMatch[1].padStart(3, '0');
        return resolveViewerAssetPath(`images/delil/Foto-${num}.jpg`);
    }

    // Pattern 4: Generic photo evidence - try to extract number from ID
    // e.g., "evidence-photo-150" -> "Foto-150.jpg"
    const genericPhotoMatch = evidence.id.match(/(?:photo|foto)-?(\d+)/i);
    if (genericPhotoMatch) {
        const num = genericPhotoMatch[1].padStart(3, '0');
        return resolveViewerAssetPath(`images/delil/Foto-${num}.jpg`);
    }

    // Pattern 5: Try to match by title keywords
    const title = evidence.title.toLowerCase();
    if (title.includes('apple watch') || title.includes('biyometrik')) {
        return resolveViewerAssetPath('images/delil/AppleWatch.jpg');
    }
    if (title.includes('ses kaydı') || title.includes('ses kaydi')) {
        return resolveViewerAssetPath('images/delil/ATHENASesKaydi.jpg');
    }
    if (title.includes('athena') && (title.includes('sistem') || title.includes('kayıt'))) {
        return resolveViewerAssetPath('images/delil/ATHENASistemKayıtları.jpg');
    }
    if (title.includes('insülin') || title.includes('insulin') || title.includes('kalemi')) {
        return resolveViewerAssetPath('images/delil/insulinKalemi.jpg');
    }
    if (title.includes('e-posta') || title.includes('eposta') || title.includes('mert')) {
        return resolveViewerAssetPath('images/delil/E-postaMertSonmez.jpg');
    }
    if (title.includes('kısır') || title.includes('tabağı')) {
        return resolveViewerAssetPath('images/delil/KısırTabagi.jpg');
    }
    if (title.includes('epipen') || title.includes('epi pen')) {
        return resolveViewerAssetPath('images/delil/EpiPen.jpg');
    }
    if (title.includes('şırınga') || title.includes('ampul') || title.includes('syringe')) {
        return resolveViewerAssetPath('images/delil/siringaveAmpul.jpg');
    }
    if (title.includes('soğuk çanta') || title.includes('cooler') || (title.includes('mavi') && title.includes('çanta'))) {
        return resolveViewerAssetPath('images/delil/MaviSogukcanta.jpg');
    }
    if (title.includes('fugu') || title.includes('balon balığı')) {
        return resolveViewerAssetPath('images/delil/Fugu.jpg');
    }
    if (title.includes('şampanya') || title.includes('champagne') || title.includes('kadeh')) {
        return resolveViewerAssetPath('images/delil/SampanyaKadehi.jpg');
    }
    if (title.includes('proje odin') || title.includes('proje-odin')) {
        return resolveViewerAssetPath('images/delil/ProjeOdin.jpg');
    }
    if (title.includes('tuvalet') && title.includes('kabini')) {
        return resolveViewerAssetPath('images/delil/FotoTuvaletKabini.jpg');
    }
    if (title.includes('viski') && (title.includes('bardak') || title.includes('bardağı'))) {
        return resolveViewerAssetPath('images/delil/ViskiBardağı.jpg');
    }
    if (title.includes('buz') && (title.includes('makine') || title.includes('makinesi'))) {
        return resolveViewerAssetPath('images/delil/Buzmakinesi.jpg');
    }
    if (title.includes('buzluk') || title.includes('özel buzluk') || title.includes('derin dondurucu')) {
        return resolveViewerAssetPath('images/delil/özelbuzluk.jpg');
    }
    if (title.includes('ithalat') || title.includes('kayıt') || title.includes('ithalat kayıt')) {
        return resolveViewerAssetPath('images/delil/İthalatKayıtları.jpg');
    }
    if (title.includes('delil-024') || evidence.id.includes('delil-024')) {
        return resolveViewerAssetPath('images/delil/Delil-024.jpg');
    }
    if (title.includes('delil-025') || evidence.id.includes('delil-025') || evidence.id === 'evidence-vase-pieces') {
        // Delil-025 doesn't exist, use a placeholder or similar image
        return resolveViewerAssetPath('images/delil/Delil-024.jpg'); // Use Delil-024 as fallback or return null
    }

    return null; // No image available
}

// Populate suspects
function populateSuspects() {
    const suspectsList = document.getElementById('suspects-list');
    suspectsList.innerHTML = '';

    caseData.suspects.forEach(suspect => {
        const suspectCard = document.createElement('div');
        suspectCard.className = 'suspect-card';
        suspectCard.setAttribute('data-suspect-id', suspect.id);

        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const imagePath = getSuspectImagePath(suspect);

        suspectCard.innerHTML = `
            <div class="suspect-image-container">
                <img src="${imagePath}" alt="${fullName}" class="suspect-image" onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';">
                <div class="suspect-image-placeholder" style="display: none;">
                    <span>ðŸ•µï¸</span>
                </div>
            </div>
            <h3>${fullName}</h3>
            <div class="suspect-info">
                <p><strong>Yaş:</strong> ${suspect.age}</p>
                <p><strong>İlişki:</strong> ${suspect.relation}</p>
            </div>
        `;

        suspectsList.appendChild(suspectCard);
    });
}

// Show suspect detail
function showSuspectDetail(suspect) {
    const detailPanel = document.getElementById('suspect-detail');
    const detailContent = document.getElementById('suspect-detail-content');

    const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;

    const imagePath = getSuspectImagePath(suspect);
    const imageHTML = `
        <div style="margin-bottom: 2rem; text-align: center;">
            <img src="${imagePath}" alt="${fullName}" style="max-width: 300px; max-height: 300px; border-radius: 8px; box-shadow: 0 4px 15px rgba(0,0,0,0.3); border: 3px solid #8b0000;" onerror="this.style.display='none';">
        </div>
    `;

    let html = `
        <h2 style="color: #8b0000; font-weight: 900; margin-bottom: 1.5rem; font-size: 2rem; border-bottom: 3px solid #8b0000; padding-bottom: 0.5rem;">${fullName}</h2>
        ${imageHTML}
        <div class="suspect-info" style="margin-bottom: 2rem;">
            <p style="color: #1a1a1a; font-weight: 500; margin: 1rem 0; font-size: 1.1rem;"><strong style="color: #8b0000; font-weight: 700;">Yaş:</strong> ${suspect.age}</p>
            <p style="color: #1a1a1a; font-weight: 500; margin: 1rem 0; font-size: 1.1rem;"><strong style="color: #8b0000; font-weight: 700;">İlişki:</strong> ${suspect.relation}</p>
        </div>
    `;

    if (suspect.statement) {
        // Always render canonical statement text from case data.
        // Previous localStorage overrides caused mixed old/new wording across suspects.
        const statementContent = suspect.statement.content;
        const allQuestions = Array.isArray(suspect.statement.questions) ? suspect.statement.questions : [];

        html += `
            <div class="statement-section">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.5rem;">
                    <h3 style="color: #8b0000; font-weight: 900; margin: 0; font-size: 1.5rem; border-bottom: 2px solid #8b0000; padding-bottom: 0.5rem; flex: 1;">İfade Tutanağı</h3>
                </div>
                <div class="statement-content">
                    <div class="statement-watermark">CONFIDENTIAL</div>
                    <div class="statement-header">
                        <h3 class="statement-title">İFADE TUTANAĞI</h3>
                        <p class="statement-subtitle">Resmi Polis Kaydı</p>
                    </div>
                    <div class="statement-meta">
                        <div class="statement-meta-item">
                            <span class="statement-meta-label">TARİH:</span>
                            <span class="statement-meta-value">${suspect.statement.date}</span>
                        </div>
                        <div class="statement-meta-item">
                            <span class="statement-meta-label">ŞÜPHELİ:</span>
                            <span class="statement-meta-value">${fullName}</span>
                        </div>
                        <div class="statement-meta-item">
                            <span class="statement-meta-label">DOSYA NO:</span>
                            <span class="statement-meta-value">${currentCase ? currentCase.toUpperCase() : 'N/A'}</span>
                        </div>
                    </div>
                    <div class="statement-body">
                        <div class="statement-body-content">${statementContent}</div>
                    </div>
                    <div class="statement-footer">
                        <div class="statement-signature-area">
                            <div class="statement-signature-box">
                                <div class="statement-signature-line"></div>
                                <span class="statement-signature-label">İfade Veren</span>
                            </div>
                            <div class="statement-signature-box">
                                <div class="statement-signature-line"></div>
                                <span class="statement-signature-label">Sorgu Memuru</span>
                            </div>
                        </div>
                        <div style="font-size: 0.75rem; color: #666; text-align: right;">
                            <div>Belge No: ${currentCase ? currentCase.toUpperCase() : 'N/A'}-${suspect.id.toUpperCase().substring(0, 4)}</div>
                            <div style="margin-top: 0.3rem;">Onaylandı ✓</div>
                        </div>
                    </div>
                </div>
                ${allQuestions.length ? `
                    <h4 style="color: #8b0000; font-weight: 900; margin-top: 3rem; margin-bottom: 1.5rem; font-size: 1.3rem; text-transform: uppercase; letter-spacing: 1px;">Soru-Cevap Bölümü</h4>
                    ${allQuestions.map(q => `
                        <div class="question-item">
                            <div class="question-header">
                                <div class="question">â“ ${q.question}</div>
                            </div>
                            <div class="question-body">
                                <div class="answer">${q.answer}</div>
                            </div>
                        </div>
                    `).join('')}
                ` : ''}
            </div>
        `;
    }

    detailContent.innerHTML = html;
    detailPanel.style.display = 'block';
    detailPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

}

// Close suspect detail
function closeSuspectDetail() {
    document.getElementById('suspect-detail').style.display = 'none';
}

// Make function globally accessible
window.closeSuspectDetail = closeSuspectDetail;

// ============================================
// ÇAPRAZ SORGULAMA SİSTEMİ
// ============================================

// Legacy statement override support removed intentionally.
// Statement text is now single-source from data files to prevent mixed versions.

// Load additional info from cross examination
function loadSuspectAdditionalInfo(suspectId) {
    if (!currentCase) return null;
    const key = `cross-examination-info-${currentCase}-${suspectId}`;
    return localStorage.getItem(key);
}

// Save additional info from cross examination
function saveSuspectAdditionalInfo(suspectId, info) {
    if (!currentCase) return;
    const key = `cross-examination-info-${currentCase}-${suspectId}`;
    localStorage.setItem(key, info);
    // Mark cross examination as done
    markCrossExaminationUsed(suspectId);
    queueViewerProgressSync();
}


// Get suspect personality (default if not defined)
function getSuspectPersonality(suspect) {
    // Check if personality is defined in suspect data
    if (suspect.personality) {
        return suspect.personality;
    }

    // Default personality based on relation and motive
    const relation = suspect.relation ? suspect.relation.toLowerCase() : '';
    const motive = suspect.motive ? suspect.motive.toLowerCase() : '';

    // Heuristic personality assignment
    if (relation.includes('eş') || relation.includes('karı')) {
        return 'duygusal';
    } else if (relation.includes('doktor') || relation.includes('profesör') || relation.includes('avukat')) {
        return 'mantiksal';
    } else if (motive.includes('borç') || motive.includes('tefeci') || motive.includes('panik')) {
        return 'panik';
    } else {
        return 'mantiksal'; // Default
    }
}

// Get cross examination responses based on personality and approach
function getCrossExaminationResponse(suspect, approach, evidenceType, evidenceSource, effectiveApproach) {
    const personality = getSuspectPersonality(suspect);

    // If approach is not effective, it will lock
    const isEffective = (approach === effectiveApproach);

    // Get victim name dynamically from case data
    let victimName = 'Maktul';
    let victimFirstName = 'Maktul';
    if (caseData && caseData.victim && caseData.victim.name) {
        const fullName = caseData.victim.name;
        // Extract first name (before space or parenthesis)
        const firstPart = fullName.split(' ')[0].split('(')[0].trim();
        victimFirstName = firstPart;
        // For formal address, add "Bey" or "Hanım" based on common Turkish names
        // Simple heuristic: if ends with typical female name endings, use "Hanım", otherwise "Bey"
        const femaleEndings = ['a', 'e', 'i', 'ü', 'ö'];
        const lastChar = firstPart.charAt(firstPart.length - 1).toLowerCase();
        victimName = femaleEndings.includes(lastChar) ? firstPart + ' Hanım' : firstPart + ' Bey';
    }

    // Öncelik: vaka dosyasındaki şüpheliye özel çapraz sorgu cevapları
    if (suspect && suspect.crossExamination && suspect.crossExamination[approach]) {
        const customApproach = suspect.crossExamination[approach];
        const preferredKeys = evidenceType === 'evidence'
            ? ['evidence', 'default', 'statement']
            : [evidenceType, 'default', 'evidence', 'statement'];

        for (const key of preferredKeys) {
            const candidate = customApproach[key];
            if (candidate && candidate.type && candidate.message) {
                return candidate;
            }
        }
    }

    // Define response templates based on personality and approach
    // If approach is not effective, it will always lock
    const responses = {
        'duygusal': {
            'agresif': {
                'default': {
                    'type': 'locked',
                    'message': 'Bana böyle bağıramazsınız! Ben bir şey yapmadım! Avukatımı istiyorum, bu sorgu bitti!'
                },
                'statement': {
                    'type': 'locked',
                    'message': 'O kişinin söylediklerine inanmayın! Ben masumum! Avukatımı istiyorum!'
                },
                'evidence': {
                    'type': 'locked',
                    'message': 'Bu delil benimle ilgili değil! Bana iftira atıyorlar! Avukatımı istiyorum!'
                }
            },
            'empatik': {
                'default': {
                    'type': isEffective ? 'weak_hint' : 'locked',
                    'message': isEffective
                        ? '(Gözleri yaşlı, sesi titreyerek) Teşekkür ederim anlayışınız için... ' + victimName + ' bana güvenmezdi, biliyorum. Son zamanlarda aramız çok kötüydü. Ama ben onu seviyordum, gerçekten seviyordum. O gece odamdan çıkmadım, yemin ederim. Asıl gergin olan ben değildim, başkaları vardı... Ama isim vermek istemiyorum, sadece tahmin ediyorum.'
                        : 'Bu çok özel bir konu. Sizinle bu konuda konuşmak istemiyorum. Avukatımla konuşmak istiyorum.'
                },
                'statement': {
                    'type': isEffective ? 'weak_hint' : 'locked',
                    'message': isEffective
                        ? '(Hafif ağlayarak) O kişinin söylediklerine inanmayın lütfen... Ben masumum. ' + victimName + ' ile sorunlarımız vardı evet, ama onu öldürmek için bir nedenim yoktu. O gece odamdan çıkmadım. Belki başkaları daha şüpheli olabilir, ama ben isim vermek istemiyorum. Sadece... sadece düşünün, kim daha çok kazanç sağlayacak bu ölümden?'
                        : 'O kişinin ifadesi benimle ilgili değil. Bu konuda yorum yapmayacağım.'
                },
                'evidence': {
                    'type': isEffective ? 'weak_hint' : 'locked',
                    'message': isEffective
                        ? '(Endişeli, gözleri dolu) Bu delil... bu delil benimle ilgili değil, eminim. Belki birileri beni suçlamak için bir şeyler yapmış olabilir. ' + victimName + ' bana güvenmezdi, biliyorum. Ama ben onu seviyordum. O gece odamdan çıkmadım, yemin ederim. Lütfen bana inanın...'
                        : 'Bu delil hakkında yorum yapmak istemiyorum. Avukatımla konuşmak istiyorum.'
                }
            },
            'mantiksal': {
                'default': {
                    'type': 'locked',
                    'message': 'Bu çok özel bir konu. Sizinle bu konuda konuşmak istemiyorum. Avukatımla konuşmak istiyorum.'
                },
                'statement': {
                    'type': 'locked',
                    'message': 'O kişinin ifadesi benimle ilgili değil. Bu konuda yorum yapmayacağım.'
                },
                'evidence': {
                    'type': 'locked',
                    'message': 'Bu delil hakkında yorum yapmak istemiyorum. Avukatımla konuşmak istiyorum.'
                }
            }
        },
        'mantiksal': {
            'agresif': {
                'default': {
                    'type': 'locked',
                    'message': 'Bakın, ben bu işin uzmanıyım ve profesyonelim. Tehditlerinizle, baskılarınızla bir yere varamazsınız. Bu sorgu bitmiştir. Avukatımla konuşmak istiyorum.'
                },
                'statement': {
                    'type': 'locked',
                    'message': 'O kişinin ifadesi benimle ilgili değil ve yanlış bilgiler içeriyor olabilir. Bu konuda yorum yapmayacağım. Sorgu bitmiştir.'
                },
                'evidence': {
                    'type': 'locked',
                    'message': 'Bu delil hakkında profesyonel bir yorum yapmak istemiyorum. Tehditlerinizle bir yere varamazsınız. Avukatımla konuşmak istiyorum.'
                }
            },
            'empatik': {
                'default': {
                    'type': 'lie',
                    'message': '(Gözlüklerini çıkarıp temizler, iç çeker) Anlayışınız için teşekkürler... Aslında ' + victimName + ' son zamanlarda sağlığından çok endişeliydi. Kalbi tekliyordu, sürekli şikayet ediyordu. Belki de... bilirsiniz... doğal bir düşüştür. Yaşlıydı, sağlık sorunları vardı. Belki de fırtına gecesi stres yüzünden kalp krizi geçirmiş olabilir. Ben sadece tıbbi bir gözlem yapıyorum, o kadar.'
                },
                'statement': {
                    'type': 'lie',
                    'message': '(Düşünceli bir şekilde) O kişinin ifadesi... hmm... Bazı detaylar doğru olabilir ama bazıları yanlış. ' + victimName + ' son zamanlarda çok stresliydi, sağlık sorunları vardı. Belki de doğal bir ölüm olabilir. Ama ben sadece gözlem yapıyorum, kesin bir şey söyleyemem. Tıbbi açıdan bakarsak, yaşlı bir insanın kalp krizi geçirmesi normal olabilir.'
                },
                'evidence': {
                    'type': 'lie',
                    'message': '(Delili inceleyerek) Bu delil... hmm... İlginç. Ama ' + victimName + ' son zamanlarda sağlığından çok endişeliydi. Kalp sorunları vardı, sürekli ilaç kullanıyordu. Belki de bu delil, onun sağlık sorunlarıyla ilgili olabilir. Doğal bir ölüm olabilir, tıbbi açıdan bakarsak.'
                }
            },
            'mantiksal': {
                'default': {
                    'type': isEffective ? 'contradiction' : 'locked',
                    'message': isEffective
                        ? '(Gözlüklerini düzeltir, düşünceli) Tam zamanı hatırlamıyorum. Saat konusunda kesin olamıyorum, belirsizlikler var. Ama olayların sırasından eminim. Her şeyi detaylıca düşünüyorum ama bazı detaylar bulanık kalmış.'
                        : 'Bu çok özel bir konu. Sizinle bu konuda konuşmak istemiyorum. Avukatımla konuşmak istiyorum.'
                },
                'statement': {
                    'type': isEffective ? 'contradiction' : 'locked',
                    'message': isEffective
                        ? '(Gözlüklerini düzeltir) O kişinin ifadesinde bazı çelişkiler var. Zamanlama ve olayların sırası konusunda farklı anlatımlar mevcut. Belki de bakış açıları farklı, ya da hafıza yanıltıcı olabilir. Ama benim gözlemlerim net.'
                        : 'O kişinin ifadesi benimle ilgili değil. Bu konuda yorum yapmayacağım.'
                },
                'evidence': {
                    'type': isEffective ? 'contradiction' : 'locked',
                    'message': isEffective
                        ? '(Delili inceleyerek, gözlüklerini düzeltir) Bu delil... hmm... İlginç. Ama benim gözlemlerim farklı. Deliller ve ifadeler arasında tutarsızlıklar var gibi görünüyor. Belki de farklı bir açıklama olabilir, düşünmek gerek.'
                        : 'Bu delil hakkında yorum yapmak istemiyorum. Avukatımla konuşmak istiyorum.'
                }
            }
        },
        'panik': {
            'agresif': {
                'default': {
                    'type': isEffective ? 'contradiction' : 'locked',
                    'message': isEffective
                        ? '(Panikler, sesi titreyerek) Kimseyi aramadım! ...Yani evet, bazı aramalar oldu ama ben... Ben sadece ilgili kişilerle konuştum! O gece odamdan çıkmadım, yemin ederim! Sadece tuvalet için çıktım, o kadar! Başka bir şey yapmadım!'
                        : '(Korkmuş, sesi titreyerek) Bana böyle bağıramazsınız! Ben bir şey bilmiyorum! Avukatımı istiyorum!'
                },
                'statement': {
                    'type': isEffective ? 'contradiction' : 'locked',
                    'message': isEffective
                        ? '(Panikler, terler) O kişinin söyledikleri yanlış! Ben masumum! Evet, bazı aramalar oldu ama ben... Ben sadece ilgili kişilerle konuştum, o kadar! O gece odamdan çıkmadım, sadece tuvalet için çıktım! Başka bir şey yapmadım, yemin ederim!'
                        : '(Korkmuş) O kişinin söylediklerine inanmayın! Ben masumum! Avukatımı istiyorum!'
                },
                'evidence': {
                    'type': isEffective ? 'contradiction' : 'locked',
                    'message': isEffective
                        ? '(Panikler, nefesi kesilir) Bu delil benimle ilgili değil! Ben masumum! Evet, bazı aramalar oldu ama ben... Ben sadece ilgili kişilerle konuştum! O gece odamdan çıkmadım, sadece tuvalet için çıktım! Başka bir şey yapmadım!'
                        : '(Korkmuş) Bu delil benimle ilgili değil! Bana iftira atıyorlar! Avukatımı istiyorum!'
                }
            },
            'empatik': {
                'default': {
                    'type': 'locked',
                    'message': '(Sesi titreyerek, gözleri dolu) Bana acımanıza gerek yok... Ben bir şey bilmiyorum. O gece odamdan çıkmadım, sadece tuvalet için çıktım. Başka bir şey görmedim, duymadım. Lütfen bana inanın...'
                },
                'statement': {
                    'type': 'locked',
                    'message': '(Endişeli, gözleri dolu) O kişinin söylediklerine inanmayın lütfen... Ben masumum. Bir şey bilmiyorum. O gece odamdan çıkmadım, sadece tuvalet için çıktım. Başka bir şey görmedim.'
                },
                'evidence': {
                    'type': 'locked',
                    'message': '(Korkmuş, sesi titreyerek) Bu delil... bu delil benimle ilgili değil, eminim. Ben bir şey bilmiyorum. O gece odamdan çıkmadım, sadece tuvalet için çıktım. Lütfen bana inanın...'
                }
            },
            'mantiksal': {
                'default': {
                    'type': 'locked',
                    'message': '(Gergin, düşünceli) Bu konu hakkında yorum yapamam. Uzmanlık alanım değil. Bu konuda bilgim yok. O gece odamdan çıkmadım, sadece tuvalet için çıktım. Başka bir şey bilmiyorum.'
                },
                'statement': {
                    'type': 'locked',
                    'message': '(Gergin) O kişinin ifadesi benimle ilgili değil. Bu konu hakkında bir şey bilmiyorum, uzmanlık alanım değil. O gece odamdan çıkmadım, sadece tuvalet için çıktım.'
                },
                'evidence': {
                    'type': 'locked',
                    'message': '(Düşünceli, gergin) Bu delil hakkında yorum yapamam. Bu konu hakkında bir şey bilmiyorum, uzmanlık alanım değil. O gece odamdan çıkmadım, sadece tuvalet için çıktım.'
                }
            }
        }
    };

    // Get response based on personality and approach
    const personalityResponses = responses[personality] || responses['mantiksal'];
    if (!personalityResponses) {
        console.error('No responses found for personality:', personality);
        return {
            'type': 'locked',
            'message': 'Bu konuda konuşmak istemiyorum.'
        };
    }

    const approachResponses = personalityResponses[approach] || personalityResponses['mantiksal'];
    if (!approachResponses) {
        console.error('No responses found for approach:', approach, 'personality:', personality);
        return {
            'type': 'locked',
            'message': 'Bu konuda konuşmak istemiyorum.'
        };
    }

    // Kanıt seçildiyse evidence cevabını öncele, yoksa default'a düş
    const response = (evidenceType === 'evidence'
        ? (approachResponses['evidence'] || approachResponses['default'] || approachResponses['statement'])
        : (approachResponses[evidenceType] || approachResponses['default'] || approachResponses['statement'] || approachResponses['evidence'])) || {
        'type': 'locked',
        'message': 'Bu konuda konuşmak istemiyorum.'
    };

    if (!response || !response.type || !response.message) {
        console.error('Invalid response object:', response);
        return {
            'type': 'locked',
            'message': 'Bu konuda konuşmak istemiyorum.'
        };
    }

    return response;
}

function getSuspectCrossExaminationPersonaLine(suspect, key) {
    if (!suspect || !suspect.crossExaminationPersona) return null;
    const value = suspect.crossExaminationPersona[key];
    return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function getSuspectOutcomeNoteByType(suspect, responseType) {
    if (!suspect || !suspect.crossExaminationPersona || !suspect.crossExaminationPersona.outcomeNotes) {
        return null;
    }

    const notes = suspect.crossExaminationPersona.outcomeNotes;
    if (responseType && typeof notes[responseType] === 'string' && notes[responseType].trim()) {
        return notes[responseType].trim();
    }

    if (typeof notes.default === 'string' && notes.default.trim()) {
        return notes.default.trim();
    }

    return null;
}

// Check if cross-examination has been used (only once per suspect)
function isCrossExaminationUsed(suspectId) {
    if (!currentCase) return false;
    const key = `cross-examination-used-${currentCase}-${suspectId}`;
    return localStorage.getItem(key) === 'true';
}

// Mark cross-examination as used
function markCrossExaminationUsed(suspectId) {
    if (!currentCase) return;
    const key = `cross-examination-used-${currentCase}-${suspectId}`;
    localStorage.setItem(key, 'true');
    queueViewerProgressSync();
}

// Get effective approach for personality
function getEffectiveApproach(personality) {
    const effectiveApproaches = {
        'duygusal': 'empatik',
        'mantiksal': 'mantiksal',
        'panik': 'agresif'
    };
    return effectiveApproaches[personality] || 'mantiksal';
}

// Show cross examination modal
function showCrossExaminationModal(suspectId) {
    const modal = document.getElementById('cross-examination-modal-overlay');
    const modalBody = document.getElementById('cross-examination-modal-body');

    if (!modal || !modalBody || !caseData || !caseData.suspects) return;

    const suspect = caseData.suspects.find(s => s.id === suspectId);
    if (!suspect) return;

    const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
    const personality = getSuspectPersonality(suspect);

    // Check if cross-examination has been used (only once per suspect)
    const isUsed = isCrossExaminationUsed(suspectId);
    const effectiveApproach = getEffectiveApproach(personality);

    // Get available evidence sources (other suspects' statements, evidence items)
    let evidenceOptions = [];

    // Add other suspects' statements
    caseData.suspects.forEach(s => {
        if (s.id !== suspectId && s.statement) {
            const otherName = s.title ? `${s.title} ${s.firstName} ${s.lastName}` : `${s.firstName} ${s.lastName}`;
            evidenceOptions.push({
                type: 'statement',
                id: s.id,
                label: `${otherName}'ın İfadesi`,
                source: otherName
            });
        }
    });

    // Add key evidence items
    if (caseData.evidence) {
        caseData.evidence.forEach(ev => {
            if (ev.title) {
                evidenceOptions.push({
                    type: 'evidence',
                    id: ev.id,
                    label: ev.title,
                    source: ev.title
                });
            }
        });
    }

    // Neutral button styles (no color hints)
    const buttonStyle = isUsed
        ? 'padding: 1rem; border: 2px solid #999; border-radius: 8px; background: rgba(200, 200, 200, 0.1); color: #666; font-weight: 700; cursor: not-allowed; opacity: 0.5; pointer-events: none;'
        : 'padding: 1rem; border: 2px solid #8b8b8b; border-radius: 8px; background: rgba(240, 240, 240, 0.5); color: #2c2c2c; font-weight: 700; cursor: pointer; transition: all 0.3s ease;';

    // Introduction message
    const introMessage = isUsed
        ? `<div class="cross-examination-intro" style="background: #f5f5f5; padding: 1rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #999;">
            <p style="margin: 0; color: #666; font-size: 0.9rem;"><strong>âš ï¸ Bu şüpheli ile çapraz sorgu yapılmış.</strong> Her şüpheli ile sadece bir kez çapraz sorgu yapabilirsiniz.</p>
        </div>`
        : `<div class="cross-examination-intro" style="background: #e8f4f8; padding: 1rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #2196F3;">
            <p style="margin: 0; color: #1565C0; font-size: 0.9rem;"><strong>Ã¢â€žÂ¹Ã¯Â¸Â Ãƒâ€¡apraz Sorgu Nedir?</strong></p>
            <p style="margin: 0.5rem 0 0 0; color: #424242; font-size: 0.85rem; line-height: 1.5;">
                Şüpheliye bir kanıt sunarak sorgulama yapabilirsiniz. 
                <strong>Uygun sorgu seçimi ipucu verir, uygunsuz seçim şüpheliyi kilitler.</strong> 
                Her şüpheli ile sadece <strong>bir kez</strong> çapraz sorgu yapabilirsiniz, bu yüzden dikkatli seçin!
            </p>
        </div>`;

    let html = `
        <div class="cross-examination-header">
            <h3 class="cross-examination-title">ðŸ” Çapraz Sorgu: ${fullName}</h3>
            <p class="cross-examination-subtitle">Bu şüpheliye hangi kanıtı sunmak istiyorsunuz? Ardından sorgu seçiminizi yapın.</p>
        </div>
        
        ${introMessage}
        
        <div class="cross-examination-form-section">
            <label class="cross-examination-label">Kanıt Seçin:</label>
            <select id="cross-examination-evidence-select" name="cross-examination-evidence-select" class="cross-examination-select" ${isUsed ? 'disabled' : ''}>
                <option value="">-- Kanıt Seçin --</option>
                ${evidenceOptions.map(opt => `<option value="${opt.type}:${opt.id}" data-source="${opt.source}">${opt.label}</option>`).join('')}
            </select>
        </div>
        
        <div class="cross-examination-form-section">
            <label class="cross-examination-label">Sorgu Seçimi:</label>
            <div id="cross-examination-approaches" class="cross-examination-approaches-grid">
                <button data-cross-examination-approach="agresif" data-cross-examination-suspect-id="${suspectId}" class="btn-approach btn-agresif ${isUsed ? 'disabled' : ''}" ${isUsed ? 'disabled' : ''}>
                    ⚔️ Sorgu A
                </button>
                <button data-cross-examination-approach="empatik" data-cross-examination-suspect-id="${suspectId}" class="btn-approach btn-empatik ${isUsed ? 'disabled' : ''}" ${isUsed ? 'disabled' : ''}>
                    🤝 Sorgu B
                </button>
                <button data-cross-examination-approach="mantiksal" data-cross-examination-suspect-id="${suspectId}" class="btn-approach btn-mantiksal ${isUsed ? 'disabled' : ''}" ${isUsed ? 'disabled' : ''}>
                    🧩 Sorgu C
                </button>
            </div>
        </div>
        
        <div id="cross-examination-result" class="cross-examination-result-container" style="display: none;">
            <!-- Sonuç buraya eklenecek -->
        </div>
    `;

    // Close other modals first
    const otherModal = document.getElementById('modal-overlay');
    if (otherModal && otherModal.style.display !== 'none') {
        otherModal.style.display = 'none';
    }

    modalBody.innerHTML = html;
    modal.style.display = 'flex';
    modal.style.zIndex = '2001'; // Ensure it's above other modals

    // Store current suspect ID and effective approach
    modal.dataset.suspectId = suspectId;
    modal.dataset.effectiveApproach = effectiveApproach;


    // Enable buttons if not used - but initially disable approach buttons until evidence is selected
    if (!isUsed) {
        // Disable approach buttons initially - will be enabled when evidence is selected
        disableCrossExaminationButtons();

        // Enable buttons when evidence is selected
        const evidenceSelect = document.getElementById('cross-examination-evidence-select');
        if (evidenceSelect) {
            evidenceSelect.addEventListener('change', function () {
                if (this.value) {
                    enableCrossExaminationButtons();
                } else {
                    disableCrossExaminationButtons();
                    // Hide result if no evidence selected
                    const resultDiv = document.getElementById('cross-examination-result');
                    if (resultDiv) {
                        resultDiv.style.display = 'none';
                    }
                }
            });
        }
    }
}

// Select cross examination approach
function selectCrossExaminationApproach(approach, suspectId) {
    const evidenceSelect = document.getElementById('cross-examination-evidence-select');
    const resultDiv = document.getElementById('cross-examination-result');
    const modal = document.getElementById('cross-examination-modal-overlay');

    if (!evidenceSelect || !resultDiv) return;

    // Check if already used
    if (isCrossExaminationUsed(suspectId)) {
        return;
    }

    const selectedEvidence = evidenceSelect.value;
    if (!selectedEvidence) {
        showModal('Uyarı', 'Lütfen önce bir kanıt seçin.');
        return;
    }

    const [evidenceType, evidenceId] = selectedEvidence.split(':');
    const suspect = caseData.suspects.find(s => s.id === suspectId);
    if (!suspect) return;

    const personality = getSuspectPersonality(suspect);
    const effectiveApproach = modal ? modal.dataset.effectiveApproach : getEffectiveApproach(personality);
    const isApproachEffective = approach === effectiveApproach;

    // Check if evidence is related to this suspect (only for evidence type, not statements)
    let response;
    let isRelatedEvidence = true;
    if (evidenceType === 'evidence') {
        loadEvidenceConnections();
        const manualEvidenceMappingEnabled = !!document.getElementById('evidence-connections-list');
        const connection = evidenceConnections.find(c => c.evidenceId === evidenceId && c.suspectId === suspectId);
        const shouldEnforceManualMapping = manualEvidenceMappingEnabled && evidenceConnections.length > 0;

        if (shouldEnforceManualMapping && !connection) {
            isRelatedEvidence = false;
            // Evidence is not related to this suspect - they should question it
            const irrelevantMessages = {
                'duygusal': 'Bunun benimle ne alakası var memur bey? Bu konudan bana çıkacak bir şey yok.',
                'mantiksal': 'Komiser, bunun benimle ne alakası var memur bey? Delili doğru kişiye yöneltmeniz gerekir.',
                'panik': 'Bu delil benimle ilgili değil memur bey... gerçekten bilmiyorum bunu!'
            };

            const customWrongEvidence = getSuspectCrossExaminationPersonaLine(suspect, 'wrongEvidence');

            response = {
                type: 'irrelevant',
                message: customWrongEvidence || irrelevantMessages[personality] || irrelevantMessages['mantiksal']
            };
        } else if (!isApproachEffective) {
            const styleMessages = {
                'duygusal': 'Bu ifade ediş şeklinizi beğenmedim, kusura bakmayın. Daha fazla cevap vermeden önce avukatımı bekleyeceğim.',
                'mantiksal': 'İfade ediş tarzınızı uygun bulmadım memur bey. Bu tonda devam edersek daha fazla cevap vermeden önce avukatımı bekleyeceğim.',
                'panik': 'Böyle konuşunca kilitleniyorum... Kusura bakmayın, daha fazla cevap vermeden önce avukatımı bekleyeceğim.'
            };

            const customWrongApproach = getSuspectCrossExaminationPersonaLine(suspect, 'wrongApproach');

            response = {
                type: 'locked',
                message: customWrongApproach || styleMessages[personality] || styleMessages['mantiksal']
            };
        } else {
            // Evidence is related - get normal response
            response = getCrossExaminationResponse(suspect, approach, evidenceType, evidenceId, effectiveApproach);
        }
    } else {
        if (!isApproachEffective) {
            const styleMessages = {
                'duygusal': 'Bu ifade ediş şeklinizi beğenmedim, kusura bakmayın. Daha fazla cevap vermeden önce avukatımı bekleyeceğim.',
                'mantiksal': 'İfade ediş tarzınızı uygun bulmadım memur bey. Bu tonda devam edersek daha fazla cevap vermeden önce avukatımı bekleyeceğim.',
                'panik': 'Böyle konuşunca kilitleniyorum... Kusura bakmayın, daha fazla cevap vermeden önce avukatımı bekleyeceğim.'
            };

            const customWrongApproach = getSuspectCrossExaminationPersonaLine(suspect, 'wrongApproach');

            response = {
                type: 'locked',
                message: customWrongApproach || styleMessages[personality] || styleMessages['mantiksal']
            };
        } else {
            // For statements with effective approach, get normal response
            response = getCrossExaminationResponse(suspect, approach, evidenceType, evidenceId, effectiveApproach);
        }
    }

    // Mark as used (only once per suspect)
    markCrossExaminationUsed(suspectId);

    // Display result
    displayCrossExaminationResult(resultDiv, response, suspect, suspectId, approach, effectiveApproach, evidenceType, evidenceId, isApproachEffective, isRelatedEvidence);
}

function buildCrossExaminationOutcomeNote(response, suspect, evidenceType, evidenceId, isApproachEffective, isRelatedEvidence) {
    if (!response || !isApproachEffective || !isRelatedEvidence) {
        return '';
    }

    const customOutcomeNote = getSuspectOutcomeNoteByType(suspect, response.type);
    if (customOutcomeNote) {
        return customOutcomeNote;
    }

    const informativeTypes = ['contradiction', 'hint', 'weak_hint', 'lie'];
    if (!informativeTypes.includes(response.type)) {
        return '';
    }

    if (response.type === 'contradiction' || response.type === 'lie') {
        return `${suspect.firstName} anlatımında küçük ama kritik bir boşluk bıraktı. Bu tek başına fail göstermiyor ama zaman ve temas zincirinde bu hattı daha şüpheli hale getiriyor.`;
    }

    if (evidenceType === 'statement') {
        return `${suspect.firstName} bu soruda doğrudan çökmedi ama verdiği çerçeve, bazı şüpheli hatlarını zayıflatıp odağı daraltmaya yardımcı oluyor.`;
    }

    return `${suspect.firstName}'in cevabı kesin sonuç vermiyor; yine de bu delille birlikte bakıldığında olay akışında eleme yapmayı kolaylaştıran bir yön gösteriyor.`;
}

// Display cross examination result (helper function)
function displayCrossExaminationResult(resultDiv, response, suspect, suspectId, approach, effectiveApproach, evidenceType, evidenceId, isApproachEffective, isRelatedEvidence) {
    if (!response || !response.message) {
        console.error('Invalid response object:', response);
        return;
    }

    const outcomeNote = buildCrossExaminationOutcomeNote(response, suspect, evidenceType, evidenceId, isApproachEffective, isRelatedEvidence);

    // All responses use professional styling
    const resultHtml = `
        <div class="cross-examination-response">
            <div class="cross-examination-response-icon">ðŸ’¬</div>
            <div class="cross-examination-response-content">
                <p class="cross-examination-response-text">"${response.message}"</p>
                ${outcomeNote ? `<p class="cross-examination-response-note" style="margin-top: 0.6rem; font-size: 0.9rem; color: #444;">${outcomeNote}</p>` : ''}
            </div>
        </div>
        <p style="margin: 1rem 0 0 0; padding: 0.75rem; background: #f5f5f5; border-radius: 4px; color: #666; font-size: 0.8rem; text-align: center;">
            <strong>Bu şüpheli ile çapraz sorgu tamamlandı.</strong> Her şüpheli ile sadece bir kez çapraz sorgu yapabilirsiniz.
        </p>
    `;

    resultDiv.innerHTML = resultHtml;
    resultDiv.style.display = 'block';

    // Save the additional info to localStorage
    if (suspectId) {
        const savedInfo = outcomeNote ? `${response.message} ${outcomeNote}` : response.message;
        saveSuspectAdditionalInfo(suspectId, savedInfo);
    }

    // Disable all buttons and select after use
    disableCrossExaminationButtons();
    const evidenceSelect = document.getElementById('cross-examination-evidence-select');
    if (evidenceSelect) {
        evidenceSelect.disabled = true;
    }

    // Update suspect detail if it's currently open
    if (suspect) {
        setTimeout(() => {
            const suspectDetail = document.getElementById('suspect-detail');
            if (suspectDetail && suspectDetail.style.display !== 'none') {
                showSuspectDetail(suspect);
            }
        }, 500);
    }
}

// Lock cross-examination for a suspect
function lockCrossExamination(suspectId) {
    if (!currentCase) return;
    const key = `cross-examination-locked-${currentCase}-${suspectId}`;
    localStorage.setItem(key, 'true');
    queueViewerProgressSync();
}

// Unlock cross-examination for a suspect
function unlockCrossExamination(suspectId) {
    if (!currentCase) return;
    const key = `cross-examination-locked-${currentCase}-${suspectId}`;
    localStorage.removeItem(key);
    queueViewerProgressSync();
}

// Check if cross-examination is locked for a suspect
function isCrossExaminationLocked(suspectId) {
    if (!currentCase) return false;
    const key = `cross-examination-locked-${currentCase}-${suspectId}`;
    return localStorage.getItem(key) === 'true';
}

// Disable cross-examination approach buttons
function disableCrossExaminationButtons() {
    const approachButtons = document.querySelectorAll('[data-cross-examination-approach]');
    approachButtons.forEach(btn => {
        btn.style.opacity = '0.5';
        btn.style.cursor = 'not-allowed';
        btn.style.pointerEvents = 'none';
        btn.disabled = true;
    });

    // Check if locked or just no evidence selected
    const isLocked = document.querySelector('#cross-examination-modal-overlay[data-locked="true"]');
    const evidenceSelect = document.getElementById('cross-examination-evidence-select');
    const selectedEvidence = evidenceSelect ? evidenceSelect.value : '';

    // Show lock message only if locked, not if just no evidence selected
    const approachesDiv = document.getElementById('cross-examination-approaches');
    if (approachesDiv && isLocked) {
        let lockMessage = document.getElementById('cross-examination-lock-message');
        if (!lockMessage) {
            lockMessage = document.createElement('div');
            lockMessage.id = 'cross-examination-lock-message';
            lockMessage.className = 'cross-examination-lock-message';
            approachesDiv.parentNode.appendChild(lockMessage);
        }
    } else if (approachesDiv && !selectedEvidence) {
        // Show message to select evidence first
        let infoMessage = document.getElementById('cross-examination-info-message');
        if (!infoMessage) {
            infoMessage = document.createElement('div');
            infoMessage.id = 'cross-examination-info-message';
            infoMessage.className = 'cross-examination-info-message';
            infoMessage.textContent = 'Lütfen önce bir kanıt seçin.';
            approachesDiv.parentNode.appendChild(infoMessage);
        }
    }
}

// Enable cross-examination approach buttons
function enableCrossExaminationButtons() {
    const approachButtons = document.querySelectorAll('[data-cross-examination-approach]');
    approachButtons.forEach(btn => {
        btn.style.opacity = '1';
        btn.style.cursor = 'pointer';
        btn.style.pointerEvents = 'auto';
        btn.disabled = false;
    });

    // Remove lock message if exists
    const lockMessage = document.getElementById('cross-examination-lock-message');
    if (lockMessage) {
        lockMessage.remove();
    }

    // Remove info message if exists
    const infoMessage = document.getElementById('cross-examination-info-message');
    if (infoMessage) {
        infoMessage.remove();
    }
}

// Close cross examination modal
function closeCrossExaminationModal() {
    const modal = document.getElementById('cross-examination-modal-overlay');
    if (modal) {
        modal.style.display = 'none';
        // Reset button states when closing (but don't unlock if it was locked)
        const lockMessage = document.getElementById('cross-examination-lock-message');
        if (lockMessage) {
            lockMessage.remove();
        }
    }
}

// Show other suspects modal (why they're not the killer)
function showOtherSuspectsModal() {
    const nonKillerMap = caseData?.nonKillers || caseData?.solution?.nonKillers || null;
    if (!caseData || !caseData.suspects || !nonKillerMap) {
        showModal('Hata', 'Vaka verisi eksik. Lütfen sayfayı yenileyin.');
        return;
    }

    // Get correct killer ID(s)
    const correctKillers = caseData.correctKiller.split(',').map(k => k.trim());

    // Filter out the killer(s) from suspects list
    const otherSuspects = caseData.suspects.filter(s => !correctKillers.includes(s.id));

    const parseReasonSections = (reasonText) => {
        const text = String(reasonText || '').trim();
        const extract = (label, stopLabels) => {
            const pattern = new RegExp(`${label}\\s*([^]+?)(?=${stopLabels.join('|')}|$)`, 'i');
            const match = text.match(pattern);
            return match ? match[1].trim() : '';
        };

        const elimination = extract('Eleme noktasi:|Eleme noktası:', ['Neden masum\\?', 'Kritik delil:', 'Kritik delil']);
        const innocence = extract('Neden masum\\?', ['Kritik delil:', 'Kritik delil']);
        const critical = extract('Kritik delil:|Kritik delil', ['Neden masum\\?']);

        if (elimination || innocence || critical) {
            return {
                elimination,
                innocence,
                critical,
                fallback: ''
            };
        }

        return {
            elimination: '',
            innocence: '',
            critical: '',
            fallback: text
        };
    };

    let html = `
        <div style="text-align: center; margin-bottom: 2rem;">
            <h2 style="color: #2c2c2c; margin: 0; font-weight: 900; font-size: 1.8rem;">Diğer Şüpheliler</h2>
            <p style="color: #666; margin-top: 0.5rem; font-size: 1rem;">Neden katil olamadıklarını inceleyin</p>
        </div>
        
        <div style="display: grid; gap: 1.5rem; max-height: 70vh; overflow-y: auto; padding-right: 0.5rem;">
    `;

    otherSuspects.forEach(suspect => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const reason = nonKillerMap[suspect.id] || nonKillerMap[suspect.id.replace('-', '-')] || "Bu şüphelinin neden katil olamadığı hakkında bilgi bulunmamaktadır.";
        const sections = parseReasonSections(reason);

        const renderSection = (title, body, accentColor) => {
            if (!body) return '';
            return `
                <div style="background: #fff; border-left: 4px solid ${accentColor}; border-radius: 8px; padding: 0.85rem 1rem; margin-top: 0.65rem;">
                    <div style="font-size: 0.85rem; font-weight: 700; letter-spacing: 0.3px; color: ${accentColor}; text-transform: uppercase; margin-bottom: 0.35rem;">${title}</div>
                    <div style="color: #343a40; line-height: 1.65; font-size: 0.98rem;">${body}</div>
                </div>
            `;
        };

        const sectionHtml = sections.fallback
            ? `<p style="color: #495057; line-height: 1.8; margin: 0; font-size: 1.02rem;">${sections.fallback}</p>`
            : `
                ${renderSection('Eleme Noktasi', sections.elimination, '#6c757d')}
                ${renderSection('Masumiyet Gerekcesi', sections.innocence, '#2b8a3e')}
                ${renderSection('Kritik Delil', sections.critical, '#0052a3')}
            `;

        html += `
            <div style="background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%); border: 2px solid #8b8b8b; border-radius: 10px; padding: 1.2rem; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                <h4 style="color: #2c2c2c; font-weight: 700; margin-bottom: 1rem; font-size: 1.2rem; display: flex; align-items: center; gap: 0.5rem;">
                    ${fullName}
                </h4>
                ${sectionHtml}
            </div>
        `;
    });

    html += `
        </div>
        
        <div style="text-align: center; margin-top: 2rem; padding-top: 2rem; border-top: 2px solid #ddd;">
            <button data-action="close-modal" class="btn-primary" style="padding: 1rem 2rem; font-size: 1rem; font-weight: 600; background: linear-gradient(135deg, #8b0000 0%, #a00000 100%); color: white; border: none; border-radius: 8px; cursor: pointer; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.3);">Kapat</button>
        </div>
    `;

    showModal('Diğer Şüpheliler', html);
}

// Show epilog modal (what happened after the case)
function showEpilogModal() {
    if (!caseData || !caseData.epilog) {
        showModal('Hata', 'Epilog verisi bulunamadı. Lütfen sayfayı yenileyin.');
        return;
    }

    let html = `
        <div style="text-align: center; margin-bottom: 2rem;">
            <h2 style="color: #2c2c2c; margin: 0; font-weight: 900; font-size: 1.8rem;">Vaka Sonrası (Epilog)</h2>
            <p style="color: #666; margin-top: 0.5rem; font-size: 1rem;">Herkese ne oldu?</p>
        </div>
        
        <div style="display: grid; gap: 1.5rem; max-height: 70vh; overflow-y: auto; padding-right: 0.5rem;">
    `;

    // Show epilog for all suspects
    caseData.suspects.forEach(suspect => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const epilog = caseData.epilog[suspect.id] || caseData.epilog[suspect.id.replace('-', '-')] || "Bu kişinin vaka sonrası durumu hakkında bilgi bulunmamaktadır.";

        // Check if this is the killer
        const correctKillers = caseData.correctKiller.split(',').map(k => k.trim());
        const isKiller = correctKillers.includes(suspect.id);

        html += `
            <div style="background: ${isKiller ? 'linear-gradient(135deg, #fff5f5 0%, #ffe5e5 100%)' : 'linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%)'}; border: 2px solid ${isKiller ? '#dc3545' : '#8b8b8b'}; border-radius: 10px; padding: 1.5rem; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                <h4 style="color: ${isKiller ? '#721c24' : '#2c2c2c'}; font-weight: 700; margin-bottom: 1rem; font-size: 1.2rem; display: flex; align-items: center; gap: 0.5rem;">
                    <span style="display: inline-flex; align-items: center; justify-content: center; min-width: 4.5rem; padding: 0.15rem 0.5rem; border-radius: 999px; background: ${isKiller ? '#dc3545' : '#6c757d'}; color: white; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em;">${isKiller ? 'Fail' : 'Durum'}</span> ${fullName}
                </h4>
                <p style="color: ${isKiller ? '#721c24' : '#495057'}; line-height: 1.8; margin: 0; font-size: 1.05rem; font-style: italic; font-family: 'Georgia', serif;">
                    ${epilog}
                </p>
            </div>
        `;
    });

    html += `
        </div>
        
        <div style="text-align: center; margin-top: 2rem; padding-top: 2rem; border-top: 2px solid #ddd;">
            <button data-action="close-modal" class="btn-primary" style="padding: 1rem 2rem; font-size: 1rem; font-weight: 600; background: linear-gradient(135deg, #8b0000 0%, #a00000 100%); color: white; border: none; border-radius: 8px; cursor: pointer; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.3);">Kapat</button>
        </div>
    `;

    showModal('Vaka Sonrası (Epilog)', html);
}

// Make functions globally accessible
window.showCrossExaminationModal = showCrossExaminationModal;
window.closeCrossExaminationModal = closeCrossExaminationModal;
window.selectCrossExaminationApproach = selectCrossExaminationApproach;
window.showOtherSuspectsModal = showOtherSuspectsModal;
window.showEpilogModal = showEpilogModal;

// Populate evidence
function populateEvidence() {
    const evidenceGrid = document.getElementById('evidence-grid');
    if (!evidenceGrid) return;

    const progressState = getInvestigationProgressState();

    renderSectionIntelSummary('evidence-section-summary', [
        {
            label: 'Açılan Delil',
            value: `${progressState.evidence}/${caseData.evidence.length} delil`,
            text: 'Tüm delil kartları listelenir. Açılan kartların detayları hemen incelenebilir.'
        },
        {
            label: 'Toplam Delil',
            value: `${caseData.evidence.length} kart`,
            text: 'Liste saklanmaz; tüm delilleri baştan görebilirsiniz.'
        },
        {
            label: 'Kullanım',
            value: 'Kartı aç',
            text: 'Kilidi açılmış delillerin detayına doğrudan girebilir, not alabilir ve panoya bağlayabilirsiniz.'
        }
    ]);

    evidenceGrid.innerHTML = '';

    // Check if evidence lock is disabled
    const evidenceLockEnabled = localStorage.getItem('evidenceLockEnabled');
    const isEvidenceLockDisabled = evidenceLockEnabled === 'false';

    caseData.evidence.forEach((evidence) => {
        // If lock is disabled, automatically unlock all evidence
        if (isEvidenceLockDisabled) {
            unlockedEvidence[evidence.id] = true;
        }

        const isUnlocked = unlockedEvidence[evidence.id] || false;
        const evidenceCard = document.createElement('div');
        evidenceCard.className = `evidence-card ${isUnlocked ? 'unlocked' : 'locked'}`;
        evidenceCard.setAttribute('data-evidence-id', evidence.id);

        if (isUnlocked) {
            // Unlocked evidence - show details and allow click
            const imagePath = getEvidenceImagePath(evidence);
            const imageHTML = imagePath ? `
                <div class="evidence-image-container">
                    <img src="${imagePath}" alt="${evidence.title}" class="evidence-image" onerror="this.style.display='none';">
                </div>
            ` : '';

            // Truncate description for card view (max 120 characters)
            const maxDescriptionLength = 220;
            const fullDescription = evidence.description || '';
            const truncatedDescription = fullDescription.length > maxDescriptionLength
                ? fullDescription.substring(0, maxDescriptionLength).trim() + '...'
                : fullDescription;

            evidenceCard.innerHTML = `
                ${imageHTML}
                <div class="evidence-card__body">
                    <div class="evidence-card__header-row">
                        <h4>${evidence.title}</h4>
                        <span class="evidence-card__status evidence-card__status--open">Açık</span>
                    </div>
                <p class="evidence-description-preview">${truncatedDescription}</p>
                ${fullDescription.length > maxDescriptionLength ? '<p class="evidence-read-more">Detay için tıklayın -></p>' : ''}
                <div class="evidence-type">${evidence.type.toUpperCase()}</div>
                </div>
            `;
        } else {
            // Locked evidence - show puzzle button only if lock is enabled
            if (!isEvidenceLockDisabled) {
                evidenceCard.classList.add('locked');
                evidenceCard.innerHTML = `
                    <div class="evidence-locked-overlay">
                        <div class="evidence-locked-icon">🔒</div>
                        <h4>${evidence.title}</h4>
                        <p style="color: #666; font-size: 0.9rem; margin: 0.5rem 0;">Bu delili görmek için bulmacayı çöz</p>
                        <button class="btn-primary" style="margin-top: 1rem; padding: 0.75rem 1.5rem; font-size: 0.9rem; background: #8b0000; border: none; border-radius: 5px; color: white; cursor: pointer; font-weight: 600;">
                            🧩 Delili Aç
                        </button>
                    </div>
                `;
            } else {
                // Lock is disabled but evidence is still locked - this shouldn't happen, but handle it
                unlockedEvidence[evidence.id] = true;
                const imagePath = getEvidenceImagePath(evidence);
                const imageHTML = imagePath ? `
                    <div class="evidence-image-container">
                        <img src="${imagePath}" alt="${evidence.title}" class="evidence-image" onerror="this.style.display='none';">
                    </div>
                ` : '';

                // Truncate description for card view (max 120 characters)
                const maxDescriptionLength = 220;
                const fullDescription = evidence.description || '';
                const truncatedDescription = fullDescription.length > maxDescriptionLength
                    ? fullDescription.substring(0, maxDescriptionLength).trim() + '...'
                    : fullDescription;

                evidenceCard.innerHTML = `
                    ${imageHTML}
                    <div class="evidence-card__body">
                    <div class="evidence-card__header-row">
                        <h4>${evidence.title}</h4>
                        <span class="evidence-card__status evidence-card__status--open">Açık</span>
                    </div>
                    <p class="evidence-description-preview">${truncatedDescription}</p>
                    ${fullDescription.length > maxDescriptionLength ? '<p class="evidence-read-more">Detay için tıklayın -></p>' : ''}
                    <div class="evidence-type">${evidence.type.toUpperCase()}</div>
                    </div>
                `;
            }
        }

        evidenceGrid.appendChild(evidenceCard);
    });

    // Save unlocked evidence state if lock is disabled
    if (isEvidenceLockDisabled) {
        localStorage.setItem(`unlockedEvidence_${currentCase}`, JSON.stringify(unlockedEvidence));
    }
}

// Show evidence detail
function showEvidenceDetail(evidence) {
    const imagePath = getEvidenceImagePath(evidence);
    const imageHTML = imagePath ? `
        <div style="margin-bottom: 1.5rem; text-align: center;">
            <img src="${imagePath}" alt="${evidence.title}" style="max-width: 100%; max-height: 400px; border-radius: 8px; box-shadow: 0 4px 15px rgba(0,0,0,0.3);" onerror="this.style.display='none';">
        </div>
    ` : '';

    // Escape quotes for onclick handler
    const safeTitle = evidence.title.replace(/'/g, "\\'").replace(/"/g, '&quot;');
    const safeDescription = evidence.description.replace(/'/g, "\\'").replace(/"/g, '&quot;').substring(0, 200);

    let html = `
        <h3 style="color: #8b0000; font-weight: 900; margin-bottom: 1.5rem; font-size: 1.8rem; border-bottom: 3px solid #8b0000; padding-bottom: 0.5rem;">${evidence.title}</h3>
        ${imageHTML}
        <p style="color: #1a1a1a; font-weight: 500; margin: 0.8rem 0;"><strong style="color: #8b0000; font-weight: 700;">Tip:</strong> ${evidence.type}</p>
        <p style="color: #1a1a1a; font-weight: 500; margin: 0.8rem 0; line-height: 1.7;"><strong style="color: #8b0000; font-weight: 700;">Açıklama:</strong> ${evidence.description}</p>
        <button class="add-to-notes-btn" onclick="addToNotes('evidence', '${evidence.id}', '${safeTitle}', '${safeDescription}...'); closeModal();" style="margin-top: 1rem;">
            📌 Deftere Ekle
        </button>
    `;

    showModal('Delil Detayı', html);
}

// Populate reports
function populateReports() {
    const reportsList = document.getElementById('reports-list');
    if (!reportsList) return;

    reportsList.innerHTML = '';

    caseData.reports.forEach(report => {
        // Check if report is locked based on report type
        // Map report types to Adli Tıp report types
        let reportTypeKey = null;
        if (report.type === 'autopsy') {
            reportTypeKey = 'autopsy';
        } else if (report.type === 'physical') {
            reportTypeKey = 'lab'; // Physical evidence reports require lab analysis
        } else if (report.type === 'digital') {
            reportTypeKey = 'digital';
        }

        const isLocked = reportTypeKey && !unlockedReports[reportTypeKey];

        const reportCard = document.createElement('div');
        reportCard.className = `report-card ${report.warning ? 'warning' : ''} ${isLocked ? 'locked' : ''}`;

        if (isLocked) {
            reportCard.onclick = () => {
                showModal('Kilitli ðŸ”’', 'Bu raporu görmek için Adli Tıp\'tan ilgili raporu talep etmelisiniz.');
                setTimeout(() => switchTab('adli-tip'), 2000);
            };
            reportCard.innerHTML = `
                <h3>${report.title} ðŸ”’</h3>
                <p><strong>Tarih:</strong> ${report.date}</p>
                <p style="color: #8b0000; font-weight: 600; margin-top: 1rem;">Bu rapor kilitli. Adli Tıp'tan talep edin.</p>
            `;
        } else {
            reportCard.onclick = () => showReportDetail(report);
            reportCard.innerHTML = `
                <h3>${report.title}</h3>
                <p><strong>Tarih:</strong> ${report.date}</p>
                ${report.warning ? '<p class="warning-icon">âš ï¸</p>' : ''}
            `;
        }

        reportsList.appendChild(reportCard);
    });
}

// Show report detail
function showReportDetail(report) {
    // Check if report is unlocked based on report type
    let reportTypeKey = null;
    if (report.type === 'autopsy') {
        reportTypeKey = 'autopsy';
    } else if (report.type === 'physical') {
        reportTypeKey = 'lab'; // Physical evidence reports require lab analysis
    } else if (report.type === 'digital') {
        reportTypeKey = 'digital';
    }

    if (reportTypeKey && !unlockedReports[reportTypeKey]) {
        showModal('Kilitli ðŸ”’', 'Bu raporu görmek için Adli Tıp\'tan ilgili raporu talep etmelisiniz.');
        setTimeout(() => switchTab('adli-tip'), 2000);
        return;
    }

    let html = generateReportHTML(report);

    // Add "Add to Notes" button
    const safeTitle = report.title.replace(/'/g, "\\'").replace(/"/g, '&quot;');
    const reportId = report.id || report.title.replace(/\s+/g, '-').toLowerCase();
    html += `<button class="add-to-notes-btn" onclick="addToNotes('report', '${reportId}', '${safeTitle}', '${safeTitle} raporu'); closeModal();" style="margin-top: 1.5rem;">
        ðŸ“Œ Deftere Ekle
    </button>`;

    // Extract clean title for modal (remove newlines and extra info)
    let modalTitle = report.title || 'Rapor';
    if (modalTitle.includes('\n')) {
        const titleLines = modalTitle.split('\n').filter(line => line.trim());
        modalTitle = titleLines[0] || modalTitle;
    }
    // Remove emoji and clean up
    modalTitle = modalTitle.replace(/ðŸ¥|ðŸ”¬|ðŸ§ª|ðŸ”|ðŸ’»/g, '').trim();

    showModal(modalTitle, html);
}

// Generate report HTML
function generateReportHTML(report) {
    let html = '';

    // Parse report title to extract header information
    let reportHeader = '';
    if (report.title) {
        const titleLines = report.title.split('\n').filter(line => line.trim());
        let mainTitle = titleLines[0] || report.title;
        // Remove emoji from main title for cleaner display
        mainTitle = mainTitle.replace(/ðŸ¥|ðŸ”¬|ðŸ§ª|ðŸ”|ðŸ’»/g, '').trim();

        // Extract case number, date, and victim from title lines or report object
        let caseNumber = report.caseNumber || '';
        let date = report.date || '';
        let victim = report.victim || '';

        // Try to extract from title lines if not in report object
        titleLines.forEach(line => {
            if (line.includes('Vaka No:') && !caseNumber) {
                caseNumber = line.replace('Vaka No:', '').trim();
            }
            if (line.includes('Tarih:') && !date) {
                date = line.replace('Tarih:', '').trim();
            }
            if (line.includes('Maktul:') && !victim) {
                victim = line.replace('Maktul:', '').trim();
            }
        });

        // Determine icon based on report type
        let reportIcon = 'ðŸ¥';
        if (report.type === 'laboratory' || report.type === 'lab') {
            reportIcon = 'ðŸ”¬';
        } else if (report.type === 'toxicology') {
            reportIcon = 'ðŸ§ª';
        } else if (report.type === 'digital') {
            reportIcon = 'ðŸ’»';
        } else if (report.type === 'external') {
            reportIcon = 'Ã°Å¸â€œâ€ž';
        }

        // Create beautiful header
        reportHeader = `
            <div style="background: linear-gradient(135deg, #8b0000 0%, #a00000 100%); color: #ffffff; padding: 2rem; border-radius: 12px; margin-bottom: 2rem; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.3);">
                <div style="display: flex; align-items: center; gap: 1rem; margin-bottom: 1.5rem;">
                    <span style="font-size: 2.5rem;">${reportIcon}</span>
                    <h2 style="margin: 0; font-size: 1.8rem; font-weight: 900; color: #ffffff; text-shadow: 2px 2px 4px rgba(0,0,0,0.3);">${mainTitle}</h2>
                </div>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-top: 1.5rem; padding-top: 1.5rem; border-top: 2px solid rgba(255,255,255,0.3);">
                    ${caseNumber ? `<div>
                        <div style="font-size: 0.85rem; opacity: 0.9; margin-bottom: 0.3rem; font-weight: 600; letter-spacing: 0.5px;">VAKA NO</div>
                        <div style="font-size: 1.1rem; font-weight: 700; color: #ffffff;">${caseNumber}</div>
                    </div>` : ''}
                    ${date ? `<div>
                        <div style="font-size: 0.85rem; opacity: 0.9; margin-bottom: 0.3rem; font-weight: 600; letter-spacing: 0.5px;">TARİH</div>
                        <div style="font-size: 1.1rem; font-weight: 700; color: #ffffff;">${date}</div>
                    </div>` : ''}
                    ${victim ? `<div>
                        <div style="font-size: 0.85rem; opacity: 0.9; margin-bottom: 0.3rem; font-weight: 600; letter-spacing: 0.5px;">MAKTUL</div>
                        <div style="font-size: 1.1rem; font-weight: 700; color: #ffffff;">${victim}</div>
                    </div>` : ''}
                </div>
            </div>
        `;
    }

    if (report.type === 'autopsy') {
        html = reportHeader + `
            <div style="background: #ffffff; padding: 2rem; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); margin-bottom: 1.5rem;">
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 1.5rem; margin-bottom: 2rem;">
                    <div style="background: #f8f9fa; padding: 1.5rem; border-radius: 8px; border-left: 4px solid #8b0000;">
                        <div style="font-size: 0.9rem; color: #666; margin-bottom: 0.5rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Maktul</div>
                        <div style="font-size: 1.2rem; color: #1a1a1a; font-weight: 700;">${report.victim || 'Bilinmiyor'}</div>
                    </div>
                    <div style="background: #f8f9fa; padding: 1.5rem; border-radius: 8px; border-left: 4px solid #8b0000;">
                        <div style="font-size: 0.9rem; color: #666; margin-bottom: 0.5rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Ölüm Nedeni</div>
                        <div style="font-size: 1.2rem; color: #8b0000; font-weight: 700;">${report.causeOfDeath || 'Belirlenemedi'}</div>
                    </div>
                    <div style="background: #f8f9fa; padding: 1.5rem; border-radius: 8px; border-left: 4px solid #8b0000;">
                        <div style="font-size: 0.9rem; color: #666; margin-bottom: 0.5rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Tahmini Ölüm Zamanı</div>
                        <div style="font-size: 1.2rem; color: #1a1a1a; font-weight: 700;">${report.timeOfDeath || 'Belirlenemedi'}</div>
                    </div>
                </div>
                
                <div style="background: #f8f9fa; padding: 2rem; border-radius: 10px; margin-bottom: 1.5rem; border: 2px solid #e0e0e0;">
                    <h3 style="color: #8b0000; font-weight: 800; font-size: 1.3rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
                        <span>ðŸ“‹</span> Detaylı Bulgular
                    </h3>
                    <div style="color: #1a1a1a; font-weight: 500; line-height: 1.9; font-size: 1rem; white-space: pre-wrap; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;">${report.details || 'Detay bulunmamaktadır.'}</div>
                </div>
                
                <div class="key-finding" style="background: linear-gradient(135deg, #fff5f5 0%, #ffe8e8 100%); padding: 2rem; border-left: 5px solid #8b0000; margin: 1.5rem 0; border-radius: 10px; box-shadow: 0 2px 8px rgba(139, 0, 0, 0.15);">
                    <h3 style="color: #8b0000; font-weight: 900; font-size: 1.4rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
                        <span>ðŸ”‘</span> ANAHTAR BULGU
                    </h3>
                    <p style="color: #1a1a1a; font-weight: 500; margin: 0; line-height: 1.9; font-size: 1.05rem; white-space: pre-wrap; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;">${report.keyFinding || 'Anahtar bulgu bulunmamaktadır.'}</p>
                </div>
                
                <div class="key-finding" style="background: linear-gradient(135deg, #f0f8ff 0%, #e6f3ff 100%); padding: 2rem; border-left: 5px solid #0066cc; margin: 1.5rem 0; border-radius: 10px; box-shadow: 0 2px 8px rgba(0, 102, 204, 0.15);">
                    <h3 style="color: #0066cc; font-weight: 900; font-size: 1.4rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
                        <span>ðŸ“Š</span> SONUÇ
                    </h3>
                    <p style="color: #1a1a1a; font-weight: 500; margin: 0; line-height: 1.9; font-size: 1.05rem; white-space: pre-wrap; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;">${report.conclusion || 'Sonuç bulunmamaktadır.'}</p>
                </div>
            </div>
        `;
    } else if (report.type === 'laboratory') {
        html = reportHeader + `
            <div style="background: #ffffff; padding: 2rem; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                <h3 style="color: #8b0000; font-weight: 800; font-size: 1.5rem; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 0.5rem;">
                    <span>ðŸ”¬</span> Laboratuvar Analiz Sonuçları
                </h3>
                <ul class="lab-findings" style="list-style: none; padding: 0;">
                    ${report.findings.map(finding => `
                        <li style="background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%); padding: 2rem; margin: 1.5rem 0; border-left: 5px solid #8b0000; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
                            <h4 style="color: #8b0000; font-weight: 800; font-size: 1.2rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
                                <span>ðŸ”</span> ${finding.item}
                            </h4>
                            <p style="color: #1a1a1a; font-weight: 500; margin: 0; line-height: 1.9; font-size: 1.05rem; white-space: pre-wrap; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;">${finding.result}</p>
                        </li>
                    `).join('')}
                </ul>
            </div>
        `;
    } else if (report.type === 'external') {
        // External reports (e.g., Veteriner Kliniği Raporu, Meteoroloji Raporu)
        if (report.findings && report.findings.length > 0) {
            html = reportHeader + `
                <div style="background: #ffffff; padding: 2rem; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                    <h3 style="color: #8b0000; font-weight: 800; font-size: 1.5rem; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 0.5rem;">
                        <span>Ã°Å¸â€œâ€ž</span> Rapor DetaylarÃ„Â±
                    </h3>
                    <ul class="lab-findings" style="list-style: none; padding: 0;">
                        ${report.findings.map(finding => `
                            <li style="background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%); padding: 2rem; margin: 1.5rem 0; border-left: 5px solid #8b0000; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
                                <h4 style="color: #8b0000; font-weight: 800; font-size: 1.2rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
                                    <span>ðŸ“Œ</span> ${finding.item}
                                </h4>
                                <p style="color: #1a1a1a; font-weight: 500; margin: 0; line-height: 1.9; font-size: 1.05rem; white-space: pre-wrap; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;">${finding.result}</p>
                            </li>
                        `).join('')}
                    </ul>
                </div>
            `;
        } else {
            html = reportHeader + `<p style="color: #1a1a1a; font-weight: 500; line-height: 1.7; padding: 2rem; background: #f8f9fa; border-radius: 10px;">Rapor içeriği bulunmamaktadır.</p>`;
        }
    } else if (report.type === 'digital') {
        // Digital reports
        if (report.findings && report.findings.length > 0) {
            html = reportHeader + `
                <div style="background: #ffffff; padding: 2rem; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                    <h3 style="color: #8b0000; font-weight: 800; font-size: 1.5rem; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 0.5rem;">
                        <span>ðŸ’»</span> Dijital Delil Analizi
                    </h3>
                    <ul class="lab-findings" style="list-style: none; padding: 0;">
                        ${report.findings.map(finding => `
                            <li style="background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%); padding: 2rem; margin: 1.5rem 0; border-left: 5px solid #8b0000; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.1);">
                                <h4 style="color: #8b0000; font-weight: 800; font-size: 1.2rem; margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
                                    <span>ðŸ’¾</span> ${finding.item}
                                </h4>
                                <p style="color: #1a1a1a; font-weight: 500; margin: 0; line-height: 1.9; font-size: 1.05rem; white-space: pre-wrap; font-family: 'Courier New', monospace; background: #f8f9fa; padding: 1rem; border-radius: 5px;">${finding.result}</p>
                            </li>
                        `).join('')}
                    </ul>
                </div>
            `;
        } else {
            html = reportHeader + `<p style="color: #1a1a1a; font-weight: 500; line-height: 1.7; padding: 2rem; background: #f8f9fa; border-radius: 10px;">Rapor içeriği bulunmamaktadır.</p>`;
        }
    }

    return html;
}

// Populate conversations
function populateConversations() {
    const conversationsList = document.getElementById('conversations-list');
    conversationsList.innerHTML = '';

    if (!caseData.whatsappConversations || caseData.whatsappConversations.length === 0) {
        if (!caseData.phoneCalls || caseData.phoneCalls.length === 0) {
            conversationsList.innerHTML = '<p style="text-align: center; padding: 2rem; color: var(--disabled-color);">Henüz görüşme kaydı bulunmamaktadır.</p>';
            return;
        }
    }

    // WhatsApp conversations
    if (caseData.whatsappConversations && caseData.whatsappConversations.length > 0) {
        caseData.whatsappConversations.forEach((conv, index) => {
            const convCard = document.createElement('div');
            convCard.className = 'content-card';
            conversationsList.appendChild(convCard);
            // WhatsApp UI will be rendered here
            renderWhatsAppConversation(convCard, conv);
        });
    }

    // Phone calls
    if (caseData.phoneCalls && caseData.phoneCalls.length > 0) {
        caseData.phoneCalls.forEach((call, index) => {
            const callCard = document.createElement('div');
            callCard.className = 'content-card';
            conversationsList.appendChild(callCard);
            // Phone call UI will be rendered here
            renderPhoneCall(callCard, call);
        });
    }
}

// Render WhatsApp conversation
function renderWhatsAppConversation(container, conversation) {
    // Remove the default h3 from container first
    const existingH3 = container.querySelector('h3');
    if (existingH3) {
        existingH3.remove();
    }

    const whatsappDiv = document.createElement('div');
    whatsappDiv.className = 'whatsapp-conversation';

    // Add conversation header
    const header = document.createElement('div');
    header.className = 'whatsapp-header';
    const titleEl = document.createElement('strong');
    titleEl.textContent = getSafeConversationTitle(conversation, 'whatsapp');
    const metaEl = document.createElement('small');
    metaEl.textContent = `${conversation.date || ''}${conversation.participants ? ' | ' + conversation.participants.join(', ') : ''}`;
    header.appendChild(titleEl);
    header.appendChild(metaEl);
    whatsappDiv.appendChild(header);

    // Messages container
    const messagesContainer = document.createElement('div');
    messagesContainer.className = 'whatsapp-messages-container';

    if (conversation.messages && conversation.messages.length > 0) {
        conversation.messages.forEach(message => {
            const messageDiv = document.createElement('div');
            // Determine if message is received (left) or sent (right)
            // If sender matches first participant, it's received (left side)
            // Otherwise, it's sent (right side)
            const isReceived = conversation.participants &&
                conversation.participants.length > 0 &&
                message.sender === conversation.participants[0];

            messageDiv.className = `whatsapp-message ${isReceived ? 'received' : 'sent'}`;

            const bubble = document.createElement('div');
            bubble.className = `message-bubble ${isReceived ? 'received' : 'sent'}`;

            // Always show sender name if available
            if (message.senderName || message.sender) {
                const sender = document.createElement('div');
                sender.className = 'message-sender';
                sender.textContent = (message.senderName || message.sender || '').toUpperCase();
                bubble.appendChild(sender);
            }

            const text = document.createElement('div');
            text.className = 'message-text';
            text.textContent = message.text;
            bubble.appendChild(text);

            const time = document.createElement('div');
            time.className = 'message-time';
            time.textContent = message.time || '';
            bubble.appendChild(time);

            messageDiv.appendChild(bubble);
            messagesContainer.appendChild(messageDiv);
        });
    }

    whatsappDiv.appendChild(messagesContainer);
    container.appendChild(whatsappDiv);
}

// Render phone call conversation
function renderPhoneCall(container, call) {
    const phoneCallDiv = document.createElement('div');
    phoneCallDiv.className = 'phone-call-conversation';

    // Build call header
    const reportHeader = document.createElement('div');
    reportHeader.className = 'phone-call-header';
    const headerTop = document.createElement('div');
    headerTop.className = 'phone-call-header-top';

    const title = document.createElement('strong');
    title.textContent = getSafeConversationTitle(call, 'gsm');
    headerTop.appendChild(title);

    const headerMeta = document.createElement('div');
    headerMeta.className = 'phone-call-meta';
    headerMeta.textContent = `${call.date || ''}${call.duration ? ' - ' + call.duration : ''}${call.participants ? ' - ' + call.participants.join(' <-> ') : ''}`;

    reportHeader.appendChild(headerTop);
    reportHeader.appendChild(headerMeta);

    if (shouldShowCallReport(call.report)) {
        const reportNote = document.createElement('div');
        reportNote.className = 'phone-call-report-note';
        reportNote.textContent = call.report;
        reportHeader.appendChild(reportNote);
    }

    phoneCallDiv.appendChild(reportHeader);

    // Messages container
    const messagesContainer = document.createElement('div');
    messagesContainer.className = 'phone-call-messages';

    if (call.messages && call.messages.length > 0) {
        call.messages.forEach(message => {
            const messageDiv = document.createElement('div');
            const isFirstParticipant = call.participants &&
                call.participants.length > 0 &&
                message.sender === call.participants[0];

            messageDiv.className = `phone-message ${isFirstParticipant ? 'left' : 'right'}`;

            const bubble = document.createElement('div');
            bubble.className = `phone-bubble ${isFirstParticipant ? 'left' : 'right'}`;

            if (message.senderName || message.sender) {
                const sender = document.createElement('div');
                sender.className = 'phone-sender';
                sender.textContent = message.senderName || message.sender;
                bubble.appendChild(sender);
            }

            const text = document.createElement('div');
            text.className = 'phone-text';
            text.textContent = message.text;
            bubble.appendChild(text);

            const time = document.createElement('div');
            time.className = `phone-time ${isFirstParticipant ? 'left' : 'right'}`;
            time.textContent = message.time || '';
            bubble.appendChild(time);

            messageDiv.appendChild(bubble);
            messagesContainer.appendChild(messageDiv);
        });
    } else if (call.transcript) {
        const transcriptDiv = document.createElement('div');
        transcriptDiv.className = 'phone-transcript';
        transcriptDiv.textContent = call.transcript;
        messagesContainer.appendChild(transcriptDiv);
    }

    phoneCallDiv.appendChild(messagesContainer);
    container.appendChild(phoneCallDiv);
}

// Helper: get suspect full name
function getSuspectFullName(suspect) {
    if (!suspect) return '';
    return suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
}

// Helper: determine if participants array mentions suspect
function conversationMatchesSuspect(participants, suspect) {
    if (!participants || !Array.isArray(participants) || !suspect) return false;
    const firstName = String(suspect.firstName || '').trim().toLowerCase();
    const lastName = String(suspect.lastName || '').trim().toLowerCase();
    const fullName = getSuspectFullName(suspect).toLowerCase();
    const combined = `${firstName} ${lastName}`.trim();

    return participants.some((participant) => {
        if (!participant) return false;
        const normalized = String(participant).toLowerCase();
        if (fullName && normalized.includes(fullName)) return true;
        if (combined && normalized.includes(combined)) return true;
        return Boolean(firstName && lastName && normalized.includes(firstName) && normalized.includes(lastName));
    });
}

// Render conversations inside phone UI shell
function renderConversationPhone(container, { title = 'Görüşmeler', subtitle = '', whatsappConversations = [], phoneCalls = [] } = {}) {
    container.innerHTML = '';
    const wrapper = document.createElement('div');
    wrapper.className = 'conversation-phone-wrapper';
    const phone = document.createElement('div');
    phone.className = 'conversation-phone';
    const notch = document.createElement('div');
    notch.className = 'conversation-phone-notch';
    phone.appendChild(notch);
    const screen = document.createElement('div');
    screen.className = 'conversation-phone-screen';

    const header = document.createElement('div');
    header.className = 'conversation-phone-header';
    header.innerHTML = `
        <div class="phone-header-meta">
            <div class="phone-header-title">${title}</div>
            ${subtitle ? `<div class="phone-header-subtitle">${subtitle}</div>` : ''}
        </div>
        <div class="phone-status-icons">
            <span>14:32</span>
            <span>LTE</span>
            <span>78%</span>
        </div>
    `;
    screen.appendChild(header);

    const switcher = document.createElement('div');
    switcher.className = 'conversation-phone-switcher';

    const whatsappBtn = document.createElement('button');
    whatsappBtn.type = 'button';
    whatsappBtn.className = 'phone-switch-btn';
    whatsappBtn.dataset.view = 'whatsapp';
    whatsappBtn.textContent = 'WhatsApp';
    if (whatsappConversations.length === 0) {
        whatsappBtn.disabled = true;
        whatsappBtn.classList.add('disabled');
    }

    const gsmBtn = document.createElement('button');
    gsmBtn.type = 'button';
    gsmBtn.className = 'phone-switch-btn';
    gsmBtn.dataset.view = 'gsm';
    gsmBtn.textContent = 'GSM';
    if (phoneCalls.length === 0) {
        gsmBtn.disabled = true;
        gsmBtn.classList.add('disabled');
    }

    switcher.appendChild(whatsappBtn);
    switcher.appendChild(gsmBtn);
    screen.appendChild(switcher);

    const contentArea = document.createElement('div');
    contentArea.className = 'conversation-phone-content-area';

    const whatsappPane = document.createElement('div');
    whatsappPane.className = 'conversation-phone-pane';
    whatsappPane.dataset.view = 'whatsapp';
    if (whatsappConversations.length > 0) {
        whatsappConversations.forEach(conv => {
            const paneItem = document.createElement('div');
            paneItem.className = 'phone-pane-item';
            renderWhatsAppConversation(paneItem, conv);
            whatsappPane.appendChild(paneItem);
        });
    } else {
        whatsappPane.innerHTML = '<p class="phone-empty-state">WhatsApp kaydı bulunamadı.</p>';
    }

    const gsmPane = document.createElement('div');
    gsmPane.className = 'conversation-phone-pane';
    gsmPane.dataset.view = 'gsm';
    if (phoneCalls.length > 0) {
        phoneCalls.forEach(call => {
            const paneItem = document.createElement('div');
            paneItem.className = 'phone-pane-item';
            renderPhoneCall(paneItem, call);
            gsmPane.appendChild(paneItem);
        });
    } else {
        gsmPane.innerHTML = '<p class="phone-empty-state">GSM kaydı bulunamadı.</p>';
    }

    contentArea.appendChild(whatsappPane);
    contentArea.appendChild(gsmPane);
    screen.appendChild(contentArea);
    phone.appendChild(screen);
    wrapper.appendChild(phone);
    container.appendChild(wrapper);

    const setActiveView = (view) => {
        whatsappPane.classList.toggle('active', view === 'whatsapp');
        gsmPane.classList.toggle('active', view === 'gsm');
        whatsappBtn.classList.toggle('active', view === 'whatsapp');
        gsmBtn.classList.toggle('active', view === 'gsm');
    };

    let defaultView = 'whatsapp';
    if (whatsappConversations.length === 0 && phoneCalls.length > 0) {
        defaultView = 'gsm';
    }
    setActiveView(defaultView);

    whatsappBtn.addEventListener('click', () => {
        if (whatsappBtn.disabled) return;
        setActiveView('whatsapp');
    });
    gsmBtn.addEventListener('click', () => {
        if (gsmBtn.disabled) return;
        setActiveView('gsm');
    });
}

// Populate solution form
function populateSolutionForm() {
    const killerSelect = document.getElementById('killer-select');
    const singleSelection = document.getElementById('single-killer-selection');
    const multipleSelection = document.getElementById('multiple-killer-selection');
    const killerCheckboxes = document.getElementById('killer-checkboxes');
    const singleKillerCards = document.getElementById('single-killer-cards');

    if (!killerSelect || !singleSelection || !multipleSelection || !killerCheckboxes || !singleKillerCards) {
        console.warn('Solution form elements not found, retrying...');
        setTimeout(populateSolutionForm, 200);
        return;
    }

    const selectionMode = caseData.verdictUi?.selectionMode
        || (String(caseData.correctKiller || '').includes(',') ? 'multiple' : 'single');
    const allowNone = Boolean(caseData.verdictUi?.allowNone) || caseData.correctKiller === '__NONE__';
    const isConspiracyCase = selectionMode === 'multiple';
    const hasNoKillerOption = allowNone && !isConspiracyCase;

    if (isConspiracyCase) {
        // Show multiple selection, hide single selection
        singleSelection.style.display = 'none';
        multipleSelection.style.display = 'block';
        singleKillerCards.innerHTML = '';

        // Clear checkboxes
        killerCheckboxes.innerHTML = '';

        // Create checkboxes for all suspects
        // IMPORTANT: No visual indication of correct killers - player must figure it out!
        caseData.suspects.forEach(suspect => {
            const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;

            const checkboxContainer = document.createElement('div');
            checkboxContainer.className = 'killer-checkbox-item';

            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.id = `killer-checkbox-${suspect.id}`;
            checkbox.name = `killer-checkbox-${suspect.id}`;
            checkbox.value = suspect.id;
            checkbox.className = 'killer-checkbox';

            // Make sure checkbox is NOT checked by default
            checkbox.checked = false;

            const label = document.createElement('label');
            label.htmlFor = `killer-checkbox-${suspect.id}`;
            label.textContent = fullName;

            checkboxContainer.appendChild(checkbox);
            checkboxContainer.appendChild(label);
            killerCheckboxes.appendChild(checkboxContainer);
        });
    } else {
        // Show single selection, hide multiple selection
        singleSelection.style.display = 'block';
        multipleSelection.style.display = 'none';

        // Clear existing options except the first one
        killerSelect.innerHTML = '<option value="">-- Katili Seç --</option>';
        singleKillerCards.innerHTML = '';

        const createSingleCard = (value, label) => {
            const card = document.createElement('button');
            card.type = 'button';
            card.className = 'single-killer-card';
            card.dataset.value = value;
            card.textContent = label;

            card.addEventListener('click', () => {
                killerSelect.value = value;
                singleKillerCards.querySelectorAll('.single-killer-card').forEach((btn) => {
                    btn.classList.remove('selected');
                });
                card.classList.add('selected');
            });

            singleKillerCards.appendChild(card);
        };

        if (hasNoKillerOption) {
            const option = document.createElement('option');
            option.value = '__NONE__';
            option.textContent = 'Katil Yok (İntihar)';
            killerSelect.appendChild(option);
            createSingleCard('__NONE__', 'Katil Yok (İntihar)');
        }

        caseData.suspects.forEach(suspect => {
            const option = document.createElement('option');
            const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
            option.value = suspect.id;
            option.textContent = fullName;
            killerSelect.appendChild(option);
            createSingleCard(suspect.id, fullName);
        });

        // Keep select for compatibility, but use cards as primary UI.
        killerSelect.value = '';
        killerSelect.style.display = 'none';
    }
}

// Submit solution
async function submitSolution() {
    if (!caseData) {
        showModal('Hata', 'Vaka verisi yüklenemedi. Lütfen sayfayı yenileyin.');
        return;
    }

    const killerSelect = document.getElementById('killer-select');
    const singleSelection = document.getElementById('single-killer-selection');
    const multipleSelection = document.getElementById('multiple-killer-selection');
    const selectionMode = caseData.verdictUi?.selectionMode
        || (String(caseData.correctKiller || '').includes(',') ? 'multiple' : 'single');
    const isConspiracyCase = selectionMode === 'multiple';

    let selectedKillers = [];

    if (isConspiracyCase) {
        if (!multipleSelection || multipleSelection.style.display === 'none') {
            showModal('Hata', 'Karar formu bulunamadı. Lütfen sayfayı yenileyin.');
            return;
        }

        const checkboxes = document.querySelectorAll('#killer-checkboxes input[type="checkbox"]:checked');
        selectedKillers = Array.from(checkboxes).map(cb => cb.value);

        if (selectedKillers.length === 0) {
            showModal('Uyarı', 'Lütfen en az bir şüpheli seçin.');
            return;
        }
    } else {
        if (!killerSelect || !singleSelection || singleSelection.style.display === 'none') {
            showModal('Hata', 'Karar formu bulunamadı. Lütfen sayfayı yenileyin.');
            return;
        }

        const selectedKiller = killerSelect.value;
        if (!selectedKiller) {
            showModal('Uyarı', 'Lütfen bir şüpheli seçin.');
            return;
        }

        selectedKillers = [selectedKiller];
    }

    let gradeResult = null;
    try {
        gradeResult = await gradeViewerSolution(selectedKillers);
    } catch (error) {
        showModal('Hata', error.message || 'Karar sunucuya gönderilemedi.');
        return;
    }

    const isCorrect = Boolean(gradeResult?.isCorrect);
    const correctKillers = Array.isArray(gradeResult?.correctKillerIds) ? gradeResult.correctKillerIds : [];

    if (isCorrect) {
        caseData.solution = gradeResult.solution || caseData.solution;
        caseData.correctKiller = correctKillers.join(',');
        caseData.epilog = gradeResult.epilog || caseData.epilog;
        caseData.nonKillers = gradeResult.nonKillers || caseData.nonKillers;
    }

    if (isCorrect) {
        if (!caseData.solution) {
            showModal('Hata', 'Çözüm verisi eksik. Lütfen sayfayı yenileyin.');
            return;
        }

        const solution = caseData.solution;
        const progressState = getInvestigationProgressState();

        // Check evidence connections and connection notes (optional validation)
        loadEvidenceConnections();
        loadConnectionNotes();

        // Get correct killer ID(s)
        const correctKillerIds = isConspiracyCase ? correctKillers : [selectedKillers[0]];

        // Check if key evidence are connected to the correct killer
        const manualEvidenceMappingEnabled = !!document.getElementById('evidence-connections-list');
        let evidenceCheckResults = [];
        if (manualEvidenceMappingEnabled && solution.keyEvidence && solution.keyEvidence.length > 0) {
            solution.keyEvidence.forEach((keyEvText, index) => {
                // Try to find the evidence by matching title or description
                const matchingEvidence = caseData.evidence ? caseData.evidence.find(ev => {
                    return ev.title && (ev.title.includes(keyEvText) || keyEvText.includes(ev.title) ||
                        ev.description && (ev.description.includes(keyEvText) || keyEvText.includes(ev.description)));
                }) : null;

                if (matchingEvidence) {
                    const connection = evidenceConnections.find(c => c.evidenceId === matchingEvidence.id);
                    const isConnected = connection && correctKillerIds.includes(connection.suspectId);
                    evidenceCheckResults.push({
                        evidence: keyEvText,
                        isConnected: isConnected
                    });
                } else {
                    // If we can't find exact match, mark as unknown
                    evidenceCheckResults.push({
                        evidence: keyEvText,
                        isConnected: null
                    });
                }
            });
        }

        // Count correct evidence connections
        const correctEvidenceCount = evidenceCheckResults.filter(r => r.isConnected === true).length;
        const totalEvidenceCount = evidenceCheckResults.filter(r => r.isConnected !== null).length;
        const evidenceScore = totalEvidenceCount > 0
            ? Math.round((correctEvidenceCount / totalEvidenceCount) * 100)
            : null;

        const getPersonalityLabel = (suspect) => {
            if (!suspect || !suspect.personality) return 'Nötr Profil';
            const map = {
                duygusal: 'Duygusal / Kırılgan Hat',
                mantiksal: 'Hesapçı / Kontrollü Hat',
                panik: 'Panik / Dağınık Hat'
            };
            return map[suspect.personality] || 'Nötr Profil';
        };

        const buildProofNarrative = () => {
            if (evidenceScore === null) {
                return 'Fail tespiti doğru; bu vakada asıl güç tek delilde değil, çoklu zinciri birlikte taşıyabilmende.';
            }
            if (evidenceScore === 100) {
                return 'Fail tespiti kadar kanıtlama kalitesi de güçlü. Zinciri tek bir kırmızı işarete değil, çoklu halkaya yaslamışsın.';
            }
            if (evidenceScore >= 60) {
                return 'Fail tespiti doğru; ancak dosyada en kritik fark kanıtlama kalitesi. Zincirin bazı halkaları sağlam, bazıları zayıf kalmış.';
            }
            return 'Fail tespiti doğru olsa da kanıt zinciri zayıf kurulmuş görünüyor. Bu dosyada doğru isim kadar doğru ispat akışı da belirleyici.';
        };

        // Get suspect details for conspiracy members
        let killersHtml = '';
        if (isConspiracyCase) {
            const killerIds = solution.killer.split('(')[0].trim().split(',').map(k => k.trim());
            killersHtml = `
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1.5rem 0;">
                    ${correctKillers.map(killerId => {
                const suspect = caseData.suspects.find(s => s.id === killerId);
                if (!suspect) return '';
                const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
                const personalityLabel = getPersonalityLabel(suspect);
                return `
                            <div style="background: linear-gradient(135deg, #8b0000 0%, #a00000 100%); color: white; padding: 1.5rem; border-radius: 10px; text-align: center; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.3); transform: scale(1); transition: transform 0.3s ease;">
                                <div style="font-size: 0.78rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; margin-bottom: 0.7rem; opacity: 0.92;">Fail</div>
                                <div style="font-weight: 700; font-size: 1.1rem; margin-bottom: 0.5rem;">${fullName}</div>
                                <div style="font-size: 0.85rem; opacity: 0.9;">${suspect.relation || 'Şüpheli'}</div>
                                <div style="font-size: 0.78rem; opacity: 0.85; margin-top: 0.4rem;">${personalityLabel}</div>
                            </div>
                        `;
            }).join('')}
                </div>
            `;
        } else {
            const suspect = caseData.suspects.find(s => s.id === selectedKillers[0]);
            const personalityLabel = getPersonalityLabel(suspect);
            killersHtml = `
                <div style="background: linear-gradient(135deg, #8b0000 0%, #a00000 100%); color: white; padding: 2rem; border-radius: 10px; text-align: center; margin: 1.5rem 0; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.3);">
                    <div style="font-size: 0.82rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; margin-bottom: 0.85rem; opacity: 0.92;">Fail</div>
                    <div style="font-weight: 700; font-size: 1.3rem;">${solution.killer}</div>
                    <div style="font-size: 0.9rem; opacity: 0.9; margin-top: 0.5rem;">${personalityLabel}</div>
                </div>
            `;
        }

        // Evidence connection feedback
        let evidenceFeedbackHtml = '';
        if (totalEvidenceCount > 0) {
            evidenceFeedbackHtml = `
                <div style="background: ${evidenceScore === 100 ? 'linear-gradient(135deg, rgba(40, 167, 69, 0.1) 0%, rgba(40, 167, 69, 0.05) 100%)' : evidenceScore >= 50 ? 'linear-gradient(135deg, rgba(255, 193, 7, 0.1) 0%, rgba(255, 193, 7, 0.05) 100%)' : 'linear-gradient(135deg, rgba(220, 53, 69, 0.1) 0%, rgba(220, 53, 69, 0.05) 100%)'}; padding: 1.5rem; border-radius: 10px; margin: 1.5rem 0; border: 2px solid ${evidenceScore === 100 ? '#28a745' : evidenceScore >= 50 ? '#ffc107' : '#dc3545'};">
                    <h4 style="color: ${evidenceScore === 100 ? '#28a745' : evidenceScore >= 50 ? '#ffc107' : '#dc3545'}; font-weight: 700; margin-bottom: 0.75rem; display: flex; align-items: center; gap: 0.5rem;">
                        <span>${evidenceScore === 100 ? 'OK' : evidenceScore >= 50 ? 'Uyari' : 'Hata'}</span> Delil İlişkilendirme: ${correctEvidenceCount}/${totalEvidenceCount} (${evidenceScore}%)
                    </h4>
                    <p style="color: #333; font-size: 0.95rem; margin: 0;">
                        ${evidenceScore === 100 ? 'Mükemmel! Tüm anahtar delilleri doğru şüpheliyle ilişkilendirdiniz.' :
                    evidenceScore >= 50 ? 'İyi gidiyor, ancak bazı delilleri kaçırmış olabilirsiniz. Dedektif Panosu\'nu kontrol edin.' :
                        'Delilleri tekrar gözden geçirmenizi öneririz. Dedektif Panosu\'nda delil-şüpheli ilişkilendirmelerini kontrol edin.'}
                    </p>
                </div>
            `;
        }

        const proofNarrativeHtml = `
            <div style="background: linear-gradient(135deg, rgba(0, 102, 204, 0.09) 0%, rgba(0, 102, 204, 0.04) 100%); padding: 1.5rem; border-radius: 10px; margin: 1.5rem 0; border: 2px solid #0066cc;">
                <h4 style="color: #0052a3; font-weight: 700; margin-bottom: 0.75rem; display: flex; align-items: center; gap: 0.5rem;">
                    Kanıtlama Notu
                </h4>
                <p style="color: #1f2d3d; font-size: 0.97rem; line-height: 1.65; margin: 0;">${buildProofNarrative()}</p>
            </div>
        `;

        const prosecutorOpeningHtml = `
            <div style="background: linear-gradient(135deg, rgba(44, 29, 22, 0.98) 0%, rgba(74, 46, 33, 0.96) 100%); border-radius: 16px; padding: 1.7rem; margin: 0 0 1.8rem; box-shadow: 0 18px 36px rgba(37, 24, 15, 0.22);">
                <div style="display: flex; justify-content: space-between; gap: 1rem; flex-wrap: wrap; align-items: flex-start; margin-bottom: 1rem;">
                    <div>
                        <div style="color: rgba(245, 220, 186, 0.72); font-size: 0.76rem; font-weight: 800; letter-spacing: 0.14em; text-transform: uppercase; margin-bottom: 0.35rem;">Savcılık Sunumu</div>
                        <h3 style="margin: 0; color: #fff4e2; font-size: 1.45rem; font-weight: 800;">İddia makamına sunulabilecek karar özeti hazır</h3>
                    </div>
                    <div style="padding: 0.45rem 0.8rem; border-radius: 999px; background: rgba(255,255,255,0.08); color: #f8e2bf; font-size: 0.82rem; font-weight: 700;">${progressState.boardConnections} bağlantı • ${progressState.crossExaminations} sorgu</div>
                </div>
                <p style="margin: 0; color: rgba(255, 244, 226, 0.82); line-height: 1.72; font-size: 0.98rem;">Fail, motivasyon, yöntem ve anahtar delil hattı artık sadece doğru cevabı değil; doğru cevabın neden savunulabildiğini de taşıyor.</p>
            </div>
        `;

        const methodParagraphs = solution.method.split('\n\n').filter(p => p.trim());
        const methodHtml = methodParagraphs.map((para, index) => {
            if (para.startsWith('Aşama ')) {
                const stageMatch = para.match(/^(Aşama\s+\d+:\s+.+?)\n([\s\S]*)$/);
                if (stageMatch) {
                    const stageTitle = stageMatch[1];
                    const stageContent = stageMatch[2];
                    return `
                        <div style="position: relative; margin: 1.15rem 0 1.15rem 1.2rem; padding: 1.35rem 1.35rem 1.35rem 1.6rem; background: linear-gradient(135deg, rgba(139, 0, 0, 0.06) 0%, rgba(139, 0, 0, 0.02) 100%); border: 1px solid rgba(139, 0, 0, 0.18); border-radius: 12px; box-shadow: 0 2px 10px rgba(0,0,0,0.06);">
                            <div style="position: absolute; left: -1.55rem; top: 1.35rem; width: 0.9rem; height: 0.9rem; border-radius: 999px; background: #8b0000; box-shadow: 0 0 0 4px rgba(139, 0, 0, 0.12);"></div>
                            <div style="position: absolute; left: -1.15rem; top: 2.2rem; bottom: -1.6rem; width: 2px; background: linear-gradient(180deg, rgba(139,0,0,0.28) 0%, rgba(139,0,0,0.05) 100%);"></div>
                            <h4 style="color: #8b0000; font-weight: 800; margin-bottom: 0.75rem; font-size: 1.08rem; letter-spacing: 0.1px;">${stageTitle}</h4>
                            <p style="color: #2f2f2f; line-height: 1.72; margin: 0; font-size: 1rem;">${stageContent.replace(/\n/g, '<br>')}</p>
                        </div>
                    `;
                }
            }
            return `<p style="color: #333; line-height: 1.68; margin: 1rem 0;">${para.replace(/\n/g, '<br>')}</p>`;
        }).join('');

        let scenarioHtml = '';
        if (solution.scenario && typeof solution.scenario === 'string' && solution.scenario.trim()) {
            const scenarioParagraphs = solution.scenario.split('\n\n').filter(p => p.trim());
            const scenarioBody = scenarioParagraphs
                .map(para => `<p style="color: #2b2b2b; line-height: 1.75; margin: 0.85rem 0; font-size: 1.02rem;">${para.replace(/\n/g, '<br>')}</p>`)
                .join('');

            scenarioHtml = `
                <div style="background: linear-gradient(135deg, rgba(52, 58, 64, 0.06) 0%, rgba(73, 80, 87, 0.03) 100%); padding: 2rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #495057; box-shadow: 0 2px 10px rgba(0,0,0,0.08);">
                    <h3 style="color: #343a40; font-weight: 700; margin-bottom: 1rem; font-size: 1.3rem; display: flex; align-items: center; gap: 0.5rem;">
                        Olay Canlandırması
                    </h3>
                    <div style="text-align: left;">
                        ${scenarioBody}
                    </div>
                </div>
            `;
        }

        let confessionHtml = '';
        if (solution.confession && typeof solution.confession === 'string' && solution.confession.trim()) {
            const confessionBlocks = solution.confession.split('\n\n').filter(p => p.trim());
            const confessionBody = confessionBlocks.map(block => {
                const speakerMatch = block.match(/^([^:]+):\s*([\s\S]*)$/);
                if (!speakerMatch) {
                    return `<div style="background: rgba(255,255,255,0.72); border-radius: 10px; padding: 1.1rem 1.15rem; margin: 0.8rem 0;"><p style="color: #1f1f1f; line-height: 1.75; margin: 0; font-size: 1.01rem;">${block.replace(/\n/g, '<br>')}</p></div>`;
                }

                const speaker = speakerMatch[1].trim();
                const body = speakerMatch[2].trim();
                return `
                    <div style="background: rgba(255,255,255,0.78); border: 1px solid rgba(198, 40, 40, 0.12); border-radius: 12px; padding: 1.1rem 1.15rem; margin: 0.9rem 0; box-shadow: 0 2px 8px rgba(198,40,40,0.08);">
                        <div style="color: #9f1f1f; font-weight: 800; margin-bottom: 0.55rem; font-size: 1rem; letter-spacing: 0.15px;">${speaker}</div>
                        <p style="color: #1f1f1f; line-height: 1.78; margin: 0; font-size: 1rem;">${body.replace(/\n/g, '<br>')}</p>
                    </div>
                `;
            }).join('');

            confessionHtml = `
                <div style="background: linear-gradient(135deg, rgba(198, 40, 40, 0.08) 0%, rgba(198, 40, 40, 0.03) 100%); padding: 1.8rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #c62828; box-shadow: 0 2px 10px rgba(198,40,40,0.12);">
                    <h3 style="color: #9f1f1f; font-weight: 700; margin-bottom: 0.9rem; font-size: 1.25rem; display: flex; align-items: center; gap: 0.5rem;">
                        Fail İtirafı
                    </h3>
                    <div style="text-align: left;">
                        ${confessionBody}
                    </div>
                </div>
            `;
        }

        let finalNewsHtml = '';
        if (solution.finalNews && typeof solution.finalNews === 'string' && solution.finalNews.trim()) {
            const finalNewsBody = solution.finalNews
                .split('\n\n')
                .filter(p => p.trim())
                .map(para => `<p style="color: #1f2d3d; line-height: 1.78; margin: 0 0 0.95rem 0; font-size: 1rem;">${para}</p>`)
                .join('');

            finalNewsHtml = `
                <div style="background: linear-gradient(135deg, #faf8f2 0%, #f1ede3 100%); padding: 1.8rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #0d6efd; box-shadow: 0 2px 10px rgba(13,110,253,0.12);">
                    <h3 style="color: #0d6efd; font-weight: 700; margin-bottom: 0.85rem; font-size: 1.25rem; display: flex; align-items: center; gap: 0.5rem;">
                        Vaka Sonu Haber Bülteni
                    </h3>
                    <div style="background: rgba(255,255,255,0.62); border-radius: 10px; padding: 1.1rem 1.2rem; border: 1px solid rgba(13,110,253,0.1);">
                        ${finalNewsBody}
                    </div>
                </div>
            `;
        }

        let contradictionHighlightsHtml = '';
        if (Array.isArray(solution.contradictionHighlights) && solution.contradictionHighlights.length) {
            contradictionHighlightsHtml = `
                <div style="background: linear-gradient(135deg, rgba(108, 117, 125, 0.08) 0%, rgba(248, 249, 250, 0.95) 100%); padding: 1.8rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #6c757d; box-shadow: 0 2px 10px rgba(108,117,125,0.1);">
                    <h3 style="color: #495057; font-weight: 700; margin-bottom: 1rem; font-size: 1.25rem; display: flex; align-items: center; gap: 0.5rem;">
                        Çelişki Haritası
                    </h3>
                    <div style="display: grid; gap: 0.85rem;">
                        ${solution.contradictionHighlights.map((item, index) => `
                            <div style="background: rgba(255,255,255,0.82); border-radius: 10px; padding: 0.95rem 1rem; border-left: 4px solid #6c757d; display: flex; gap: 0.85rem; align-items: flex-start;">
                                <div style="min-width: 1.7rem; height: 1.7rem; border-radius: 999px; background: #6c757d; color: white; display: flex; align-items: center; justify-content: center; font-size: 0.82rem; font-weight: 700;">${index + 1}</div>
                                <div style="color: #343a40; line-height: 1.65; font-size: 0.98rem;">${item}</div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            `;
        }

        let howCouldWeKnowHtml = '';
        if (Array.isArray(solution.howCouldWeKnow) && solution.howCouldWeKnow.length) {
            howCouldWeKnowHtml = `
                <div style="background: linear-gradient(135deg, rgba(255, 248, 230, 0.95) 0%, rgba(255, 252, 244, 1) 100%); padding: 1.8rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #c79300; box-shadow: 0 2px 10px rgba(199,147,0,0.1);">
                    <h3 style="color: #8a6200; font-weight: 700; margin-bottom: 1rem; font-size: 1.25rem; display: flex; align-items: center; gap: 0.5rem;">
                        Nasıl Anladık?
                    </h3>
                    <div style="display: grid; gap: 0.85rem;">
                        ${solution.howCouldWeKnow.map((item, index) => `
                            <div style="background: rgba(255,255,255,0.72); border-radius: 10px; padding: 0.95rem 1rem; border-left: 4px solid #c79300; display: flex; gap: 0.85rem; align-items: flex-start;">
                                <div style="min-width: 1.7rem; height: 1.7rem; border-radius: 999px; background: #c79300; color: white; display: flex; align-items: center; justify-content: center; font-size: 0.82rem; font-weight: 700;">${index + 1}</div>
                                <div style="color: #3b3425; line-height: 1.65; font-size: 0.98rem;">${item}</div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            `;
        }

        let html = `
            <div style="text-align: center; margin-bottom: 2rem;">
                <h2 style="color: #27ae60; margin: 0; font-weight: 900; font-size: 2rem; text-shadow: 2px 2px 4px rgba(0,0,0,0.1);">Sunum Kabul Edildi</h2>
                <p style="color: #666; margin-top: 0.5rem; font-size: 1.1rem;">Dosya savcılık seviyesinde başarıyla kapatıldı</p>
            </div>

            ${prosecutorOpeningHtml}
            
            <div style="background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%); padding: 2rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #8b0000;">
                <h3 style="color: #8b0000; font-weight: 700; margin-bottom: 1rem; font-size: 1.3rem; display: flex; align-items: center; gap: 0.5rem;">
                    ${isConspiracyCase ? 'Komplo Üyeleri' : 'Katil'}
                </h3>
                ${killersHtml}
            </div>

            ${proofNarrativeHtml}
            
            <div style="background: white; padding: 2rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #ddd; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                <h3 style="color: #8b0000; font-weight: 700; margin-bottom: 1rem; font-size: 1.3rem; display: flex; align-items: center; gap: 0.5rem;">
                    Motif
                </h3>
                <p style="color: #333; line-height: 1.6; margin: 0; font-size: 1.05rem;">${solution.motive}</p>
            </div>
            
            <div style="background: white; padding: 2rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #ddd; box-shadow: 0 2px 10px rgba(0,0,0,0.1);">
                <h3 style="color: #8b0000; font-weight: 700; margin-bottom: 1.5rem; font-size: 1.3rem; display: flex; align-items: center; gap: 0.5rem;">
                    Yöntem ve Olayların Gelişimi
                </h3>
                <div style="text-align: left;">
                    ${methodHtml}
                </div>
            </div>

            ${scenarioHtml}

            ${contradictionHighlightsHtml}

            ${confessionHtml}

            ${finalNewsHtml}

            ${howCouldWeKnowHtml}
            
            ${evidenceFeedbackHtml}
            
            <div style="background: linear-gradient(135deg, rgba(139, 0, 0, 0.1) 0%, rgba(139, 0, 0, 0.05) 100%); padding: 2rem; border-radius: 10px; margin: 2rem 0; border: 2px solid #8b0000; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.2);">
                <h3 style="color: #8b0000; font-weight: 700; margin-bottom: 1.5rem; font-size: 1.3rem; display: flex; align-items: center; gap: 0.5rem;">
                    Anahtar Deliller
                </h3>
                <div style="display: grid; gap: 1rem;">
                    ${solution.keyEvidence.map((ev, index) => {
            const checkResult = evidenceCheckResults[index];
            const isConnected = checkResult && checkResult.isConnected === true;
            return `
                        <div style="background: white; padding: 1.25rem; border-radius: 8px; border-left: 4px solid ${isConnected ? '#28a745' : checkResult && checkResult.isConnected === false ? '#dc3545' : '#8b0000'}; box-shadow: 0 2px 8px rgba(0,0,0,0.1); display: flex; gap: 1rem; align-items: start;">
                            <div style="background: ${isConnected ? '#28a745' : checkResult && checkResult.isConnected === false ? '#dc3545' : '#8b0000'}; color: white; width: 2rem; height: 2rem; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-weight: 700; flex-shrink: 0; font-size: 0.9rem;">${isConnected ? 'OK' : checkResult && checkResult.isConnected === false ? 'X' : index + 1}</div>
                            <div style="color: #333; line-height: 1.6; flex: 1; font-size: 1rem;">${ev} ${isConnected ? '<span style="color: #28a745; font-weight: 600;">OK - Doğru ilişkilendirildi</span>' : checkResult && checkResult.isConnected === false ? '<span style="color: #dc3545; font-weight: 600;">X - İlişkilendirilmedi</span>' : ''}</div>
                        </div>
                    `;
        }).join('')}
                </div>
            </div>
            
            <div style="text-align: center; margin-top: 2rem; padding-top: 2rem; border-top: 2px solid #ddd; display: flex; gap: 1rem; justify-content: center; flex-wrap: wrap;">
                <button data-action="show-other-suspects" style="padding: 1rem 2rem; font-size: 1.1rem; font-weight: 600; background: linear-gradient(135deg, #6c757d 0%, #5a6268 100%); color: white; border: none; border-radius: 8px; cursor: pointer; box-shadow: 0 4px 15px rgba(108, 117, 125, 0.3); transition: transform 0.3s ease, box-shadow 0.3s ease;" onmouseover="this.style.transform='translateY(-2px)'; this.style.boxShadow='0 6px 20px rgba(108, 117, 125, 0.4)';" onmouseout="this.style.transform='translateY(0)'; this.style.boxShadow='0 4px 15px rgba(108, 117, 125, 0.3)';">Peki Diğerleri?</button>
                <button data-action="show-epilog" style="padding: 1rem 2rem; font-size: 1.1rem; font-weight: 600; background: linear-gradient(135deg, #495057 0%, #343a40 100%); color: white; border: none; border-radius: 8px; cursor: pointer; box-shadow: 0 4px 15px rgba(73, 80, 87, 0.3); transition: transform 0.3s ease, box-shadow 0.3s ease;" onmouseover="this.style.transform='translateY(-2px)'; this.style.boxShadow='0 6px 20px rgba(73, 80, 87, 0.4)';" onmouseout="this.style.transform='translateY(0)'; this.style.boxShadow='0 4px 15px rgba(73, 80, 87, 0.3)';">Vaka Sonrası (Epilog)</button>
                <a href="./index.html" class="btn-primary" style="text-decoration: none; display: inline-block; padding: 1rem 2.5rem; font-size: 1.1rem; font-weight: 600; background: linear-gradient(135deg, #8b0000 0%, #a00000 100%); color: white; border-radius: 8px; box-shadow: 0 4px 15px rgba(139, 0, 0, 0.3); transition: transform 0.3s ease, box-shadow 0.3s ease;" onmouseover="this.style.transform='translateY(-2px)'; this.style.boxShadow='0 6px 20px rgba(139, 0, 0, 0.4)';" onmouseout="this.style.transform='translateY(0)'; this.style.boxShadow='0 4px 15px rgba(139, 0, 0, 0.3)';">Ana Sayfaya Dön</a>
            </div>
        `;
        showModal('Tebrikler', html, true);
    } else {
        const selectedNames = selectedKillers.map(id => {
            const suspect = caseData.suspects.find(s => s.id === id);
            return suspect ? (suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`) : id;
        }).join(', ');

        showModal(
            'Yanlış Tahmin',
            `<p style="margin: 1rem 0; color: #1a1a1a; font-weight: 500;">Seçiminiz: <strong style="color: #8b0000; font-weight: 700;">${selectedNames || 'Yok'}</strong></p><p style="margin: 1rem 0; color: #1a1a1a; font-weight: 500;">Bu kombinasyon dosyayı kapatmıyor. Delil zincirini ve zaman çizelgesini yeniden kurun.</p>`
        );
    }
}

// Show modal
function showModal(title, content, isSolution = false) {
    const modalOverlay = document.getElementById('modal-overlay');
    const modalBody = document.getElementById('modal-body');
    const modalContent = document.querySelector('.modal-content');
    const modalHtml = /<[^>]+>/.test(content) ? content : `<p class="modal-copy__plain">${content}</p>`;

    // Add solution-modal class if it's a solution modal
    if (isSolution && modalContent) {
        modalContent.classList.add('solution-modal');
    } else if (modalContent) {
        modalContent.classList.remove('solution-modal');
    }

    modalBody.innerHTML = `
        <div class="modal-shell ${isSolution ? 'modal-shell--solution' : ''}">
            ${isSolution ? '' : `<div class="modal-title-bar"><p class="modal-title-kicker">Dosya Notu</p><h3>${title}</h3></div>`}
            <div class="modal-copy">${modalHtml}</div>
            ${isSolution ? '' : `
            <div class="modal-actions">
                <button class="btn-primary" onclick="closeModal()">Kapat</button>
            </div>
            `}
        </div>
    `;

    modalOverlay.style.display = 'flex';
}

// Show warning modal
function showWarningModal(title, content, onConfirm) {
    const modalOverlay = document.getElementById('modal-overlay');
    const modalBody = document.getElementById('modal-body');

    modalBody.innerHTML = `
        <div class="warning-modal modal-shell">
            <div class="warning-icon">âš ï¸</div>
            <div class="modal-title-bar modal-title-bar--warning">
                <p class="modal-title-kicker">Kritik Uyarı</p>
                <h3>${title}</h3>
            </div>
            <div class="modal-copy">${content}</div>
            <div class="modal-actions">
                <button class="btn-secondary" onclick="closeModal()">İptal</button>
                <button class="btn-primary" onclick="confirmWarning()">Devam Et</button>
            </div>
        </div>
    `;

    modalOverlay.style.display = 'flex';

    // Store confirm callback
    window.confirmWarning = () => {
        closeModal();
        if (onConfirm) onConfirm();
    };
}

// Close modal
function closeModal() {
    const modalOverlay = document.getElementById('modal-overlay');
    const modalContent = document.querySelector('.modal-content');

    // Remove solution-modal class when closing
    if (modalContent) {
        modalContent.classList.remove('solution-modal');
    }

    modalOverlay.style.display = 'none';
}

// Setup event listeners
function setupEventListeners() {
    // Tab navigation
    const navLinks = document.querySelectorAll('.nav-link');
    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const targetTab = link.getAttribute('data-tab');
            switchTab(targetTab);
        });
    });

    // Notes auto-save
    const notesTextarea = document.getElementById('notes-textarea');
    if (notesTextarea) {
        notesTextarea.addEventListener('input', saveNotes);
    }

    // Close modal on overlay click
    const modalOverlay = document.getElementById('modal-overlay');
    if (modalOverlay) {
        modalOverlay.addEventListener('click', (e) => {
            if (e.target === modalOverlay) {
                closeModal();
            }
        });
    }

    // Event Delegation - Handle all data-action buttons
    document.addEventListener('click', (e) => {
        // Single killer custom cards: always handle via delegation (works with cloned/dynamic sections).
        const killerCard = e.target.closest('.single-killer-card');
        if (killerCard) {
            e.preventDefault();

            const selectedValue = killerCard.dataset.value || '';
            const cardsContainer = killerCard.closest('.single-killer-cards');
            if (cardsContainer) {
                cardsContainer.querySelectorAll('.single-killer-card').forEach((btn) => {
                    btn.classList.remove('selected');
                });
            }
            killerCard.classList.add('selected');

            // Keep all killer selects in sync for existing submit logic.
            document.querySelectorAll('#killer-select').forEach((selectEl) => {
                selectEl.value = selectedValue;
            });
            return;
        }

        // Use closest to handle clicks on child elements (e.g., text nodes, spans)
        const actionElement = e.target.closest('[data-action]');
        const action = actionElement ? actionElement.getAttribute('data-action') : null;
        if (!action) return;

        switch (action) {
            case 'close-suspect-detail':
                e.preventDefault();
                closeSuspectDetail();
                break;
            case 'show-add-connection-modal':
                e.preventDefault();
                showAddConnectionModal();
                break;
            case 'clear-notes':
                e.preventDefault();
                clearNotes();
                break;
            case 'export-notes':
                e.preventDefault();
                exportNotes();
                break;
            case 'submit-solution':
                e.preventDefault();
                submitSolution();
                break;
            case 'close-modal':
                e.preventDefault();
                closeModal();
                break;
            case 'close-puzzle-modal':
                e.preventDefault();
                closePuzzleModal();
                break;
            case 'close-connection-modal':
                e.preventDefault();
                closeConnectionModal();
                break;
            case 'save-connection':
                e.preventDefault();
                saveConnection();
                break;
            case 'close-cross-examination-modal':
                e.preventDefault();
                closeCrossExaminationModal();
                break;
            case 'switch-tab-overview':
                e.preventDefault();
                switchTab('overview');
                setTimeout(() => { window.scrollTo({ top: document.body.scrollHeight, behavior: 'smooth' }); }, 300);
                break;
            case 'switch-tab-notes':
                e.preventDefault();
                switchTab('notes');
                break;
            case 'switch-tab-btk':
                e.preventDefault();
                switchTab('btk');
                break;
            case 'switch-tab-board':
                e.preventDefault();
                switchTab('board');
                break;
            case 'switch-tab-solution':
                e.preventDefault();
                switchTab('solution-section');
                break;
            case 'clear-board':
                e.preventDefault();
                clearVisualBoard();
                break;
            case 'toggle-connection-mode':
                e.preventDefault();
                toggleConnectionMode();
                break;
            case 'show-other-suspects':
                e.preventDefault();
                e.stopPropagation();
                showOtherSuspectsModal();
                break;
            case 'show-epilog':
                e.preventDefault();
                e.stopPropagation();
                showEpilogModal();
                break;
        }
    });

    // Event Delegation - Handle suspect cards (data-suspect-id)
    const suspectsList = document.getElementById('suspects-list');
    if (suspectsList) {
        suspectsList.addEventListener('click', (e) => {
            const suspectCard = e.target.closest('.suspect-card[data-suspect-id]');
            if (suspectCard) {
                const suspectId = suspectCard.getAttribute('data-suspect-id');
                const suspect = caseData?.suspects?.find(s => s.id === suspectId);
                if (suspect) {
                    showSuspectDetail(suspect);
                }
            }
        });
    }

    // Event Delegation - Handle evidence cards (data-evidence-id)
    const evidenceGrid = document.getElementById('evidence-grid');
    if (evidenceGrid) {
        evidenceGrid.addEventListener('click', (e) => {
            const evidenceCard = e.target.closest('.evidence-card[data-evidence-id]');
            if (evidenceCard) {
                const evidenceId = evidenceCard.getAttribute('data-evidence-id');
                const evidence = caseData?.evidence?.find(ev => ev.id === evidenceId);
                if (evidence) {
                    if (evidenceCard.classList.contains('locked')) {
                        const canOpenPuzzle = askEvidenceUnlockQuestion(evidence);
                        if (canOpenPuzzle) {
                            showEvidencePuzzle(evidence);
                        }
                    } else {
                        showEvidenceDetail(evidence);
                    }
                }
            }
        });
    }

    // Event Delegation - Handle BTK suspect cards (data-btk-suspect-id)
    const btkSuspectsList = document.getElementById('btk-suspects-list');
    if (btkSuspectsList) {
        btkSuspectsList.addEventListener('click', (e) => {
            const suspectCard = e.target.closest('.btk-suspect-card[data-btk-suspect-id]');
            if (suspectCard) {
                // Check if locked
                if (suspectCard.classList.contains('btk-locked')) {
                    const lockKey = suspectCard.getAttribute('data-lock-key');
                    if (lockKey && lockedItems[lockKey]) {
                        const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);
                        showModal('Kilitli ðŸ”’', `Bu şüpheli için görüşme kayıtları ${remainingSeconds} saniye daha kilitli. Lütfen bekleyin.`);
                    }
                    return;
                }

                const suspectId = suspectCard.getAttribute('data-btk-suspect-id');
                const suspect = caseData?.suspects?.find(s => s.id === suspectId);
                if (suspect) {
                    showBTKRequest(suspect);
                }
            }
        });
    }

    // Event Delegation - Handle Cross Examination suspect cards
    const crossExamSuspectsList = document.getElementById('cross-exam-suspects-list');
    if (crossExamSuspectsList) {
        crossExamSuspectsList.addEventListener('click', (e) => {
            const suspectCard = e.target.closest('.cross-exam-suspect-card[data-cross-exam-suspect-id]');
            if (!suspectCard) return;

            const suspectId = suspectCard.getAttribute('data-cross-exam-suspect-id');
            const suspect = caseData?.suspects?.find(s => s.id === suspectId);
            if (suspect) {
                showCrossExaminationRequestTab(suspect);
            }
        });
    }

    // Event Delegation - Handle Cross Examination options
    const crossExamRequestOptions = document.getElementById('cross-exam-request-options');
    if (crossExamRequestOptions) {
        crossExamRequestOptions.addEventListener('click', (e) => {
            const optionDiv = e.target.closest('.cross-exam-option[data-cross-exam-option-approach]');
            if (!optionDiv || optionDiv.classList.contains('disabled')) return;

            const approach = optionDiv.getAttribute('data-cross-exam-option-approach');
            const suspectId = optionDiv.getAttribute('data-cross-exam-option-suspect-id');
            if (approach && suspectId) {
                handleCrossExamTabOption(approach, suspectId, optionDiv);
            }
        });
    }

    // Event Delegation - Handle BTK options (data-btk-option-index)
    const btkRequestOptions = document.getElementById('btk-request-options');
    if (btkRequestOptions) {
        btkRequestOptions.addEventListener('click', (e) => {
            const optionDiv = e.target.closest('.btk-option[data-btk-option-index]');
            if (optionDiv) {
                const isCorrect = optionDiv.getAttribute('data-btk-is-correct') === 'true';
                const suspectId = optionDiv.getAttribute('data-btk-suspect-id');
                handleBTKOption(isCorrect, suspectId, optionDiv);
            }
        });
    }

    // Event Delegation - Handle BTK already unlocked cards
    document.addEventListener('click', (e) => {
        if (e.target.closest('.btk-suspect-card[data-action="btk-already-unlocked"]')) {
            e.preventDefault();
            showModal('Bilgi', 'Bu şüphelinin görüşme kayıtları zaten açılmış. Görüşmeler sekmesinden inceleyebilirsiniz.');
            switchTab('conversations');
        }
    });

    // Event Delegation - Handle Adli Tıp report cards (data-report-type-id)
    const adliTipReportsList = document.getElementById('adli-tip-reports-list');
    if (adliTipReportsList) {
        adliTipReportsList.addEventListener('click', (e) => {
            // Don't handle clicks on buttons - they have their own handlers
            if (e.target.closest('button[data-action="view-report"]')) {
                return;
            }

            const reportCard = e.target.closest('.adli-tip-report-card[data-report-type-id]');
            if (!reportCard) return;

            const reportTypeId = reportCard.getAttribute('data-report-type-id');

            // Check if locked
            const lockKey = `adli-tip-${reportTypeId}`;
            if (isItemLocked(lockKey)) {
                const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);
                showModal('Kilitli', `Bu rapor ${remainingSeconds} saniye daha kilitli. Lütfen bekleyin.`);
                return;
            }

            // Check if unlocked - if yes, show report directly
            if (unlockedReports[reportTypeId]) {
                showReportByTypeId(reportTypeId);
                return;
            }

            // Find report type from generateReportTypes() instead of caseData.reports
            const reportTypes = generateReportTypes();
            const reportType = reportTypes.find(rt => rt.id === reportTypeId);

            if (reportType) {
                showAdliTipRequest(reportType);
            }
        });
    }

    // Event Delegation - Handle Adli Tıp options (data-adli-tip-option-index)
    const adliTipRequestOptions = document.getElementById('adli-tip-request-options');
    if (adliTipRequestOptions) {
        adliTipRequestOptions.addEventListener('click', (e) => {
            const optionDiv = e.target.closest('.adli-tip-option[data-adli-tip-option-index]');
            if (optionDiv) {
                const isCorrect = optionDiv.getAttribute('data-adli-tip-is-correct') === 'true';
                const reportTypeId = optionDiv.getAttribute('data-adli-tip-report-type-id');
                handleAdliTipOption(isCorrect, reportTypeId, optionDiv);
            }
        });
    }

    // Event Delegation - Handle view report button (data-action="view-report")
    document.addEventListener('click', (e) => {
        if (e.target.getAttribute('data-action') === 'view-report') {
            e.preventDefault();
            const reportTypeId = e.target.getAttribute('data-report-type-id');
            if (reportTypeId) {
                showReportByTypeId(reportTypeId);
            }
        }
    });

    // Event Delegation - Handle cross-examination buttons (data-cross-examination-approach)
    document.addEventListener('click', (e) => {
        // Check if clicked element or parent has the attribute
        const approachButton = e.target.closest('[data-cross-examination-approach]');
        if (approachButton) {
            const approach = approachButton.getAttribute('data-cross-examination-approach');
            const suspectId = approachButton.getAttribute('data-cross-examination-suspect-id');
            if (approach && suspectId) {
                e.preventDefault();
                e.stopPropagation();
                selectCrossExaminationApproach(approach, suspectId);
            }
        }
    });

    // Event Delegation - Handle connection deletion (data-delete-connection-index)
    document.addEventListener('click', (e) => {
        const deleteIndex = e.target.getAttribute('data-delete-connection-index');
        if (deleteIndex !== null) {
            e.preventDefault();
            deleteConnection(parseInt(deleteIndex));
        }
    });

    // Event Delegation - Handle evidence connection actions (data-evidence-connection-action)
    document.addEventListener('click', (e) => {
        const action = e.target.getAttribute('data-evidence-connection-action');
        const evidenceId = e.target.getAttribute('data-evidence-id');
        if (action && evidenceId) {
            e.preventDefault();
            if (action === 'save') {
                saveEvidenceConnection(evidenceId);
            } else if (action === 'remove') {
                removeEvidenceConnection(evidenceId);
            }
        }
    });

    // Event Delegation - Handle puzzle answers (data-puzzle-answer)
    document.addEventListener('click', (e) => {
        const answer = e.target.getAttribute('data-puzzle-answer');
        if (answer !== null) {
            e.preventDefault();
            checkPuzzleAnswer(answer);
        }
    });

    // Event Delegation - Handle terminal IP selection (data-terminal-ip)
    document.addEventListener('click', (e) => {
        const ip = e.target.getAttribute('data-terminal-ip');
        if (ip) {
            e.preventDefault();
            selectTerminalIP(ip);
        }
    });

    // Event Delegation - Handle jigsaw puzzle check (data-jigsaw-check)
    document.addEventListener('click', (e) => {
        if (e.target.getAttribute('data-jigsaw-check') !== null) {
            e.preventDefault();
            checkJigsawPuzzle();
        }
    });

    // Event Delegation - Handle reset progress (data-reset-progress)
    document.addEventListener('click', (e) => {
        if (e.target.getAttribute('data-reset-progress') !== null) {
            e.preventDefault();
            resetProgress();
        }
    });

    // Event Delegation - Handle evidence note deletion (data-delete-evidence-note)
    document.addEventListener('click', (e) => {
        const noteId = e.target.getAttribute('data-delete-evidence-note');
        if (noteId) {
            e.preventDefault();
            deleteEvidenceNote(noteId);
        }
    });
}

// Switch tab
function switchTab(tabId) {
    // Play tab change sound effect
    playSoundEffect('tab-change', 0.4);
    activeTabId = tabId;

    // Hide all tabs
    document.querySelectorAll('.tab-content').forEach(tab => {
        tab.classList.remove('active');
    });

    // Remove active class from all nav links
    document.querySelectorAll('.nav-link').forEach(link => {
        link.classList.remove('active');
    });

    // Show selected tab
    const selectedTab = document.getElementById(tabId);
    if (selectedTab) {
        selectedTab.classList.add('active');
    }

    // Add active class to clicked nav link
    const clickedLink = document.querySelector(`[data-tab="${tabId}"]`);
    if (clickedLink) {
        clickedLink.classList.add('active');
    }

    // If switching to conversations tab, remove new notification
    if (tabId === 'conversations') {
        removeConversationNotification();
    }

    // If switching to BTK tab, start timer for locked cards
    if (tabId === 'btk') {
        startBTKLockTimers();
    }

    // If switching to board tab, initialize visual board
    if (tabId === 'board') {
        const visualBoard = document.getElementById('visual-board');
        const boardItems = visualBoard ? visualBoard.querySelectorAll('.board-item') : [];
        if (boardItems.length === 0) {
            setTimeout(() => {
                initializeVisualBoard();
            }, 100);
        } else {
            setTimeout(() => {
                drawConnections();
            }, 100);
        }
    }

    // If switching to notes tab, populate notes sections
    if (tabId === 'notes') {
        setTimeout(() => {
            populateSuspectNotes();
            populateConnectionNotes();
            renderDecisionPreview();
        }, 100);
    }

    if (tabId === 'solution-section') {
        setTimeout(() => {
            renderDecisionPreview();
            populateSolutionForm();
        }, 100);
    }

    updateCaseCommandDeck();
}

// Notes functionality
function saveNotes() {
    const notes = document.getElementById('notes-textarea').value;
    localStorage.setItem(`case-notes-${currentCase}`, notes);
    renderDecisionPreview();
    queueViewerProgressSync();
}

function loadNotes() {
    const savedNotes = localStorage.getItem(`case-notes-${currentCase}`);
    if (savedNotes && document.getElementById('notes-textarea')) {
        document.getElementById('notes-textarea').value = savedNotes;
    }
}

function renderDecisionPreview() {
    const notesPreviewEl = document.getElementById('decision-notes-preview');
    const boardPreviewEl = document.getElementById('decision-board-preview');
    const readinessStatusEl = document.getElementById('decision-readiness-status');
    const readinessDetailEl = document.getElementById('decision-readiness-detail');
    const evidenceStatusEl = document.getElementById('decision-evidence-status');
    const evidenceDetailEl = document.getElementById('decision-evidence-detail');
    const nextStepEl = document.getElementById('decision-next-step');
    const nextStepDetailEl = document.getElementById('decision-next-step-detail');

    if (!notesPreviewEl && !boardPreviewEl && !readinessStatusEl) return;

    renderInvestigationOverview();
    renderProsecutorBrief();

    const fullNotes = (localStorage.getItem(`case-notes-${currentCase}`) || '').replace(/\s+/g, ' ').trim();

    if (notesPreviewEl) {
        if (fullNotes) {
            const previewLimit = 220;
            notesPreviewEl.textContent = fullNotes.length > previewLimit
                ? `${fullNotes.slice(0, previewLimit).trim()}...`
                : fullNotes;
        } else {
            notesPreviewEl.textContent = 'Henüz not eklenmedi. Notlarım sekmesinde gözlemlerini yazabilirsin.';
        }
    }

    if (boardPreviewEl) {
        const boardSnapshot = getBoardProgressSnapshot();
        const savedBoardItems = boardSnapshot.savedBoardItems;
        const savedVisualConnections = boardSnapshot.savedVisualConnections;
        const savedConnectionNotes = boardSnapshot.savedConnectionNotes;

        const validBoardItemIds = Object.keys(savedBoardItems).filter((itemId) => itemId.startsWith('suspect-') || itemId.startsWith('evidence-'));
        const placedCardCount = validBoardItemIds.length;
        const visualConnectionCount = savedVisualConnections.length;
        const noteConnectionCount = savedConnectionNotes.length;
        const suspectCount = caseData?.suspects?.length || 0;
        const evidenceCount = caseData?.evidence?.length || 0;

        const escapeHtml = (value) => String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');

        const getBoardItemLabel = (itemId) => {
            if (itemId.startsWith('suspect-')) {
                const suspectId = itemId.replace('suspect-', '');
                const suspect = caseData?.suspects?.find((s) => s.id === suspectId);
                return suspect ? `${suspect.firstName} ${suspect.lastName}` : 'Bilinmeyen şüpheli';
            }

            if (itemId.startsWith('evidence-')) {
                const evidenceId = itemId.replace('evidence-', '');
                const evidence = caseData?.evidence?.find((ev) => ev.id === evidenceId);
                return evidence ? evidence.title : 'Bilinmeyen delil';
            }

            return itemId;
        };

        const seenConnections = new Set();
        const uniqueConnections = (savedVisualConnections || []).filter((connection) => {
            if (!connection || !connection.from || !connection.to) return false;
            const key = [connection.from, connection.to].sort().join('::');
            if (seenConnections.has(key)) return false;
            seenConnections.add(key);
            return true;
        });

        const connectionItemsMarkup = uniqueConnections
            .map((connection) => {
                const fromLabel = getBoardItemLabel(connection.from);
                const toLabel = getBoardItemLabel(connection.to);
                return `<li class="decision-connection-item"><strong>${escapeHtml(fromLabel)}</strong><span class="decision-link-sep"> ile </span><strong>${escapeHtml(toLabel)}</strong><span class="decision-link-sep"> </span><span class="decision-link-word">bağlantılı</span>.</li>`;
            })
            .join('');

        boardPreviewEl.innerHTML = `
            <div class="decision-connection-stats">
                <p><strong>Kart Yerleşimi:</strong> ${placedCardCount} / ${suspectCount + evidenceCount}</p>
                <p><strong>Görsel Bağlantı:</strong> ${visualConnectionCount}</p>
                <p><strong>Yazılı Bağlantı Notu:</strong> ${noteConnectionCount}</p>
            </div>
            <div class="decision-connections-box">
                ${connectionItemsMarkup
                    ? `<ul class="decision-connection-list">${connectionItemsMarkup}</ul>`
                    : '<p class="decision-connections-empty">Henüz bağlantı kurulmadı. Dedektif Panosu sekmesinde Bağlantı Modu ile iki kartı birleştir.</p>'}
            </div>
        `;
    }

    if (readinessStatusEl || evidenceStatusEl || nextStepEl) {
        const progressState = getInvestigationProgressState();
        const totalEvidence = Array.isArray(caseData?.evidence) ? caseData.evidence.length : 0;
        const totalReports = Array.isArray(caseData?.reports) ? caseData.reports.length : 0;
        const readinessScore = Math.min(4, progressState.stageIndex + (progressState.boardConnections >= 2 ? 1 : 0));

        if (readinessStatusEl) {
            const readinessTitle = ['Dosya yeni açıldı', 'İlk tablo kuruluyor', 'Kanıtlar toplanıyor', 'Karar için güçlü temel var', 'Karar verilebilir durumda'][readinessScore] || 'Dosya yeni açıldı';
            readinessStatusEl.textContent = readinessTitle;
        }

        if (readinessDetailEl) {
            readinessDetailEl.textContent = `${progressState.evidence}/${totalEvidence} delil, ${progressState.reports}/${totalReports} rapor ve ${progressState.boardConnections} bağlantı kararını destekliyor.`;
        }

        if (evidenceStatusEl) {
            evidenceStatusEl.textContent = progressState.boardConnections >= 2
                ? 'Deliller şüphelilerle ilişkilendirildi'
                : 'Deliller henüz yeterince bağlanmadı';
        }

        if (evidenceDetailEl) {
            evidenceDetailEl.textContent = progressState.boardConnections >= 2
                ? 'Pano üzerinde kurulan bağlantılar, kararını anlatırken olay akışını daha net savunmanı sağlar.'
                : 'Şüpheli, delil ve rapor bağlantıları arttıkça karar ekranı daha güçlü hale gelir.';
        }

        if (nextStepEl || nextStepDetailEl) {
            let nextStepTitle = 'Önce bir çalışma teorisi yaz';
            let nextStepDetail = 'Notlarım sekmesinde katilin nedeni, yöntemi ve seni ikna eden başlıca delilleri kısa biçimde topla.';

            if (fullNotes.length >= 80 && progressState.boardConnections < 2) {
                nextStepTitle = 'Şimdi bağlantıları güçlendir';
                nextStepDetail = 'Şüpheli, delil ve rapor kartlarını birbirine bağlayarak anlatımındaki boşlukları kapat.';
            } else if (progressState.boardConnections >= 2 && progressState.reports < Math.max(1, Math.ceil(totalReports * 0.4))) {
                nextStepTitle = 'Rapor desteğini artır';
                nextStepDetail = 'Adli Tıp bölümünden birkaç rapor daha açarak kararını teknik olarak güçlendir.';
            } else if (readinessScore >= 3) {
                nextStepTitle = 'Kararını tamamla';
                nextStepDetail = 'Artık katil, motivasyon, yöntem ve kanıt zincirini tek akışta anlatabilecek durumdasın.';
            }

            if (nextStepEl) nextStepEl.textContent = nextStepTitle;
            if (nextStepDetailEl) nextStepDetailEl.textContent = nextStepDetail;
        }
    }

    updateCaseCommandDeck();
}

function clearNotes() {
    if (confirm('Tüm notlarınızı (şüpheli notları, serbest notlar ve delil notları) silmek istediğinize emin misiniz? Bu işlem geri alınamaz!')) {
        // Clear free notes
        const notesTextarea = document.getElementById('notes-textarea');
        if (notesTextarea) {
            notesTextarea.value = '';
            localStorage.removeItem(`case-notes-${currentCase}`);
        }

        // Clear all suspect notes
        if (caseData && caseData.suspects) {
            caseData.suspects.forEach(suspect => {
                const key = `suspect-note-${currentCase}-${suspect.id}`;
                localStorage.removeItem(key);
            });
        }

        // Clear evidence notes
        evidenceNotes = [];
        localStorage.removeItem(`evidence-notes-${currentCase}`);

        // Clear connection notes
        connectionNotes = [];
        localStorage.removeItem(`connection-notes-${currentCase}`);

        // Clear evidence connections
        evidenceConnections = [];
        localStorage.removeItem(`evidence-connections-${currentCase}`);

        // Reload notes display
        populateSuspectNotes();
        loadEvidenceNotes();
        renderDecisionPreview();

        showModal('Başarılı', 'Tüm notlarınız silindi.');
    }
}

function exportNotes() {
    // Export all notes (suspect notes + free notes + evidence notes)
    exportSuspectNotes();
}

// Make functions globally accessible
window.clearNotes = clearNotes;
window.exportNotes = exportNotes;

// Make slide functions global immediately (before DOMContentLoaded)
// This ensures onclick handlers in HTML can find them
if (typeof window !== 'undefined') {
    window.goToPreviousSlide = function () {
        if (typeof currentSlideIndex !== 'undefined' && currentSlideIndex > 0 && typeof slides !== 'undefined' && slides.length > 0) {
            showSlide(currentSlideIndex - 1);
        }
    };

    window.goToNextSlide = function () {
        if (typeof currentSlideIndex !== 'undefined' && typeof slides !== 'undefined' && slides.length > 0) {
            if (currentSlideIndex < slides.length - 1) {
                showSlide(currentSlideIndex + 1);
            }
        }
    };

    window.startGame = function () {
        const slidesOverlay = document.getElementById('start-slides-overlay');
        const startScreen = document.getElementById('start-screen');
        const optionalBtn = document.getElementById('optional-start-btn');

        if (slidesOverlay) {
            slidesOverlay.style.display = 'none';
        }
        if (startScreen) {
            startScreen.style.display = 'none';
        }
        if (optionalBtn) {
            optionalBtn.style.display = 'block';
        }

        // Main header and content are already visible, just make sure
        const mainHeader = document.getElementById('main-header');
        const mainContent = document.getElementById('main-content');
        if (mainHeader) {
            mainHeader.style.display = 'block';
        }
        if (mainContent) {
            mainContent.style.display = 'block';
        }
    };

    window.closeSlides = function () {
        const slidesOverlay = document.getElementById('start-slides-overlay');
        const optionalBtn = document.getElementById('optional-start-btn');

        if (slidesOverlay) {
            slidesOverlay.style.display = 'none';
        }
        if (optionalBtn) {
            optionalBtn.style.display = 'block';
        }
    };

}

// === YENİ ÖZELLİKLER ===

// Locked items (60 second lock after wrong answer)
let lockedItems = {}; // Format: { 'btk-suspectId': timestamp, 'adli-tip-reportId': timestamp }

// Load locked state from localStorage
function loadLockedState() {
    // Try new key first, then fallback to old key for backward compatibility
    let savedUnlocked = localStorage.getItem(`unlocked-conversations-${currentCase}`);
    if (!savedUnlocked) {
        // Try old key format
        savedUnlocked = localStorage.getItem(`unlockedConversations_${currentCase}`);
        // If found in old format, migrate to new format
        if (savedUnlocked) {
            localStorage.removeItem(`unlockedConversations_${currentCase}`);
        }
    }

    const savedReports = localStorage.getItem(`unlocked-reports-${currentCase}`) || localStorage.getItem(`unlockedReports_${currentCase}`);
    const savedEvidence = localStorage.getItem(`unlocked-evidence-${currentCase}`) || localStorage.getItem(`unlockedEvidence_${currentCase}`);
    const savedEvidenceNotes = localStorage.getItem(`evidence-notes-${currentCase}`);
    const savedLockedItems = localStorage.getItem(`locked-items-${currentCase}`);

    if (savedUnlocked) {
        try {
            unlockedConversations = JSON.parse(savedUnlocked);
        } catch (e) {
            console.error('Error parsing unlocked conversations:', e);
            unlockedConversations = {};
        }
        // Save in new format
        saveLockedState();
    }

    if (savedReports) {
        try {
            unlockedReports = JSON.parse(savedReports);
        } catch (e) {
            console.error('Error parsing unlocked reports:', e);
            unlockedReports = {};
        }
    }

    if (savedEvidence) {
        try {
            unlockedEvidence = JSON.parse(savedEvidence);
        } catch (e) {
            console.error('Error parsing unlocked evidence:', e);
            unlockedEvidence = {};
        }
    }

    if (savedEvidenceNotes) {
        try {
            evidenceNotes = JSON.parse(savedEvidenceNotes);
        } catch (e) {
            console.error('Error parsing evidence notes:', e);
            evidenceNotes = [];
        }
    }

    if (savedLockedItems) {
        try {
            lockedItems = JSON.parse(savedLockedItems);
            // Check if locks have expired (60 seconds)
            const now = Date.now();
            Object.keys(lockedItems).forEach(key => {
                if (now - lockedItems[key] > 60000) {
                    delete lockedItems[key];
                }
            });
            saveLockedState();
        } catch (e) {
            console.error('Error parsing locked items:', e);
            lockedItems = {};
        }
    }
}

// Check if item is locked
function isItemLocked(itemKey) {
    if (!lockedItems[itemKey]) return false;
    const now = Date.now();
    if (now - lockedItems[itemKey] > 60000) {
        delete lockedItems[itemKey];
        saveLockedState();
        return false;
    }
    return true;
}

// Lock item for 60 seconds
function lockItem(itemKey) {
    lockedItems[itemKey] = Date.now();
    saveLockedState();
}

// Save locked state to localStorage
function saveLockedState() {
    localStorage.setItem(`unlocked-conversations-${currentCase}`, JSON.stringify(unlockedConversations));
    localStorage.setItem(`unlocked-reports-${currentCase}`, JSON.stringify(unlockedReports));
    localStorage.setItem(`unlocked-evidence-${currentCase}`, JSON.stringify(unlockedEvidence));
    localStorage.setItem(`evidence-notes-${currentCase}`, JSON.stringify(evidenceNotes));
    localStorage.setItem(`locked-items-${currentCase}`, JSON.stringify(lockedItems));
    queueViewerProgressSync();
}

// Populate Cross Examination menu
function populateCrossExaminationMenu() {
    const suspectsList = document.getElementById('cross-exam-suspects-list');
    if (!suspectsList || !caseData || !caseData.suspects) return;

    const menuConfig = caseData.crossExaminationMenu || {};
    const solvedLabel = menuConfig.solvedLabel || 'İpucu alındı';
    const pendingLabel = menuConfig.pendingLabel || 'Sorgu bekliyor';
    const progressState = getInvestigationProgressState();

    renderSectionIntelSummary('cross-exam-section-summary', [
        {
            label: 'Baskı Hattı',
            value: `${progressState.crossExaminations} sorgu tamamlandı`,
            text: 'Şüpheli baskısı, BTK ve delil hattı güçlendikçe yeni sorgu başlıkları açar.'
        },
        {
            label: 'Kanıt Desteği',
            value: `${progressState.boardConnections} bağlantı`,
            text: 'Sorgu sonucu ne kadar çok farklı yüzeyle desteklenirse final o kadar ikna edici olur.'
        },
        {
            label: 'Sonraki Adım',
            value: getNextCheckpoint(progressState)?.title || 'Final aşaması',
            text: getRevealHint('cross', progressState)
        }
    ]);

    suspectsList.innerHTML = '';

    caseData.suspects.forEach((suspect, index) => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const suspectCard = document.createElement('div');
        const pressureState = getSuspectPressureState(suspect);
        const revealLimit = getRevealLimit('btk');
        const isVisible = index < revealLimit;
        suspectCard.className = `cross-exam-suspect-card ${isVisible ? '' : 'cross-exam-suspect-card--deferred'}`;
        suspectCard.setAttribute('data-cross-exam-suspect-id', suspect.id);

        const solved = isCrossExaminationUsed(suspect.id);
        if (!isVisible) {
            suspectCard.removeAttribute('data-cross-exam-suspect-id');
            suspectCard.innerHTML = buildPremiumEmptyState({
                eyebrow: 'Baskı Hattı Kilitli',
                title: fullName,
                text: getRevealHint('cross', progressState),
                items: ['Önce birkaç iletişim veya delil hattı aç.', 'Ardından bu şüpheli için baskı kuran detay sorular görünür olur.']
            });
        } else {
            suspectCard.innerHTML = solved
                ? `<h4>${fullName} âœ…</h4><p class="cross-exam-status">${solvedLabel}</p><p class="cross-exam-status">${pressureState.title}</p>`
                : `<h4>${fullName}</h4><p class="cross-exam-status">${pendingLabel}</p><p class="cross-exam-status">${pressureState.title}</p>`;
        }

        suspectsList.appendChild(suspectCard);
    });
}

function showCrossExaminationRequestTab(suspect) {
    const requestForm = document.getElementById('cross-exam-request-form');
    const requestTitle = document.getElementById('cross-exam-request-title');
    const requestQuestion = document.getElementById('cross-exam-request-question');
    const requestOptions = document.getElementById('cross-exam-request-options');
    const resultBox = document.getElementById('cross-exam-result');
    if (!requestForm || !requestTitle || !requestQuestion || !requestOptions || !resultBox) return;

    const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
    const personality = getSuspectPersonality(suspect);
    const effectiveApproach = getEffectiveApproach(personality);
    const isUsed = isCrossExaminationUsed(suspect.id);
    let savedInfo = loadSuspectAdditionalInfo(suspect.id);
    const menuConfig = caseData.crossExaminationMenu || {};
    const pressureState = getSuspectPressureState(suspect);

    requestTitle.textContent = `${fullName} - ${menuConfig.titleSuffix || 'Çapraz Sorgu'}`;
    requestQuestion.textContent = menuConfig.questionText || 'Bu şüpheli için en doğru sorgu yaklaşımı hangisi?';

    const caseSpecificOptions = getCaseSpecificCrossExamOptions(currentCase);
    const optionPool = caseSpecificOptions
        || (Array.isArray(menuConfig.options) && menuConfig.options.length > 0
            ? menuConfig.options
            : [
                { approach: 'agresif', text: '⚔️ Sorgu A: Sert gir. Kontrolü ele al. Kaçamak cevaplara izin verme.' },
                { approach: 'empatik', text: '🤝 Sorgu B: Sakinleş. Yanına çek. Direnci düşürüp konuştur.' },
                { approach: 'mantiksal', text: '🧩 Sorgu C: Tutarlılık testi. Kronolojiyi kur, çelişkiye kilitlen.' }
            ]);

    const randomizedOptions = randomizeAnswers(optionPool);

    requestOptions.innerHTML = `
        <div class="pressure-brief">
            <span class="pressure-brief__eyebrow">Kısa Özet</span>
            <h4 class="pressure-brief__title">${pressureState.title}</h4>
            <p class="pressure-brief__text">${pressureState.text}</p>
            <ul class="pressure-brief__checks">
                ${pressureState.checks.map((item) => `<li class="${item.met ? 'is-met' : ''}">${item.met ? 'Açık' : 'Bekliyor'} • ${item.label}</li>`).join('')}
            </ul>
        </div>
        ${randomizedOptions.map(opt => `
        <div class="cross-exam-option ${isUsed ? 'disabled' : ''}" 
             data-cross-exam-option-approach="${opt.approach}"
             data-cross-exam-option-suspect-id="${suspect.id}"
             ${isUsed ? 'aria-disabled="true"' : ''}>
            ${opt.text}
        </div>
    `).join('')}`;

    requestForm.style.display = 'block';

    if (isUsed) {
        const personalizedSavedInfo = resolveCorrectCrossExamMessage(
            suspect,
            null,
            getEffectiveApproach(getSuspectPersonality(suspect))
        );
        if (personalizedSavedInfo) {
            savedInfo = personalizedSavedInfo;
            saveSuspectAdditionalInfo(suspect.id, savedInfo);
        }

        resultBox.style.display = 'block';
        resultBox.innerHTML = `
            <div class="cross-exam-result-card solved">
                <h4>🗣️ ${fullName} Yanıtı</h4>
                <p>${savedInfo || (menuConfig.completedFallbackText || 'Bu şüpheliden alınan yanıt burada görüntülenir.')}</p>
            </div>
        `;
        return;
    }

    resultBox.style.display = 'none';
    resultBox.innerHTML = '';
    requestForm.setAttribute('data-effective-approach', effectiveApproach);
}

function handleCrossExamTabOption(approach, suspectId, optionElement) {
    const suspect = caseData?.suspects?.find(s => s.id === suspectId);
    const resultBox = document.getElementById('cross-exam-result');
    const requestOptions = document.getElementById('cross-exam-request-options');
    const requestForm = document.getElementById('cross-exam-request-form');
    if (!suspect || !resultBox || !requestOptions || !requestForm) return;

    if (isCrossExaminationUsed(suspectId)) {
        return;
    }

    const effectiveApproach = requestForm.getAttribute('data-effective-approach') || getEffectiveApproach(getSuspectPersonality(suspect));
    const isCorrect = approach === effectiveApproach;
    const menuConfig = caseData.crossExaminationMenu || {};

    const fallbackWrong = getSuspectCrossExaminationPersonaLine(suspect, 'wrongApproach') || menuConfig.wrongApproachText || 'Sorgu tonu nedeniyle şüpheli kapandı ve yeni bilgi vermedi.';
    const response = isCorrect
        ? getCrossExaminationResponse(suspect, approach, 'statement', suspectId, effectiveApproach)
        : { type: 'locked', message: fallbackWrong };

    const clueText = isCorrect
        ? resolveCorrectCrossExamMessage(suspect, response, effectiveApproach)
        : (menuConfig.wrongResultText || 'Bu sorgudan ipucu alınamadı. Şüpheli savunmaya geçti.');

    markCrossExaminationUsed(suspectId);
    saveSuspectAdditionalInfo(suspectId, clueText);

    requestOptions.querySelectorAll('.cross-exam-option').forEach(opt => {
        opt.classList.add('disabled');
    });

    if (optionElement) {
        optionElement.classList.add(isCorrect ? 'correct' : 'wrong');
    }

    resultBox.style.display = 'block';
    resultBox.innerHTML = `
        <div class="cross-exam-result-card ${isCorrect ? 'correct' : 'wrong'}">
            <h4>${isCorrect ? `🗣️ ${suspect.firstName} Yanıtı` : (menuConfig.wrongTitle || '❌ Sorgu başarısız')}</h4>
            <p>${clueText}</p>
        </div>
    `;

    populateCrossExaminationMenu();
}

function resolveCorrectCrossExamMessage(suspect, response, effectiveApproach) {
    const caseSpecificResponse = getCaseSpecificCrossExamResponse(suspect, effectiveApproach);
    if (caseSpecificResponse) {
        return caseSpecificResponse;
    }

    if (response && response.message && !isInterrogatorStyleMessage(response.message)) {
        return response.message;
    }

    return buildCrossExamFallbackHint(suspect);
}

function getCaseSpecificCrossExamOptions(caseId) {
    const map = {
        vaka1: [
            { approach: 'agresif', text: '⚔️ Sorgu A: Sert gir. Kontrolü ele al. Kaçamak cevapları kes, "şimdi/burada" diye netleştir.' },
            { approach: 'empatik', text: '🤝 Sorgu B: Sakinleş. Güven ver. "Anlamaya çalışıyorum" çizgisinde konuştur, direnci kır.' },
            { approach: 'mantiksal', text: '🧩 Sorgu C: Tutarlılık testi. İfadeyi fırtına gecesi kronolojisine oturt, çelişkiye kilitlen.' }
        ],
        vaka2: [
            { approach: 'agresif', text: '⚔️ Sorgu A: Sert gir. Hastane hattında kontrolü al. "Hangi dakika, hangi kapı" diye sıkıştır.' },
            { approach: 'empatik', text: '🤝 Sorgu B: Sakinleş. Panik baskısını kabul edip konuştur. Saklanan bağlantıyı kendi ağzıyla al.' },
            { approach: 'mantiksal', text: '🧩 Sorgu C: Tutarlılık testi. Kamera-kart-serum-morg zincirini aynı zaman çizgisine oturt, kopan noktaya kilitlen.' }
        ],
        vaka3: [
            { approach: 'agresif', text: '⚔️ Sorgu A: Sert gir. Gala gecesi rotayı daralt. "Şimdi/ burada" dışına taşan cevabı anında kes.' },
            { approach: 'empatik', text: '🤝 Sorgu B: Sakinleş. Güven kur. İtibar baskısını kabul edip konuşma direncini düşür.' },
            { approach: 'mantiksal', text: '🧩 Sorgu C: Tutarlılık testi. Kulis-otopark-HTS akışını kronolojiye diz, çatışan dakikaya kilitlen.' }
        ]
    };

    return map[caseId] || null;
}

function buildCrossExamFallbackHint(suspect) {
    if (!suspect) {
        return 'İpuçları zayıf ama kayda değer: zaman çizelgesinde bir boşluk var.';
    }

    const firstName = suspect.firstName || 'Şüpheli';
    const motiveText = (suspect.motive || '').trim();
    if (motiveText) {
        return `${firstName} açık bir itirafta bulunmadı; ancak motivasyon hattı net: ${motiveText}. Bu hattı zaman kayıtlarıyla çaprazlayın.`;
    }

    const statementText = (suspect.statement && suspect.statement.content) ? String(suspect.statement.content) : '';
    const shortStatement = extractFirstMeaningfulSentence(statementText);
    if (shortStatement) {
        return `${firstName} yeni bir isim vermedi ama su ayrinti kritik: ${shortStatement}`;
    }

    const questions = (suspect.statement && Array.isArray(suspect.statement.questions)) ? suspect.statement.questions : [];
    const firstAnswer = questions.find(q => q && q.answer && String(q.answer).trim());
    if (firstAnswer) {
        const shortAnswer = extractFirstMeaningfulSentence(String(firstAnswer.answer));
        if (shortAnswer) {
            return `${firstName} dogrudan acilmadi; yine de su ifade zaman/rota analizi icin ipucu veriyor: ${shortAnswer}`;
        }
    }

    return `${firstName} savunmada kaldi ama cevap ritminde tutarsizlik var; olay saatlerindeki konumunu tekrar caprazlayin.`;
}

function extractFirstMeaningfulSentence(text) {
    if (!text || typeof text !== 'string') return '';

    const normalized = text
        .replace(/\r\n/g, '\n')
        .replace(/\n+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();

    if (!normalized) return '';

    const parts = normalized.split(/[.!?]/).map(part => part.trim()).filter(Boolean);
    if (!parts.length) return '';

    const candidate = parts.find(part => part.length > 24) || parts[0];
    if (!candidate) return '';

    return `${candidate}.`;
}

function getCaseSpecificCrossExamResponse(suspect, effectiveApproach) {
    if (!suspect || !caseData) return null;
    const menuConfig = caseData.crossExaminationMenu || {};
    const suspectResponsesMap = menuConfig.suspectResponses || {};
    const suspectResponses = suspectResponsesMap[suspect.id];
    if (!suspectResponses) return null;

    return suspectResponses[effectiveApproach] || suspectResponses.default || null;
}

function isInterrogatorStyleMessage(text) {
    if (!text || typeof text !== 'string') return true;

    const normalized = text.toLowerCase();
    const interrogatorFragments = [
        'biliyorum',
        'anlatman gerekiyor',
        'anlatman lazım',
        'netleştirmen şart',
        'bu düğüm çözülmüyor',
        'o kısmı netleştirmen',
        'açık söylemen lazım'
    ];

    return interrogatorFragments.some(fragment => normalized.includes(fragment));
}

function isGenericCrossExamSummary(text) {
    if (!text || typeof text !== 'string') return true;

    const normalized = text.toLowerCase();
    const genericFragments = [
        'net bir itirafta bulunmadı',
        'doğrudan çökmedi',
        'kesin sonuç vermiyor',
        'yardım ediyor',
        'şüpheyi',
        'eleme yapmayı kolaylaştıran'
    ];

    return genericFragments.some(fragment => normalized.includes(fragment));
}

function refreshCrossExamCacheFromCaseData() {
    if (!caseData || !Array.isArray(caseData.suspects)) return;

    caseData.suspects.forEach((suspect) => {
        if (!isCrossExaminationUsed(suspect.id)) return;
        const personality = getSuspectPersonality(suspect);
        const effectiveApproach = getEffectiveApproach(personality);
        const latestText = getCaseSpecificCrossExamResponse(suspect, effectiveApproach);
        if (latestText && typeof latestText === 'string' && latestText.trim()) {
            saveSuspectAdditionalInfo(suspect.id, latestText.trim());
        }
    });
}

function resetCrossExaminationTabView() {
    const requestForm = document.getElementById('cross-exam-request-form');
    const resultBox = document.getElementById('cross-exam-result');
    const suspectSelection = document.querySelector('.cross-exam-suspect-selection');

    if (requestForm) requestForm.style.display = 'none';
    if (resultBox) {
        resultBox.style.display = 'none';
        resultBox.innerHTML = '';
    }
    if (suspectSelection) suspectSelection.style.display = 'block';
}

// Populate BTK interface
function populateBTK() {
    const btkSuspectsList = document.getElementById('btk-suspects-list');
    if (!btkSuspectsList || !caseData || !caseData.suspects) return;

    const progressState = getInvestigationProgressState();

    renderSectionIntelSummary('btk-section-summary', [
        {
            label: 'Hazır Profiller',
            value: `${progressState.conversations}/${caseData.suspects.length} şüpheli`,
            text: 'Tüm şüpheliler burada listelenir. İstediğiniz kişiden iletişim kaydı talep edebilirsiniz.'
        },
        {
            label: 'Toplam Kayıt',
            value: `${caseData.suspects.length} profil`,
            text: 'İletişim kayıtları soruşturma ilerlemesine göre saklanmaz; seçim size bırakılır.'
        },
        {
            label: 'Kullanım',
            value: 'Şüpheli seç',
            text: 'Kartı açın, gerekçeyi seçin ve görüşmeleri doğrudan inceleyin.'
        }
    ]);

    btkSuspectsList.innerHTML = '';

    // Check if BTK lock is disabled
    const btkLockEnabled = localStorage.getItem('btkLockEnabled');
    const isBTKLockDisabled = btkLockEnabled === 'false';

    // If lock is disabled, automatically unlock all conversations
    if (isBTKLockDisabled) {
        caseData.suspects.forEach(suspect => {
            unlockedConversations[suspect.id] = true;
        });
        // Save to localStorage using consistent key
        saveLockedState();
    }

    caseData.suspects.forEach((suspect) => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const suspectCard = document.createElement('div');
        suspectCard.className = 'btk-suspect-card';

        // Check if already unlocked
        const isUnlocked = unlockedConversations[suspect.id] || false;

        // Check if locked
        const lockKey = `btk-${suspect.id}`;
        const isLocked = isItemLocked(lockKey);

        suspectCard.setAttribute('data-btk-suspect-id', suspect.id);

        if (isUnlocked) {
            suspectCard.innerHTML = `
                <div class="btk-suspect-card__body">
                    <div class="btk-suspect-card__header-row">
                        <h4>${fullName}</h4>
                        <span class="btk-suspect-card__state btk-suspect-card__state--open">Açık</span>
                    </div>
                    <p class="btk-suspect-card__note">Görüşmeler açıldı. Kayıtları artık inceleyebilirsiniz.</p>
                </div>
            `;
            suspectCard.setAttribute('data-action', 'btk-already-unlocked');
            suspectCard.style.opacity = '1';
            suspectCard.style.cursor = 'pointer';
            suspectCard.classList.remove('btk-locked');
        } else if (isLocked) {
            const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);
            suspectCard.innerHTML = `
                <div class="btk-suspect-card__body">
                    <div class="btk-suspect-card__header-row">
                        <h4>${fullName}</h4>
                        <span class="btk-suspect-card__state btk-suspect-card__state--locked">Bekle</span>
                    </div>
                    <p class="btk-locked-message" style="font-size: 0.85rem; color: #e74c3c; margin-top: 0.5rem; font-weight: 700;">🔒 Şifreli - <span class="btk-timer">${remainingSeconds}</span> saniye</p>
                </div>
            `;
            suspectCard.classList.add('btk-locked');
            suspectCard.style.opacity = '0.7';
            suspectCard.style.cursor = 'not-allowed';
            suspectCard.setAttribute('data-lock-key', lockKey);
            suspectCard.setAttribute('data-action', 'btk-locked');
        } else {
            suspectCard.innerHTML = `
                <div class="btk-suspect-card__body">
                    <div class="btk-suspect-card__header-row">
                        <h4>${fullName}</h4>
                        <span class="btk-suspect-card__state btk-suspect-card__state--ready">Hazır</span>
                    </div>
                    <p class="btk-suspect-card__note">İletişim kaydını açmak için doğru gerekçeyi verin.</p>
                </div>
            `;
            suspectCard.style.opacity = '1';
            suspectCard.style.cursor = 'pointer';
            suspectCard.classList.remove('btk-locked');
        }

        btkSuspectsList.appendChild(suspectCard);
    });

    // Start timer updates for locked cards
    startBTKLockTimers();
}

// Start timer updates for locked BTK cards
let btkTimerInterval = null;

function startBTKLockTimers() {
    // Clear existing interval
    if (btkTimerInterval) {
        clearInterval(btkTimerInterval);
    }

    // Update every second
    btkTimerInterval = setInterval(() => {
        const lockedCards = document.querySelectorAll('.btk-suspect-card.btk-locked');

        if (lockedCards.length === 0) {
            // No locked cards, stop timer
            if (btkTimerInterval) {
                clearInterval(btkTimerInterval);
                btkTimerInterval = null;
            }
            return;
        }

        lockedCards.forEach(card => {
            const lockKey = card.getAttribute('data-lock-key');
            if (!lockKey || !lockedItems[lockKey]) {
                // Lock expired, refresh BTK
                populateBTK();
                return;
            }

            const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);

            if (remainingSeconds <= 0) {
                // Lock expired, refresh BTK
                delete lockedItems[lockKey];
                saveLockedState();
                populateBTK();
                return;
            }

            // Update timer display
            const timerElement = card.querySelector('.btk-timer');
            if (timerElement) {
                timerElement.textContent = remainingSeconds;
            }
        });
    }, 1000);
}

// Show BTK request form
function showBTKRequest(suspect) {
    const requestForm = document.getElementById('btk-request-form');
    const requestTitle = document.getElementById('btk-request-title');
    const requestQuestion = document.getElementById('btk-request-question');
    const requestOptions = document.getElementById('btk-request-options');
    const suspectSelection = document.querySelector('.btk-suspect-selection');

    if (!requestForm || !requestTitle || !requestQuestion || !requestOptions) return;

    // Check if BTK lock is disabled
    const btkLockEnabled = localStorage.getItem('btkLockEnabled');
    const isBTKLockDisabled = btkLockEnabled === 'false';

    // If lock is disabled, automatically unlock
    if (isBTKLockDisabled) {
        unlockedConversations[suspect.id] = true;
        saveLockedState();
        showModal('Başarılı', 'GSM kayıtları ve WhatsApp konuşmaları açıldı. Görüşmeler sekmesinden inceleyebilirsiniz.');
        populateBTK();
        populateConversations();
        return;
    }

    // Check if already unlocked
    if (unlockedConversations[suspect.id]) {
        showModal('Bilgi', 'Bu şüphelinin görüşme kayıtları zaten açılmış. Görüşmeler sekmesinden inceleyebilirsiniz.');
        return;
    }

    // Check if locked
    const lockKey = `btk-${suspect.id}`;
    if (isItemLocked(lockKey)) {
        const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);
        showModal('Kilitli', `Bu şüpheli için görüşme kayıtları ${remainingSeconds} saniye daha kilitli. Lütfen bekleyin.`);
        return;
    }

    const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;

    requestTitle.textContent = `${fullName} - İletişim Kaydı Talebi`;

    // Generate case-specific question - Check if caseData has btkPuzzles (new approach)
    let questionText = 'Bu kayıtlara neden ihtiyacınız var? Bize bir gerekçe vermeniz gerekiyor. BTK olarak, herhangi bir şüpheli hakkında iletişim kaydı talep ettiğinizde, bunun neden gerekli olduğunu açıklamanız şarttır.';

    if (caseData.btkPuzzles && Array.isArray(caseData.btkPuzzles)) {
        const puzzle = caseData.btkPuzzles.find(p => p.suspectId === suspect.id);
        if (puzzle && puzzle.question) {
            questionText = puzzle.question;
        }
    }

    requestQuestion.textContent = `${questionText} Somut bir saat aralığı, beyan çelişkisi ya da belirli bir temas zinciri göstermeyen talepler reddedilir.`;

    // Generate options (customized per case/suspect)
    let options = generateBTKOptions(suspect);
    options = balanceOptionLengthBias(options);
    // Randomize answer positions (never position 0)
    options = randomizeAnswers(options);

    requestOptions.innerHTML = '';
    options.forEach((option, index) => {
        const optionDiv = document.createElement('div');
        optionDiv.className = 'btk-option';
        optionDiv.setAttribute('data-btk-option-index', index);
        optionDiv.setAttribute('data-btk-suspect-id', suspect.id);
        optionDiv.setAttribute('data-btk-is-correct', option.isCorrect);
        optionDiv.textContent = option.text;
        requestOptions.appendChild(optionDiv);
    });

    if (suspectSelection) suspectSelection.style.display = 'none';
    requestForm.style.display = 'block';
}

// Helper function to randomize answer positions (never position 0)
function randomizeAnswers(options) {
    if (!options || options.length === 0) return options;

    // Find the correct answer
    const correctIndex = options.findIndex(opt => opt.isCorrect);
    if (correctIndex === -1) return options;

    // Remove correct answer from array
    const correctOption = options[correctIndex];
    const otherOptions = options.filter((_, i) => i !== correctIndex);

    // Random position between 1 and 3 (never 0)
    const randomPosition = Math.floor(Math.random() * 3) + 1;

    // Insert correct answer at random position
    const randomized = [...otherOptions];
    randomized.splice(randomPosition, 0, correctOption);

    return randomized;
}

// Reduce answer-length bias so correct options are not obvious by being longer
function balanceOptionLengthBias(options) {
    if (!Array.isArray(options) || options.length < 2) return options;

    const normalizedOptions = options.map(option => ({ ...option }));
    const maxAllowedDiff = 8;
    const lengths = normalizedOptions.map(option => (option.text || '').trim().length);
    const currentMax = Math.max(...lengths);
    const currentMin = Math.min(...lengths);

    if (currentMax - currentMin <= maxAllowedDiff) return normalizedOptions;

    const neutralContinuations = [
        'Bu ihtimali netleştirmek için bağlantılı verilerin de doğrulanması gerekir.',
        'Bu şüphenin olay akışıyla tutarlılığı ayrıca kontrol edilmelidir.',
        'Bu değerlendirme tek başına yeterli olmayabilir, ek bulgularla desteklenmelidir.',
        'Bu satır tek başına kesinlik üretmez; diğer kayıtlarla birlikte okunmalıdır.'
    ];

    let cycleIndex = 0;
    const targetMinLength = currentMax - maxAllowedDiff;

    normalizedOptions.forEach(option => {
        let updatedText = (option.text || '').trim();
        let guard = 0;

        while (updatedText.length < targetMinLength && guard < 10) {
            const continuation = neutralContinuations[cycleIndex % neutralContinuations.length];
            updatedText = /[.!?]$/.test(updatedText)
                ? `${updatedText} ${continuation}`
                : `${updatedText}. ${continuation}`;
            cycleIndex += 1;
            guard += 1;
        }

        option.text = updatedText;
    });

    return normalizedOptions;
}

function normalizeSingleCorrectOptionSet(options, contextLabel = 'BTK') {
    if (!Array.isArray(options) || options.length === 0) return [];

    const normalizedOptions = options.map((option) => ({
        ...option,
        isCorrect: option?.isCorrect === true
    }));

    const correctIndexes = normalizedOptions
        .map((option, index) => option.isCorrect ? index : -1)
        .filter((index) => index >= 0);

    if (correctIndexes.length === 1) {
        return normalizedOptions;
    }

    console.warn(`[${contextLabel}] Beklenen tek doğru cevap koşulu bozuldu.`, {
        correctCount: correctIndexes.length,
        options: normalizedOptions
    });

    const fallbackCorrectIndex = correctIndexes.length > 0 ? correctIndexes[0] : 0;

    return normalizedOptions.map((option, index) => ({
        ...option,
        isCorrect: index === fallbackCorrectIndex
    }));
}

// Generate BTK options (customize per case and suspect)
function generateBTKOptions(suspect) {
    let options;

    if (!caseData || !suspect) {
        // Fallback options - Genel ve ipucu vermeyen
        options = [
            { text: 'Genel bir soruşturma kapsamında tüm şüphelilerin kayıtlarını talep ediyoruz.', isCorrect: false },
            { text: 'Şüphelinin telefon numarasını bulduk ve kayıtları kontrol etmek istiyoruz.', isCorrect: false },
            { text: 'Şüphelinin maktul ile son görüşen kişi olduğunu tespit ettik. Bu görüşmenin detaylarını incelememiz gerekiyor.', isCorrect: true },
            { text: 'Şüphelinin ifadesinde çelişkiler var ve olay anında nerede olduğunu net bir şekilde açıklayamadı. Görüşme kayıtları ile ifadesini doğrulamak istiyoruz.', isCorrect: false }
        ];
        return normalizeSingleCorrectOptionSet(options, 'BTK fallback');
    }

    // NEW: Check if caseData has btkPuzzles array (new data-driven approach)
    if (caseData.btkPuzzles && Array.isArray(caseData.btkPuzzles)) {
        const puzzle = caseData.btkPuzzles.find(p => p.suspectId === suspect.id);
        if (puzzle && puzzle.options) {
            return normalizeSingleCorrectOptionSet(puzzle.options, `BTK ${suspect.id}`);
        }
    }

    // FALLBACK: Old approach - case-specific hardcoded options (for backward compatibility)
    // Vaka1: Yalıdaki Fırtına - Ziya Karam
    if (currentCase === 'vaka1') {
        const suspectId = suspect.id;

        // Sema Karam - Eş, Elif Soykan ile ilişki, miras, Digoksin (GÖRÜŞMESİ VAR)
        if (suspectId === 'sema-karam') {
            return [
                {
                    text: 'Elif Soykan\'ı kıskandığı için onu tehdit edip etmediğini kontrol etmek istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesindeki 11 saatlik (20:00 - 07:15) alibisinde bir boşluk var. Bu uzun süre boyunca odasında olduğunu teyit etmemiz gerekiyor.',
                    isCorrect: true
                },
                {
                    text: 'Miras alacağını doğruladı; bu konuda şüpheli bir görüşmesi olup olmadığını araştırıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde bahsettiği Digoksin ilacıyla ilgili şüpheli bir görüşme yapmış olabilir.',
                    isCorrect: false
                }
            ];
        }

        // Burak Demir - Yeğen, tefeciler, borçlar, vasiyetname (GÖRÜŞMESİ VAR - Tefeciler)
        if (suspectId === 'burak-demir') {
            return [
                {
                    text: 'Amcasıyla vasiyetname yüzünden kavga etti. Bu sinirle birini arayıp plan yapmış olabilir.',
                    isCorrect: false
                },
                {
                    text: 'Saat 23:00\'te Dr. Aras\'ı gördüğünü söyledi. Bu alibiyi doğrulamak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde tefeciler tarafından tehdit edildiğini açıkça itiraf etti. Bu tehditlerin boyutunu anlamalıyız.',
                    isCorrect: true
                },
                {
                    text: 'Sema ile ilişkisi olduğu iddiasını yalanladı. Bu yalanı doğrulamak için kayıtları istiyoruz.',
                    isCorrect: false
                }
            ];
        }

        // Fatma Demir - Yeğen karısı, Serkan Yavuz, tefeciler, yalıya erişim (KATİL - GÖRÜŞMESİ YOK)
        if (suspectId === 'fatma-demir') {
            return [
                {
                    text: 'Avukat Serkan Yavuz ile ilişkisi olduğu iddiasını yalanladı. Bu konuyu araştırmak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Alibisi çelişkili. Hem \'komşuma (Ayşe) çıktım\' diyor hem de fırtına yüzünden \'yola çıkmak imkansızdı\' diyor. Bu seyahat iddiasını doğrulamalıyız.',
                    isCorrect: true
                },
                {
                    text: 'İfadesindeki \'Kan tutar da beni\' sözü şüpheli. Olayla ilgisi olup olmadığını araştırmak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Eşinin (Burak) mirastan men edilecek olması nedeniyle Ziya Bey\'i aramış olabilir.',
                    isCorrect: false
                }
            ];
        }

        // Elif Soykan - Sanatçı, vasiyetname, vazo parçaları (GÖRÜŞMESİ VAR - Sema, Dr. Aras)
        if (suspectId === 'elif-soykan') {
            return [
                {
                    text: 'Sahte vazo hakkında Dr. Aras ile konuştuğunu söyledi. Bu konudaki diğer konuşmalarını arıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Sema Karam ile \'veliaht\' meselesi yüzünden kavga etmiş olabilir.',
                    isCorrect: false
                },
                {
                    text: 'Maktulle 22:00\'de tartıştığını ve sonrasında odasından çıkmadığını iddia ediyor. Bu alibiyi doğrulamak için sinyal kayıtları gerekiyor.',
                    isCorrect: true
                },
                {
                    text: 'Tefecilerle veya sahte evrakla ilgisi olduğu iddialarını reddetti. Bunu doğrulamak istiyoruz.',
                    isCorrect: false
                }
            ];
        }

        // Dr. Aras Bulut - Doktor, havan ve tokmak, vazo parçaları (GÖRÜŞMESİ VAR - Elif, Can Özkan)
        if (suspectId === 'aras-bulut') {
            return [
                {
                    text: 'Maktulün onu \'geçmişini ortaya çıkarmakla\' tehdit ettiğini söyledi. Bu tehditle ilgili birini aramış olabilir.',
                    isCorrect: false
                },
                {
                    text: 'Kütüphanede unuttuğu havan ve tokmakla ilgili şüpheli bir durum olabilir.',
                    isCorrect: false
                },
                {
                    text: 'Maktulün 00:30\'da hayatta olduğunu iddia etti. Bu kritik iddiayı destekleyecek bir sinyal verisi arıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde saat 23:00 (Burak\'ı görme) ile 00:30 (Ziya\'yı duyma) arasında ne yaptığı belirsiz. Bu zaman aralığındaki konumunu doğrulamamız gerekiyor.',
                    isCorrect: true
                }
            ];
        }

        // Ayşe Yılmaz - Temizlikçi, Fatma Demir'in komşusu, Digoksin reçetesi (GÖRÜŞMESİ YOK)
        if (suspectId === 'ayse-temizlikci' || suspectId === 'ayse-yilmaz') {
            return [
                {
                    text: 'Cebinde şüpheli bir Digoksin reçetesi bulundu. Bu ilacı araştırmak için bir arama yapmış olabilir.',
                    isCorrect: false
                },
                {
                    text: 'Şüpheli Fatma Demir için kritik bir alibi sağlıyor (\'Fatma bana uğradı\'). Her ikisinin de o an evde olup olmadığını doğrulamak için sinyal kayıtları şart.',
                    isCorrect: true
                },
                {
                    text: 'Hem reçeteyi hem de anahtarlarını \'unuttuğunu\' iddia ediyor. Bu unutkanlık iddiası şüpheli.',
                    isCorrect: false
                },
                {
                    text: 'Sema\'nın ilaç dolabını açık gördüğünü söyledi. Bu bilgiyi başkasıyla paylaşmış olabilir.',
                    isCorrect: false
                }
            ];
        }

        // Mehmet Çelik - Kahya (GÖRÜŞMESİ YOK)
        if (suspectId === 'mehmet-kahya' || suspectId === 'mehmet-celik') {
            return [
                {
                    text: 'Maktulü 19:30\'da son gören kişi. Yalıdan ayrıldıktan sonra şüpheli bir görüşme yapmış olabilir.',
                    isCorrect: false
                },
                {
                    text: 'İfadesi çelişkili. Yalıyı \'net göremediğini\' ama \'jeneratörün kesildiğini gördüğünü\' söylüyor. Lojmandaki alibisini teyit etmeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Temizlikçi Ayşe ile olan \'normal\' ilişkisinin detaylarını araştırmak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Jeneratörün 22:00\'de kesildiğini söyledi. Bu bilgiyi başkasıyla paylaşıp paylaşmadığını merak ediyoruz.',
                    isCorrect: false
                }
            ];
        }

        // Can Özkan - Müze Müdürü (GÖRÜŞMESİ VAR - Dr. Aras ile)
        if (suspectId === 'can-ozkan') {
            return [
                {
                    text: 'Olay gecesi evde olduğuna dair alibisini (eşi ve çocukları) teknolojik olarak doğrulamak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Sahte eser skandalını örtbas etmek için başka yetkililerle görüşmüş olabilir.',
                    isCorrect: false
                },
                {
                    text: 'İfadesi çelişkili. Saat 22:00\'de Dr. Aras\'la telefonda konuştuğunu, ancak aynı fırtınada Ziya\'yı arayamadığını iddia ediyor. Hatların durumunu teyit etmeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Maktulün koleksiyon bağışını garantiye almak için maktulü aramış olabilir.',
                    isCorrect: false
                }
            ];
        }

        // Serkan Yavuz - Avukat (GÖRÜŞMESİ YOK)
        if (suspectId === 'serkan-yavuz') {
            return [
                {
                    text: 'Fatma Demir ile ilişkisi olduğu iddiasını yalanladı. Bu konuyu araştırmak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Vasiyetname değişikliği hakkında diğer mirasçılarla (Burak vb.) konuşmuş olabilir.',
                    isCorrect: false
                },
                {
                    text: 'İddiası, Can Özkan\'ın \'hatlar çekmiyordu\' iddiasıyla çelişiyor. Saat 21:00\'de maktulle gerçekten görüşüp görüşmediğini teyit etmemiz gerekiyor.',
                    isCorrect: true
                },
                {
                    text: 'Tefecilerin tehditlerinden haberdar olup olmadığını kontrol etmek istiyoruz.',
                    isCorrect: false
                }
            ];
        }
    }

    // Kaldirilan Vaka: Akıllı Ev - Efe Kozanoğlu (Emre Kaya)
    if (currentCase === '__removed_case2__') {
        const suspectId = suspect.id;

        // Aslı Gökçe - Asistan, ATHENA erişim kodu
        if (suspectId === 'asli-gokce') {
            return [
                {
                    text: 'Olay gecesi eşiyle evde olduğunu iddia ediyor. Bu alibiyi doğrulamak için baz istasyonu kayıtlarını talep ediyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Mert Sönmez\'in, maktulle kavga ettikten hemen sonra teknik bilgisi olmayan size ATHENA hakkında neden bir e-posta gönderdiğini araştırmak istiyoruz.',
                    isCorrect: true
                },
                {
                    text: 'Maktulün dairesine giren ilk kişi o. Olay yerini değiştirip değiştirmediğini anlamak için olaydan hemen önceki görüşmelerine bakmalıyız.',
                    isCorrect: false
                },
                {
                    text: '"İnsülin kalemini" "garip" bulduğunu söyledi. Bu konuda başkalarıyla konuşup konuşmadığını merak ediyoruz.',
                    isCorrect: false
                }
            ];
        }

        // Mert Sönmez - Ortağı, ATHENA Ana Kodu, teknik erişim
        if (suspectId === 'mert-sonmez') {
            return [
                {
                    text: 'Maktulle "Bizi batıracaksın!" diye kavga etti. Bu kavganın hemen ardından yaptığı şüpheli görüşmeleri bulmak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde, teknik bilgisi olmayan asistana (Aslı) ATHENA hakkında bir e-posta gönderdiğini kabul etti. Bu şüpheli iletişimin içeriğini incelemeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Gece 02:00\'ye kadar laboratuvarda çalıştığına dair güçlü bir alibisi var. Bu alibinin doğru olup olmadığını kontrol etmeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde sistemde "arka kapı" olduğunu itiraf etti. Bu açığı kullanarak maktulün sistemine girip girmediğini araştırıyoruz.',
                    isCorrect: false
                }
            ];
        }

        // Levent Karahan - Avukat, vasiyet, ATHENA Ana Kodu
        if (suspectId === 'levent-karahan') {
            return [
                {
                    text: 'Maktulün vasiyetinde %40\'lık gizli bir mirasçı olduğunu biliyordu. Bu gizli mirasçıyla iletişim kurup kurmadığını araştırmak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Mert Sönmez ile birlikte "Ana Kod"u alacak kişiydi. Mert ile bu kod hakkında bir görüşme yapıp yapmadığını kontrol etmeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'Maktulü dairesine saat 20:00\'de bıraktığını iddia ediyor. Bu zamanlamayı baz istasyonu verileriyle doğrulamak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Maktulün "insülin kalemi" hakkında (Aslı\'nın "görmedim" ifadesine zıt olarak) "bazen beraber temin ederdik" dedi. Bu temin işlemiyle ilgili iletişim kayıtlarını arıyoruz.',
                    isCorrect: true
                }
            ];
        }

        // Selin Vural - Rakip, eski sevgili, dava
        if (suspectId === 'selin-vural') {
            return [
                {
                    text: 'Olay gecesi evinde olduğuna dair alibisini baz istasyonu kayıtlarıyla doğrulamak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Maktulün projesini ("Proje Griffin") çaldığını iddia ediyor. Bu dava ile ilgili maktulü tehdit edip etmediğini araştırıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Maktulün eski sevgilisi olarak, maktulün kişisel sırlarını biliyor olabilir. Bu sırlarla ilgili şantaj yapmış olabilir.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde, maktulle saat 21:58\'de (ölümden dakikalar önce) telefonda konuştuğunu itiraf etti. Bu kritik son görüşmenin dökümlerine ihtiyacımız var.',
                    isCorrect: true
                }
            ];
        }

        // Cem Aksoy - Eski çalışan, güvenlik uzmanı
        if (suspectId === 'cem-aksoy') {
            return [
                {
                    text: 'Maktul tarafından haksız yere işten çıkarıldığı için intikam amacıyla maktulü tehdit edip etmediğini araştırıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Alibisi yok (evde tek başınaydı). Olay saatlerinde nerede olduğunu baz istasyonu kayıtlarından tespit etmeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde, maktulü ATHENA sistemindeki bir güvenlik açığı konusunda uyardığını ancak Efe\'nin onu \'görmezden geldiğini\' iddia etti. Bu uyarıyı yaptığına dair (e-posta, mesaj vb.) kanıt arıyoruz.',
                    isCorrect: true
                },
                {
                    text: 'ATHENA sistemindeki bir açığı bildiğini iddia ediyor. Bu açığı kullanarak sisteme girmiş olabilir.',
                    isCorrect: false
                }
            ];
        }

        // Nilüfer Yıldız - İK Müdürü
        if (suspectId === 'nilufer-yildiz') {
            return [
                {
                    text: 'İfadesinde, maktulün ATHENA\'nın sesli komut sistemi için Emre Kaya\'nın sesini "demo kaydı" olarak kullandığını iddia etti. Bu çok spesifik ve teknik bir bilgi. Bu bilgiyi başka biriyle paylaşıp paylaşmadığını kontrol etmeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Mert ve Efe arasındaki şiddetli kavgaya tanık olmuş. Mert\'i korumak için yalan ifade verip vermediğini araştırıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Olay gecesi erkek arkadaşıyla olduğuna dair alibisini baz istasyonu kayıtlarıyla doğrulamak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Şirketteki işten çıkarmalar nedeniyle işini kaybetme korkusu yaşıyordu. Şirketle ilgili olumsuz bir görüşme yapmış olabilir.',
                    isCorrect: false
                }
            ];
        }

        // Emre Kaya - Eski Hacker (KATİL)
        if (suspectId === 'emre-kaya') {
            return [
                {
                    text: 'Maktul tarafından haksız yere işten çıkarıldığı için intikam amacıyla maktulü tehdit edip etmediğini araştırıyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadesinde, ATHENA\'daki sistem açığının özellikle "sesli komut sistemiyle" ilgili olduğunu ve kendisinin de "AI ses klonlama" uzmanı olduğunu belirtti. Bu iki kritik bilgiyi birleştiren araştırmalar veya görüşmeler yapmış olabilir.',
                    isCorrect: true
                },
                {
                    text: 'Alibisi yok (gece 01:00\'e kadar evde tek başınaydı). Olay saatlerinde (22:16 civarı) nerede olduğunu baz istasyonu kayıtlarından tespit etmeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'Nilüfer Yıldız\'ın ifadesine göre, Efe\'nin kendi ses kaydını demo olarak kullandığını biliyor olabilir. Bu konudaki iletişimlerini arıyoruz.',
                    isCorrect: false
                }
            ];
        }
    }

    // Default options for other cases
    if (!options) {
        options = [
            {
                text: 'Genel bir soruşturma kapsamında tüm şüphelilerin kayıtlarını talep ediyoruz.',
                isCorrect: false
            },
            {
                text: 'Şüphelinin telefon numarasını bulduk ve kayıtları kontrol etmek istiyoruz.',
                isCorrect: false
            },
            {
                text: 'Şüphelinin maktul ile son görüşen kişi olduğunu tespit ettik.',
                isCorrect: true
            },
            {
                text: 'Şüphelinin ifadesinde çelişkiler var, kayıtları doğrulamak istiyoruz.',
                isCorrect: false
            }
        ];
    }

    return options;
}

// Handle BTK option selection
function handleBTKOption(isCorrect, suspectId, optionElement) {
    const allOptions = document.querySelectorAll('.btk-option');
    allOptions.forEach(opt => {
        opt.style.pointerEvents = 'none';
        if (opt === optionElement) {
            if (isCorrect) {
                opt.classList.add('correct');
                // Play success sound effect
                playSoundEffect('puzzle-success', 0.6);
                // Unlock conversations for this suspect (this will also show notification)
                unlockConversations(suspectId);
                // Refresh BTK display to show unlocked status
                populateBTK();
                setTimeout(() => {
                    showModal('Başarılı! âœ…', 'GSM kayıtları ve WhatsApp konuşmaları başarıyla talep edildi. Görüşmeler sekmesinden inceleyebilirsiniz.');
                    // Reset form
                    const requestForm = document.getElementById('btk-request-form');
                    const suspectSelection = document.querySelector('.btk-suspect-selection');
                    if (requestForm) requestForm.style.display = 'none';
                    if (suspectSelection) suspectSelection.style.display = 'block';
                    // Refresh conversations
                    populateConversations();
                }, 1500);
            } else {
                opt.classList.add('incorrect');
                // Lock for 60 seconds
                const lockKey = `btk-${suspectId}`;
                lockItem(lockKey);
                setTimeout(() => {
                    showModal('Talep Reddedildi', 'Bu gerekçe yeterli bulunmadı. Daha net bir neden seçip 60 saniye sonra tekrar deneyin.');
                    // Reset form after delay
                    setTimeout(() => {
                        const requestForm = document.getElementById('btk-request-form');
                        const suspectSelection = document.querySelector('.btk-suspect-selection');
                        if (requestForm) requestForm.style.display = 'none';
                        if (suspectSelection) suspectSelection.style.display = 'block';
                        allOptions.forEach(opt => {
                            opt.classList.remove('correct', 'incorrect');
                            opt.style.pointerEvents = 'auto';
                        });
                    }, 2000);
                }, 1000);
            }
        }
    });
}

// Unlock conversations for a suspect
function unlockConversations(suspectId) {
    if (!unlockedConversations[suspectId]) {
        unlockedConversations[suspectId] = true;
        saveLockedState();
        // Show notification on conversations tab
        showConversationNotification();
        renderDecisionPreview();
        // Note: populateConversations() is called by the caller (handleBTKOption) to avoid double calls
    }
}

// Show notification badge on conversations tab
function showConversationNotification() {
    const conversationsTab = document.querySelector('[data-tab="conversations"]');
    if (!conversationsTab) return;

    // Remove existing notification if any
    let notificationBadge = conversationsTab.querySelector('.new-notification-badge');
    if (!notificationBadge) {
        notificationBadge = document.createElement('span');
        notificationBadge.className = 'new-notification-badge';
        conversationsTab.appendChild(notificationBadge);
    }

    // Trigger animation
    notificationBadge.style.animation = 'none';
    setTimeout(() => {
        notificationBadge.style.animation = 'pulse-notification 1s ease-in-out';
    }, 10);

    // Auto-remove after animation completes
    setTimeout(() => {
        if (notificationBadge.parentNode) {
            notificationBadge.style.opacity = '0';
            setTimeout(() => {
                if (notificationBadge.parentNode) {
                    notificationBadge.remove();
                }
            }, 500);
        }
    }, 2000);
}

// Remove conversation notification
function removeConversationNotification() {
    const conversationsTab = document.querySelector('[data-tab="conversations"]');
    if (!conversationsTab) return;

    const notificationBadge = conversationsTab.querySelector('.new-notification-badge');
    if (notificationBadge) {
        notificationBadge.style.opacity = '0';
        setTimeout(() => {
            if (notificationBadge.parentNode) {
                notificationBadge.remove();
            }
        }, 300);
    }
}

// Populate Adli Tıp interface
function populateAdliTip() {
    const reportsList = document.getElementById('adli-tip-reports-list');
    if (!reportsList || !caseData) return;

    const progressState = getInvestigationProgressState();
    reportsList.innerHTML = '';

    // Check if Adli Tıp lock is disabled
    const adliTipLockEnabled = localStorage.getItem('adliTipLockEnabled');
    const isAdliTipLockDisabled = adliTipLockEnabled === 'false';

    // Generate report types based on case
    const reportTypes = generateReportTypes();
    renderSectionIntelSummary('adli-tip-section-summary', [
        {
            label: 'Hazır Raporlar',
            value: `${progressState.reports}/${reportTypes.length} rapor`,
            text: 'Bu bölümdeki tüm rapor türleri baştan görünür. İstediğiniz raporu talep ederek açabilirsiniz.'
        },
        {
            label: 'Toplam Tür',
            value: `${reportTypes.length} rapor türü`,
            text: 'Rapor listesi saklanmaz; seçim yapıp doğrudan inceleme talebine geçebilirsiniz.'
        },
        {
            label: 'Kullanım',
            value: 'Rapor seç',
            text: 'Kartı açın, uygun gerekçeyi verin ve raporu doğrudan görüntüleyin.'
        }
    ]);

    // If lock is disabled, automatically unlock all reports
    if (isAdliTipLockDisabled) {
        reportTypes.forEach(reportType => {
            unlockedReports[reportType.id] = true;
        });
        // Save to localStorage
        localStorage.setItem(`unlockedReports_${currentCase}`, JSON.stringify(unlockedReports));
    }

    reportTypes.forEach((reportType) => {
        const reportCard = document.createElement('div');
        reportCard.className = 'adli-tip-report-card';

        // Check if unlocked
        const isUnlocked = unlockedReports[reportType.id];
        const lockKey = `adli-tip-${reportType.id}`;
        const isLocked = isItemLocked(lockKey);

        reportCard.setAttribute('data-report-type-id', reportType.id);

        if (isUnlocked) {
            // Always show "Raporu İncele" button for unlocked reports
            reportCard.innerHTML = `
                <h4>${reportType.title} (Açık)</h4>
                <p style="font-size: 0.85rem; color: #666; margin-top: 0.5rem;">${reportType.description || ''}</p>
                <div style="margin-top: 0.75rem; display: flex; align-items: center; gap: 0.5rem;">
                    <span style="color: #28a745; font-size: 1.2rem; font-weight: bold;">✓</span>
                    <span style="font-size: 0.75rem; color: #28a745; font-weight: 600;">Rapor açık</span>
                </div>
                <button class="btn-primary view-report-btn" data-action="view-report" data-report-type-id="${reportType.id}" style="margin-top: 0.75rem; padding: 0.5rem 1rem; font-size: 0.85rem; background: #28a745; border: none; border-radius: 5px; color: white; cursor: pointer; font-weight: 600; width: 100%;">
                    Raporu İncele
                </button>
            `;
            reportCard.style.opacity = '1';
            reportCard.style.cursor = 'default';
        } else if (isLocked) {
            const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);
            reportCard.innerHTML = `
                <h4>${reportType.title} (Kilitli)</h4>
                <p style="font-size: 0.85rem; color: #666; margin-top: 0.5rem;">${reportType.description || ''}</p>
                <p style="font-size: 0.75rem; color: #dc3545; margin-top: 0.5rem; font-weight: 600;">Kilitli - ${remainingSeconds} saniye sonra tekrar deneyebilirsiniz.</p>
            `;
            reportCard.style.opacity = '0.6';
            reportCard.style.cursor = 'not-allowed';
        } else {
            reportCard.innerHTML = `
                <h4>${reportType.title}</h4>
                <p style="font-size: 0.85rem; color: #666; margin-top: 0.5rem;">${reportType.description || ''}</p>
            `;
            reportCard.style.opacity = '1';
            reportCard.style.cursor = 'pointer';
        }

        reportsList.appendChild(reportCard);
    });
}

// Generate report types based on current case - only show reports that actually exist
function generateReportTypes() {
    if (!caseData || !caseData.reports) return [];

    // Map report types to display configurations
    const reportTypeConfig = {
        'autopsy': {
            id: 'autopsy',
            title: 'Otopsi Detay Raporu',
            description: 'Maktulün ölüm nedenini, yaralanmalarını ve fiziksel bulgularını inceler.',
            icon: ''
        },
        'toxicology': {
            id: 'toxicology',
            title: 'Toksikoloji Raporu',
            description: 'Kanda, mide içeriğinde ve vücut sıvılarında zehir, ilaç ve kimyasal madde analizi yapar.',
            icon: ''
        },
        'laboratory': {
            id: 'lab',
            title: 'Laboratuvar Analizi',
            description: 'Fiziksel delillerin (bardağa, kıyafetler, eşyalar) kimyasal, DNA ve parmak izi analizi.',
            icon: ''
        },
        'digital': {
            id: 'digital',
            title: 'Dijital Delil Analizi',
            description: 'Dijital cihazlar, ses kayıtları, e-postalar ve sistem loglarının teknik incelemesi.',
            icon: ''
        },
        'physical': {
            id: 'physical',
            title: 'Fiziksel Delil Analizi',
            description: 'Fiziksel delillerin kimyasal, DNA ve parmak izi analizi.',
            icon: ''
        }
    };

    // Get unique report types from caseData.reports
    const existingReportTypes = new Set();
    caseData.reports.forEach(report => {
        if (report.type && reportTypeConfig[report.type]) {
            existingReportTypes.add(report.type);
        }
    });

    // Generate report types based on existing reports
    const reportTypes = [];
    existingReportTypes.forEach(reportType => {
        reportTypes.push(reportTypeConfig[reportType]);
    });

    return reportTypes;
}

// Get report from caseData.reports by report type ID
function getReportByTypeId(reportTypeId) {
    if (!caseData) return null;

    // Map report type IDs to report types
    const typeMap = {
        'autopsy': 'autopsy',
        'toxicology': 'toxicology',
        'lab': 'laboratory',
        'digital': 'digital',
        'physical': 'physical'
    };

    const reportType = typeMap[reportTypeId];
    if (!reportType) return null;

    // 1) Primary source: caseData.reports
    if (Array.isArray(caseData.reports)) {
        const report = caseData.reports.find(r => r && r.type === reportType);
        if (report) return report;
    }

    // 2) Fallback source: caseData.adliTipReports
    // Supports legacy/alternate case files that only define adliTipReports.
    if (Array.isArray(caseData.adliTipReports)) {
        const fallback = caseData.adliTipReports.find(r => r && (r.type === reportType || (reportType === 'laboratory' && r.type === 'lab')));
        if (fallback) {
            return {
                ...fallback,
                type: fallback.type === 'lab' ? 'laboratory' : fallback.type
            };
        }
    }

    return null;
}

// Show report detail by type ID (wrapper for getReportByTypeId + showReportDetail)
function showReportByTypeId(reportTypeId) {
    const report = getReportByTypeId(reportTypeId);
    if (report) {
        showReportDetail(report);
    } else {
        showModal('Hata', 'Rapor bulunamadı.');
    }
}

// Make function globally accessible
window.showReportByTypeId = showReportByTypeId;

// Show Adli Tıp request form
function showAdliTipRequest(reportType) {
    const requestForm = document.getElementById('adli-tip-request-form');
    const requestTitle = document.getElementById('adli-tip-request-title');
    const requestQuestion = document.getElementById('adli-tip-request-question');
    const requestOptions = document.getElementById('adli-tip-request-options');
    const reportSelection = document.querySelector('.adli-tip-request-selection');

    if (!requestForm || !requestTitle || !requestQuestion || !requestOptions) return;

    // Check if Adli Tıp lock is disabled
    const adliTipLockEnabled = localStorage.getItem('adliTipLockEnabled');
    const isAdliTipLockDisabled = adliTipLockEnabled === 'false';

    // If lock is disabled, automatically unlock
    if (isAdliTipLockDisabled) {
        unlockedReports[reportType.id] = true;
        localStorage.setItem(`unlockedReports_${currentCase}`, JSON.stringify(unlockedReports));

        // Find the report and show it directly
        const report = getReportByTypeId(reportType.id);
        if (report) {
            showReportDetail(report);
        } else {
            showModal('Başarılı', 'Rapor açıldı. Raporu inceleyebilirsiniz.');
        }
        populateAdliTip();
        return;
    }

    // Check if already unlocked
    if (unlockedReports[reportType.id]) {
        // Find the report and show it directly
        const report = getReportByTypeId(reportType.id);
        if (report) {
            showReportDetail(report);
        } else {
            showModal('Bilgi', 'Bu rapor zaten açılmış. Raporu incelemek için Adli Tıp bölümündeki "Raporu İncele" butonunu kullanabilirsiniz.');
        }
        return;
    }

    // Check if locked
    const lockKey = `adli-tip-${reportType.id}`;
    if (isItemLocked(lockKey)) {
        const remainingSeconds = Math.ceil((60000 - (Date.now() - lockedItems[lockKey])) / 1000);
        showModal('Kilitli', `Bu rapor ${remainingSeconds} saniye daha kilitli. Lütfen bekleyin.`);
        return;
    }

    requestTitle.textContent = `${reportType.title}`;

    // Generate case and report type specific question - Check if caseData has adliTipPuzzles (new approach)
    let questionText = generateAdliTipQuestion(reportType.id);

    if (caseData.adliTipPuzzles && Array.isArray(caseData.adliTipPuzzles)) {
        const puzzle = caseData.adliTipPuzzles.find(p => p.reportTypeId === reportType.id);
        if (puzzle && puzzle.question) {
            questionText = puzzle.question;
        }
    }

    requestQuestion.textContent = questionText;

    // Generate options (customize per case and report type)
    let options = generateAdliTipOptions(reportType.id);
    options = balanceOptionLengthBias(options);
    // Randomize answer positions (never position 0)
    options = randomizeAnswers(options);

    requestOptions.innerHTML = '';
    options.forEach((option, index) => {
        const optionDiv = document.createElement('div');
        optionDiv.className = 'adli-tip-option';
        optionDiv.setAttribute('data-adli-tip-option-index', index);
        optionDiv.setAttribute('data-adli-tip-report-type-id', reportType.id);
        optionDiv.setAttribute('data-adli-tip-is-correct', option.isCorrect);
        optionDiv.textContent = option.text;
        requestOptions.appendChild(optionDiv);
    });

    // Hide selection, show form
    if (reportSelection) reportSelection.style.display = 'none';
    requestForm.style.display = 'block';
}

// Reset progress function
function resetProgress() {
    if (!confirm('Tüm ilerlemenizi sıfırlamak istediğinize emin misiniz? Bu işlem geri alınamaz!')) {
        return;
    }

    // Clear all unlocked state
    unlockedConversations = {};
    unlockedReports = {};
    unlockedEvidence = {};
    evidenceNotes = [];
    lockedItems = {};

    // Clear localStorage
    localStorage.removeItem(`unlocked-conversations-${currentCase}`);
    localStorage.removeItem(`unlocked-reports-${currentCase}`);
    localStorage.removeItem(`unlocked-evidence-${currentCase}`);
    localStorage.removeItem(`evidence-notes-${currentCase}`);
    localStorage.removeItem(`locked-items-${currentCase}`);
    localStorage.removeItem(`case-notes-${currentCase}`);
    localStorage.removeItem(`connection-notes-${currentCase}`);
    localStorage.removeItem(`evidence-connections-${currentCase}`);

    // Clear connection notes and evidence connections
    connectionNotes = [];
    evidenceConnections = [];

    // Clear all suspect notes
    if (caseData && caseData.suspects) {
        caseData.suspects.forEach(suspect => {
            const key = `suspect-note-${currentCase}-${suspect.id}`;
            localStorage.removeItem(key);

            // Clear cross-examination data
            localStorage.removeItem(`updated-statement-${currentCase}-${suspect.id}`);
            localStorage.removeItem(`cross-examination-used-${currentCase}-${suspect.id}`);
            localStorage.removeItem(`cross-examination-info-${currentCase}-${suspect.id}`);
            localStorage.removeItem(`cross-examination-locked-${currentCase}-${suspect.id}`);
        });
    }

    // Refresh all displays
    populateBTK();
    populateAdliTip();
    populateConversations();
    populateEvidence();
    loadEvidenceNotes();
    populateSuspectNotes();
    loadNotes();
    resetBackendViewerProgress();

    showModal('Başarılı ✅', 'Tüm ilerleme sıfırlandı. Oyuna yeniden başlayabilirsiniz.');
}

// Make resetProgress globally accessible
window.resetProgress = resetProgress;
window.submitSolution = submitSolution;

// Generate Adli Tıp question based on report type and case
function generateAdliTipQuestion(reportTypeId) {
    if (!caseData) {
        return 'Adli Tıp Yetkilisi: "Bu raporu neden talep ettiğinizi ve hangi şüpheniz olduğunu belirtmeniz gerekiyor. Adli Tıp olarak, her rapor talebinde yeterli gerekçe görmemiz şarttır."';
    }

    // Case-specific questions
    if (currentCase === 'vaka1') {
        if (reportTypeId === 'autopsy') {
            return 'Adli Tıp Yetkilisi: "Otopsi Raporu için birincil şüphenizi belirtin. Talep, ifadelere ve BTK bulgularına dayanmalıdır."';
        } else if (reportTypeId === 'lab') {
            return 'Adli Tıp Yetkilisi: "Laboratuvar Analizi (Bardak, Havan vb.) için birincil şüphenizi belirtin."';
        }
    } else if (currentCase === '__removed_case2__') {
        if (reportTypeId === 'autopsy') {
            return 'Adli Tıp Yetkilisi: "Otopsi Raporu için birincil şüphenizi belirtin. Talep, ifadelere ve BTK bulgularına dayanmalıdır."';
        } else if (reportTypeId === 'digital') {
            return 'Adli Tıp Yetkilisi: "Dijital Analiz Raporu (ATHENA Logları, Ses Kaydı) için birincil şüphenizi belirtin."';
        }
    }

    // Default questions for other cases
    if (reportTypeId === 'autopsy') {
        return 'Adli Tıp Yetkilisi: "Otopsi raporu talep ediyorsunuz. Bu raporu neden talep ettiğinizi ve hangi şüpheniz olduğunu belirtmeniz gerekiyor. Adli Tıp olarak, her rapor talebinde yeterli gerekçe görmemiz şarttır."';
    } else if (reportTypeId === 'toxicology') {
        return 'Adli Tıp Yetkilisi: "Toksikoloji raporu talep ediyorsunuz. Bu raporu neden talep ettiğinizi ve hangi şüpheniz olduğunu belirtmeniz gerekiyor. Adli Tıp olarak, her rapor talebinde yeterli gerekçe görmemiz şarttır."';
    } else if (reportTypeId === 'lab') {
        return 'Adli Tıp Yetkilisi: "Laboratuvar analizi talep ediyorsunuz. Bu analizi neden talep ettiğinizi ve hangi şüpheniz olduğunu belirtmeniz gerekiyor. Adli Tıp olarak, her rapor talebinde yeterli gerekçe görmemiz şarttır."';
    } else if (reportTypeId === 'digital') {
        return 'Adli Tıp Yetkilisi: "Dijital delil analizi talep ediyorsunuz. Bu analizi neden talep ettiğinizi ve hangi şüpheniz olduğunu belirtmeniz gerekiyor. Adli Tıp olarak, her rapor talebinde yeterli gerekçe görmemiz şarttır."';
    } else if (reportTypeId === 'physical') {
        return 'Adli Tıp Yetkilisi: "Fiziksel delil incelemesi talep ediyorsunuz. Bu incelemeyi neden talep ettiğinizi ve hangi şüpheniz olduğunu belirtmeniz gerekiyor. Adli Tıp olarak, her rapor talebinde yeterli gerekçe görmemiz şarttır."';
    }

    return 'Adli Tıp Yetkilisi: "Bu raporu talep etmek için bir gerekçeniz var mı? Bize neden bu rapora ihtiyacınız olduğunu açıklamanız gerekiyor."';
}

// Generate Adli Tıp options (customize per case and report type)
function generateAdliTipOptions(reportTypeId) {
    if (!caseData) {
        // Fallback options
        return [
            { text: 'Maktulün vücudunda boğuşma izleri ve künt travma belirtileri var.', isCorrect: true },
            { text: 'Maktulün vücudunda zehirlenme belirtileri ve deri altı kanamaları var.', isCorrect: false },
            { text: 'Maktulün vücudunda kesici alet yaraları ve yüzeysel morluklar var.', isCorrect: false },
            { text: 'Maktulün vücudunda minimal yaralanmalar ve iç kanama belirtileri var.', isCorrect: false }
        ];
    }

    // NEW: Check if caseData has adliTipPuzzles array (new data-driven approach)
    if (caseData.adliTipPuzzles && Array.isArray(caseData.adliTipPuzzles)) {
        const puzzle = caseData.adliTipPuzzles.find(p => p.reportTypeId === reportTypeId);
        if (puzzle && puzzle.options) {
            return puzzle.options;
        }
    }

    // FALLBACK: Old approach - case-specific hardcoded options (for backward compatibility)
    // Vaka1: Yalıdaki Fırtına - Ziya Karam
    if (currentCase === 'vaka1') {
        if (reportTypeId === 'autopsy') {
            return [
                {
                    text: 'Dr. Aras\'ın 00:00\'daki şüpheli alibisi var. Maktulün kesin ölüm saatini belirlemek için otopsi istiyoruz.',
                    isCorrect: true
                },
                {
                    text: 'Maktul merdivenlerden düştü. İtilip itilmediğini anlamak için vücuttaki darp izlerini incelemeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'Ayşe\'nin ifadesinde Digoksin reçetesi çıktı. BTK kayıtları onun tefecilere çalıştığını gösterdi. Kanda zehir olup olmadığını bilmemiz şart.',
                    isCorrect: false
                },
                {
                    text: 'Burak\'ın tefecilerden tehdit alması, cinayetin şiddet içerikli olabileceğini gösteriyor. Vücutta darp izi arıyoruz.',
                    isCorrect: false
                }
            ];
        } else if (reportTypeId === 'lab') {
            return [
                {
                    text: 'Elif ve Aras, Ming vazosunun sahte olduğunu biliyordu. Kırık vazo parçalarındaki parmak izlerini analiz etmeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Ayşe\'nin tefecilerden \'ortalığı temizle\' talimatı alması, Dr. Aras\'ın kütüphanede unuttuğu delilleri (bardak, havan) incelemeyi zorunlu kılıyor.',
                    isCorrect: false
                },
                {
                    text: 'Sema\'nın ilaç dolabında Digoksin vardı. İlaç şişesindeki parmak izlerini doğrulamak istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Burak gece yarısı koridorda birini gördü. Merdiven korkuluklarındaki parmak izlerini analiz etmeliyiz.',
                    isCorrect: false
                }
            ];
        }
    }

    // Kaldirilan Vaka: Akıllı Ev - Efe Kozanoğlu
    if (currentCase === '__removed_case2__') {
        if (reportTypeId === 'autopsy') {
            return [
                {
                    text: 'Mert Sönmez, maktulle şiddetli bir kavga ettiğini itiraf etti. Maktulün vücudunda boğuşma izi olup olmadığını incelemeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Aslı Gökçe\'nin olaydan hemen sonra şüpheli bir telefon görüşmesi var. Kesin ölüm anını doğrulamak için otopsi istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'Emre Kaya\'nın alibisi yok ve gizli bir telefon görüşmesi var. Cinayetin zehirlenme olup olmadığını anlamak için kan testi istiyoruz.',
                    isCorrect: false
                },
                {
                    text: 'İfadeler "insülin kalemi" konusunda çelişkili. Avukat Levent\'in hem kalem hem de telefon alibisi şüpheli. Kalemin içeriğini ve kanı analiz etmeliyiz.',
                    isCorrect: false
                }
            ];
        } else if (reportTypeId === 'digital') {
            return [
                {
                    text: 'Aslı Gökçe\'nin olaydan hemen sonra şüpheli bir telefon görüşmesi var. Maktulün akıllı saatinden gelen verileri analiz etmeliyiz.',
                    isCorrect: true
                },
                {
                    text: 'Cem Aksoy sistemde bir açık olduğunu iddia etti. Bu açıkla ilgili WhatsApp mesajı da var. ATHENA sistem loglarını incelemeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'İki şüpheli (Emre, Nilüfer) AI ses klonlama konusundan bahsetti. Nilüfer\'in bu konudaki WhatsApp mesajı da şüpheli. ATHENA\'nın ses kayıtlarını analiz etmeliyiz.',
                    isCorrect: false
                },
                {
                    text: 'Mert, Aslı\'ya şüpheli bir e-posta gönderdi. Bu e-postanın içeriğini ve sistem loglarını incelemeliyiz.',
                    isCorrect: false
                }
            ];
        }
    }

    // Default options for other cases and report types
    return generateDefaultAdliTipOptions(reportTypeId);
}

// Generate default Adli Tıp options based on report type
function generateDefaultAdliTipOptions(reportTypeId) {
    if (reportTypeId === 'autopsy') {
        return [
            { text: 'Maktulün vücudunda boğuşma izleri ve künt travma belirtileri var.', isCorrect: true },
            { text: 'Maktulün vücudunda zehirlenme belirtileri ve deri altı kanamaları var.', isCorrect: false },
            { text: 'Maktulün vücudunda kesici alet yaraları ve yüzeysel morluklar var.', isCorrect: false },
            { text: 'Maktulün vücudunda minimal yaralanmalar ve iç kanama belirtileri var.', isCorrect: false }
        ];
    } else if (reportTypeId === 'toxicology') {
        return [
            { text: 'Kanda, mide içeriğinde ve vücut sıvılarında zehir, ilaç ve kimyasal madde analizi gerekiyor.', isCorrect: true },
            { text: 'Kanda zehir tespit edilmemiş, sadece normal ilaç kalıntıları var.', isCorrect: false },
            { text: 'Kanda yüksek düzeyde zehir tespit edilmiş ancak bu maktulün düzenli ilaç kullanımından kaynaklanabilir.', isCorrect: false },
            { text: 'Kanda düşük düzeyde zehir var ancak bu seviye toksik değil.', isCorrect: false }
        ];
    } else if (reportTypeId === 'lab') {
        return [
            { text: 'Fiziksel delillerin kimyasal, DNA ve parmak izi analizi gerekiyor.', isCorrect: true },
            { text: 'Fiziksel deliller üzerinde parmak izi yok ve kimyasal analiz sonuçsuz kalmış.', isCorrect: false },
            { text: 'Fiziksel deliller üzerinde sadece maktulün parmak izleri var.', isCorrect: false },
            { text: 'Fiziksel deliller üzerinde çok sayıda belirsiz parmak izi var.', isCorrect: false }
        ];
    } else if (reportTypeId === 'digital') {
        return [
            { text: 'Dijital cihazlar, ses kayıtları ve sistem loglarının teknik incelemesi gerekiyor.', isCorrect: true },
            { text: 'Dijital cihazlar normal görünüyor ve anormal kayıt yok.', isCorrect: false },
            { text: 'Dijital cihazlarda belirsiz kayıtlar var ancak bunlar teknik bir hata olabilir.', isCorrect: false },
            { text: 'Dijital cihazlarda kayıt yok veya silinmiş.', isCorrect: false }
        ];
    } else if (reportTypeId === 'physical') {
        return [
            { text: 'Olay yerinde bulunan eşyaların ve izlerin detaylı fiziksel analizi gerekiyor.', isCorrect: true },
            { text: 'Olay yerinde bulunan eşyalar normal görünüyor ve anormal iz yok.', isCorrect: false },
            { text: 'Olay yerinde bulunan eşyalar üzerinde belirsiz izler var ancak bunlar normal kullanım izleri olabilir.', isCorrect: false },
            { text: 'Olay yerinde bulunan eşyalar üzerinde iz yok veya temizlenmiş.', isCorrect: false }
        ];
    }

    // Ultimate fallback
    return [
        { text: 'Bu raporu talep etmek için yeterli gerekçeniz var.', isCorrect: true },
        { text: 'Bu raporu talep etmek için yeterli gerekçeniz yok.', isCorrect: false },
        { text: 'Bu raporu talep etmek için gerekçeniz belirsiz.', isCorrect: false },
        { text: 'Bu raporu talep etmek için gerekçeniz yetersiz.', isCorrect: false }
    ];
}

// Handle Adli Tıp option selection
function handleAdliTipOption(isCorrect, reportId, optionElement) {
    const allOptions = document.querySelectorAll('.adli-tip-option');
    allOptions.forEach(opt => {
        opt.style.pointerEvents = 'none';
        if (opt === optionElement) {
            if (isCorrect) {
                opt.classList.add('correct');
                // Play success sound effect
                playSoundEffect('puzzle-success', 0.6);
                // Unlock reports
                unlockReports(reportId);
                setTimeout(() => {
                    showModal('Başarılı! âœ…', 'Adli Tıp raporu başarıyla talep edildi. Raporu incelemek için Adli Tıp bölümündeki "Raporu İncele" butonunu kullanabilirsiniz.');
                    // Reset form
                    const requestForm = document.getElementById('adli-tip-request-form');
                    const reportSelection = document.querySelector('.adli-tip-request-selection');
                    if (requestForm) requestForm.style.display = 'none';
                    if (reportSelection) reportSelection.style.display = 'block';
                    // Refresh Adli Tıp display
                    populateAdliTip();
                }, 1500);
            } else {
                opt.classList.add('incorrect');
                // Lock for 60 seconds
                const lockKey = `adli-tip-${reportId}`;
                lockItem(lockKey);
                setTimeout(() => {
                    showModal('Talep Reddedildi', 'Bu şüphe rapor talebi için yeterli görülmedi. Daha net bir gerekçe seçip 60 saniye sonra tekrar deneyin.');
                    // Reset form after delay
                    setTimeout(() => {
                        const requestForm = document.getElementById('adli-tip-request-form');
                        const reportSelection = document.querySelector('.adli-tip-request-selection');
                        if (requestForm) requestForm.style.display = 'none';
                        if (reportSelection) reportSelection.style.display = 'block';
                        allOptions.forEach(opt => {
                            opt.classList.remove('correct', 'incorrect');
                            opt.style.pointerEvents = 'auto';
                        });
                        // Refresh Adli Tıp display
                        populateAdliTip();
                    }, 2000);
                }, 1000);
            }
        }
    });
}

// Request evidence analysis from Adli Tıp
function requestEvidenceAnalysis(reportTypeId, evidenceTitle) {
    // Switch to Adli Tıp tab
    switchTab('adli-tip');

    // Find the report type
    const reportTypes = generateReportTypes();
    const reportType = reportTypes.find(rt => rt.id === reportTypeId);

    if (reportType) {
        // Show the request form for this report type
        setTimeout(() => {
            showAdliTipRequest(reportType);
            showModal('Delil Analizi Talep Edildi', `"${evidenceTitle}" delili için ${reportType.title} talep edildi. Lütfen Adli Tıp'ta şüphenizi belirtin.`);
        }, 500);
    }
}

// Make function globally accessible
window.requestEvidenceAnalysis = requestEvidenceAnalysis;

// Unlock reports
function unlockReports(reportId) {
    if (!unlockedReports[reportId]) {
        unlockedReports[reportId] = true;
        saveLockedState();
        // Refresh Adli Tıp display to show updated unlock status
        populateAdliTip();
        renderDecisionPreview();
    }
}

// Update populateConversations to use tab system
function populateConversations() {
    const conversationsList = document.getElementById('conversations-list');
    const conversationsTabs = document.getElementById('conversations-tabs');

    if (!conversationsList) return;

    conversationsList.innerHTML = '';
    if (conversationsTabs) {
        conversationsTabs.innerHTML = '';
        conversationsTabs.style.display = 'none';
    }

    const whatsappAll = caseData.whatsappConversations || [];
    const phoneAll = caseData.phoneCalls || [];
    const progressState = getInvestigationProgressState();
    const whatsappParticipantsAll = whatsappAll.flatMap(conv => conv.participants || []);
    const phoneParticipantsAll = phoneAll.flatMap(call => call.participants || []);
    const hasAnyConversation = whatsappAll.length > 0 || phoneAll.length > 0;

    if (!hasAnyConversation) {
        renderSectionIntelSummary('conversations-section-summary', [
            {
                label: 'İletişim Akışı',
                value: 'Kayıt yok',
                text: 'Bu vakada incelemeye alınmış görüşme kaydı bulunmuyor.'
            }
        ]);
        conversationsList.innerHTML = '<p style="text-align: center; padding: 2rem; color: var(--disabled-color);">Henüz görüşme kaydı bulunmamaktadır.</p>';
        return;
    }

    // Check if BTK lock is disabled
    const btkLockEnabled = localStorage.getItem('btkLockEnabled');
    const isBTKLockDisabled = btkLockEnabled === 'false';

    if (isBTKLockDisabled && caseData.suspects) {
        let changed = false;
        caseData.suspects.forEach(suspect => {
            if (!unlockedConversations[suspect.id]) {
                unlockedConversations[suspect.id] = true;
                changed = true;
            }
        });
        if (changed) {
            saveLockedState();
        }
    }

    if (!caseData.suspects || caseData.suspects.length === 0) {
        const fallbackCard = document.createElement('div');
        fallbackCard.className = 'content-card conversation-phone-card';
        renderConversationPhone(fallbackCard, {
            title: 'Görüşme Kayıtları',
            subtitle: 'WhatsApp | GSM',
            whatsappConversations: whatsappAll,
            phoneCalls: phoneAll
        });
        conversationsList.appendChild(fallbackCard);
        return;
    }

    const suspectIds = new Set();
    caseData.suspects.forEach(suspect => {
        if (conversationMatchesSuspect(whatsappParticipantsAll, suspect)) {
            suspectIds.add(suspect.id);
            return;
        }
        if (conversationMatchesSuspect(phoneParticipantsAll, suspect)) {
            suspectIds.add(suspect.id);
        }
    });

    const suspectArray = Array.from(suspectIds);
    renderSectionIntelSummary('conversations-section-summary', [
        {
            label: 'Açılan Dosya',
            value: `${progressState.conversations}/${suspectArray.length || caseData.suspects.length} iletişim hattı`,
            text: 'Tüm şüpheliler listelenir. Kayıdı açılmış olanların görüşmeleri hemen incelenebilir.'
        },
        {
            label: 'Toplam Profil',
            value: `${suspectArray.length || caseData.suspects.length} şüpheli`,
            text: 'Liste gizlenmez; tüm iletişim profilleri baştan görünür.'
        },
        {
            label: 'Kullanım',
            value: 'Profili aç',
            text: 'BTK talebi onaylanan şüphelilerin yalnızca kendi hattındaki kayıtlar açılır. Konu başlıkları dökümde gizlenir.'
        }
    ]);

    if (suspectArray.length === 0) {
        const fallbackCard = document.createElement('div');
        fallbackCard.className = 'content-card conversation-phone-card';
        renderConversationPhone(fallbackCard, {
            title: 'Görüşme Kayıtları',
            subtitle: 'WhatsApp | GSM',
            whatsappConversations: whatsappAll,
            phoneCalls: phoneAll
        });
        conversationsList.appendChild(fallbackCard);
        return;
    }

    const tools = document.createElement('div');
    tools.className = 'conversation-tools';
    tools.innerHTML = `
        <input type="search" class="conversation-search" placeholder="Şüpheli ara..." aria-label="Şüpheli ara">
        <p class="conversation-tools-count"></p>
    `;

    const deviceGrid = document.createElement('div');
    deviceGrid.className = 'conversation-device-grid';

    let firstUnlockedOpened = false;

    suspectArray.forEach((suspectId) => {
        const suspect = caseData.suspects.find(s => s.id === suspectId);
        if (!suspect) return;

        const fullName = getSuspectFullName(suspect);
        const isUnlocked = isBTKLockDisabled || unlockedConversations[suspectId] || false;
        const whatsappForSuspect = whatsappAll.filter(conv => conversationMatchesSuspect(conv.participants, suspect));
        const phoneForSuspect = phoneAll.filter(call => conversationMatchesSuspect(call.participants, suspect));
        const totalRecords = whatsappForSuspect.length + phoneForSuspect.length;

        const card = document.createElement('div');
        card.className = `conversation-device-card ${isUnlocked ? '' : 'locked'}`;
        card.dataset.suspectName = fullName.toLowerCase();

        const header = document.createElement('div');
        header.className = 'conversation-device-header';

        const titleWrap = document.createElement('div');
        titleWrap.innerHTML = `
            <p class="device-suspect-name">${fullName}</p>
            <p class="device-suspect-relation">${suspect.relation || ''}</p>
        `;

        const meta = document.createElement('div');
        meta.className = 'device-meta';
        meta.innerHTML = `
            <span class="device-meta-count">${totalRecords} kayıt</span>
            <span class="device-meta-id">${caseData.caseNumber || ''}</span>
        `;

        const toggleBtn = document.createElement('button');
        toggleBtn.type = 'button';
        toggleBtn.className = 'device-toggle-btn';

        if (isUnlocked && totalRecords > 0) {
            toggleBtn.textContent = 'Kayıtları Aç';
        } else if (isUnlocked) {
            toggleBtn.textContent = 'Kayıt Yok';
            toggleBtn.disabled = true;
        } else {
            toggleBtn.textContent = 'Kilitli';
            toggleBtn.disabled = true;
        }

        meta.appendChild(toggleBtn);
        header.appendChild(titleWrap);
        header.appendChild(meta);
        card.appendChild(header);

        const body = document.createElement('div');
        body.className = 'conversation-device-body collapsed';

        if (isUnlocked) {
            if (totalRecords === 0) {
                body.classList.remove('collapsed');
                body.innerHTML = '<p class="conversation-empty-state">Bu şüpheliye ait görüşme kaydı bulunamadı.</p>';
            } else {
                renderConversationPhone(body, {
                    title: `${fullName}`,
                    subtitle: suspect.relation || 'WhatsApp | GSM',
                    whatsappConversations: whatsappForSuspect,
                    phoneCalls: phoneForSuspect
                });

                if (!firstUnlockedOpened) {
                    body.classList.remove('collapsed');
                    card.classList.add('expanded');
                    toggleBtn.textContent = 'Kayıtları Kapat';
                    firstUnlockedOpened = true;
                }

                toggleBtn.addEventListener('click', () => {
                    const isCollapsed = body.classList.toggle('collapsed');
                    card.classList.toggle('expanded', !isCollapsed);
                    toggleBtn.textContent = isCollapsed ? 'Kayıtları Aç' : 'Kayıtları Kapat';
                });
            }
        } else {
            body.classList.remove('collapsed');
            const lockBox = document.createElement('div');
            lockBox.className = 'conversation-device-locked';
            lockBox.innerHTML = `
                <p>Bu şüpheli için iletişim kayıtları kilitli.</p>
                <button type="button" onclick="switchTab('btk')">BTK'ya Git</button>
            `;
            body.appendChild(lockBox);
        }

        card.appendChild(body);
        deviceGrid.appendChild(card);
    });

    const searchInput = tools.querySelector('.conversation-search');
    const countLabel = tools.querySelector('.conversation-tools-count');

    const updateVisibleCount = () => {
        const cards = Array.from(deviceGrid.querySelectorAll('.conversation-device-card'));
        const visibleCount = cards.filter(c => c.style.display !== 'none').length;
        countLabel.textContent = `${visibleCount} şüpheli gösteriliyor`;
    };

    searchInput.addEventListener('input', () => {
        const query = searchInput.value.trim().toLowerCase();
        deviceGrid.querySelectorAll('.conversation-device-card').forEach(card => {
            const shouldShow = !query || (card.dataset.suspectName || '').includes(query);
            card.style.display = shouldShow ? '' : 'none';
        });
        updateVisibleCount();
    });

    updateVisibleCount();
    conversationsList.appendChild(tools);
    conversationsList.appendChild(deviceGrid);
}

// Switch conversation tab
function switchConversationTab(suspectId) {
    // Hide all contents
    document.querySelectorAll('.conversation-content').forEach(content => {
        content.classList.remove('active');
    });

    document.querySelectorAll('.conversation-tab').forEach(tab => {
        tab.classList.remove('active');
    });

    const content = document.getElementById(`conversation-content-${suspectId}`);
    if (content) {
        content.classList.add('active');
    }

    document.querySelectorAll('.conversation-tab').forEach(tab => {
        if (tab.dataset.suspectId === suspectId) {
            tab.classList.add('active');
        }
    });
}

// Add to notes functionality
function addToNotes(type, id, title, content) {
    const note = {
        id: `${type}-${id}-${Date.now()}`,
        type: type,
        itemId: id,
        title: title,
        content: content,
        date: new Date().toLocaleString('tr-TR')
    };

    evidenceNotes.push(note);
    saveLockedState();

    // Update notes display
    loadEvidenceNotes();

    // Show feedback
    showModal('Deftere Eklendi âœ…', `"${title}" notlarınıza eklendi. Notlarım sekmesinden görebilirsiniz.`);
}

// Load evidence notes
function loadEvidenceNotes() {
    const notesList = document.querySelector('.notes-list');

    if (!notesList) return;

    if (evidenceNotes.length > 0) {
        const notesHTML = evidenceNotes.map(note => {
            // Escape HTML to prevent XSS
            const safeTitle = note.title.replace(/</g, '&lt;').replace(/>/g, '&gt;');
            const safeContent = note.content.replace(/</g, '&lt;').replace(/>/g, '&gt;');
            return `
                <div class="note-item">
                    <div class="note-item-header">
                        <div class="note-item-title">${safeTitle}</div>
                        <button class="note-item-delete" data-delete-evidence-note="${note.id}">Sil</button>
                    </div>
                    <div class="note-item-content">${safeContent}</div>
                    <div class="note-item-date">${note.date}</div>
                </div>
            `;
        }).join('');

        notesList.innerHTML = '<h3 style="color: #8b0000; margin-bottom: 1rem;">Kaydedilen Deliller</h3>' + notesHTML;
    } else {
        notesList.innerHTML = '<h3 style="color: #8b0000; margin-bottom: 1rem;">Kaydedilen Deliller</h3><p style="text-align: center; padding: 2rem; color: #666;">Henüz kaydedilmiş delil bulunmamaktadır.</p>';
    }
}

// Delete evidence note
function deleteEvidenceNote(noteId) {
    if (confirm('Bu notu silmek istediğinize emin misiniz?')) {
        evidenceNotes = evidenceNotes.filter(note => note.id !== noteId);
        saveLockedState();
        loadEvidenceNotes();
    }
}

// Populate suspect notes section
function populateSuspectNotes() {
    const suspectNotesList = document.getElementById('suspect-notes-list');
    if (!suspectNotesList || !caseData || !caseData.suspects) return;

    suspectNotesList.innerHTML = '';

    caseData.suspects.forEach(suspect => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const suspectId = suspect.id;

        // Load saved notes for this suspect
        const savedNote = loadSuspectNote(suspectId);

        // Get suspect image path
        const imagePath = getSuspectImagePath(suspect);

        const noteItem = document.createElement('div');
        noteItem.className = 'suspect-pin-card';
        noteItem.innerHTML = `
            <div class="suspect-photo-container">
                <img src="${imagePath}" alt="${fullName}" onerror="this.src='../images/face/default.jpg'; this.onerror=null;">
            </div>
            <h4>${fullName}</h4>
            <p style="text-align: center; color: #666; font-size: 0.85rem; margin: 0 0 1rem 0; font-style: italic;">${suspect.relation}</p>
            <textarea 
                id="suspect-note-${suspectId}"
                name="suspect-note-${suspectId}"
                class="suspect-note-textarea" 
                data-suspect-id="${suspectId}"
                placeholder="Bu şüphelinin hakkında notlarınızı buraya yazabilirsiniz... Notlarınız otomatik olarak kaydedilecektir."
            >${escapeHtml(savedNote || '')}</textarea>
            <div class="suspect-note-status">
                <span class="note-saved-indicator" id="note-status-${suspectId}"></span>
            </div>
        `;

        suspectNotesList.appendChild(noteItem);

        // Add auto-save functionality
        const textarea = noteItem.querySelector('.suspect-note-textarea');
        let saveTimeout;

        textarea.addEventListener('input', () => {
            // Clear previous timeout
            clearTimeout(saveTimeout);

            // Show saving indicator
            const statusIndicator = document.getElementById(`note-status-${suspectId}`);
            if (statusIndicator) {
                statusIndicator.textContent = 'Kaydediliyor...';
                statusIndicator.style.color = '#ffa500';
            }

            // Save after 500ms of no typing
            saveTimeout = setTimeout(() => {
                saveSuspectNote(suspectId, textarea.value);

                // Show saved indicator
                if (statusIndicator) {
                    statusIndicator.textContent = 'âœ“ Kaydedildi';
                    statusIndicator.style.color = '#28a745';

                    // Clear indicator after 2 seconds
                    setTimeout(() => {
                        statusIndicator.textContent = '';
                    }, 2000);
                }
            }, 500);
        });
    });

    // Also populate connection notes and evidence connections
    populateConnectionNotes();
    populateEvidenceConnections();
}

// Save suspect note to localStorage
function saveSuspectNote(suspectId, note) {
    if (!currentCase) return;
    const key = `suspect-note-${currentCase}-${suspectId}`;
    localStorage.setItem(key, note);
    queueViewerProgressSync();
}

// Load suspect note from localStorage
function loadSuspectNote(suspectId) {
    if (!currentCase) return '';
    const key = `suspect-note-${currentCase}-${suspectId}`;
    return localStorage.getItem(key) || '';
}

// Export all suspect notes
function exportSuspectNotes() {
    if (!caseData || !caseData.suspects) {
        showModal('Uyarı', 'Dışa aktarılacak not bulunmamaktadır.');
        return;
    }

    let notesText = `=== DEDEKTİF NOTLARI ===\n`;
    notesText += `Vaka: ${caseData.title}\n`;
    notesText += `Tarih: ${new Date().toLocaleString('tr-TR')}\n\n`;

    notesText += `--- ŞÜPHELİLER HAKKINDA NOTLAR ---\n\n`;

    let hasNotes = false;
    caseData.suspects.forEach(suspect => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const suspectId = suspect.id;
        const note = loadSuspectNote(suspectId);

        if (note && note.trim()) {
            hasNotes = true;
            notesText += `[${fullName}] - ${suspect.relation}\n`;
            notesText += `${note}\n\n`;
            notesText += `---\n\n`;
        }
    });

    // Add free notes
    const freeNotes = document.getElementById('notes-textarea')?.value || '';
    if (freeNotes && freeNotes.trim()) {
        hasNotes = true;
        notesText += `--- SERBEST NOTLAR ---\n\n`;
        notesText += `${freeNotes}\n\n`;
    }

    // Add evidence notes
    if (evidenceNotes.length > 0) {
        hasNotes = true;
        notesText += `--- KAYDEDİLEN DELİLLER ---\n\n`;
        evidenceNotes.forEach(note => {
            notesText += `[${note.title}]\n`;
            notesText += `${note.content}\n`;
            notesText += `Tarih: ${note.date}\n\n`;
        });
    }

    // Add connection notes
    loadConnectionNotes();
    if (connectionNotes.length > 0) {
        hasNotes = true;
        notesText += `--- BAĞLANTI NOTLARI ---\n\n`;
        connectionNotes.forEach((connection, index) => {
            const fromName = getSuspectNameById(connection.from);
            const toName = getSuspectNameById(connection.to);
            notesText += `[${index + 1}] ${fromName} <-> ${toName}\n`;
            notesText += `Not: ${connection.note || 'Not yok'}\n\n`;
        });
    }

    // Add evidence connections
    loadEvidenceConnections();
    if (evidenceConnections.length > 0) {
        hasNotes = true;
        notesText += `--- DELİL İLİŞKİLENDİRMELERİ ---\n\n`;
        evidenceConnections.forEach(connection => {
            const evidence = caseData.evidence ? caseData.evidence.find(e => e.id === connection.evidenceId) : null;
            const suspectName = getSuspectNameById(connection.suspectId);
            const evidenceTitle = evidence ? evidence.title : connection.evidenceId;
            notesText += `[${evidenceTitle}] -> ${suspectName}\n`;
        });
        notesText += `\n`;
    }

    if (!hasNotes) {
        showModal('Uyarı', 'Dışa aktarılacak not bulunmamaktadır.');
        return;
    }

    const blob = new Blob([notesText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dedektif-notlari-${currentCase}-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
}

// ============================================
// BAĞLANTI NOTLARI SİSTEMİ
// ============================================

// Global variables for connections

// Load connection notes from localStorage
function loadConnectionNotes() {
    if (!currentCase) return;
    const key = `connection-notes-${currentCase}`;
    const saved = localStorage.getItem(key);
    if (saved) {
        try {
            connectionNotes = JSON.parse(saved);
        } catch (e) {
            connectionNotes = [];
        }
    } else {
        connectionNotes = [];
    }
}

// Save connection notes to localStorage
function saveConnectionNotes() {
    if (!currentCase) return;
    const key = `connection-notes-${currentCase}`;
    localStorage.setItem(key, JSON.stringify(connectionNotes));
    queueViewerProgressSync();
}

// Populate connection notes display
function populateConnectionNotes() {
    const connectionList = document.getElementById('connection-notes-list');
    if (!connectionList || !caseData || !caseData.suspects) return;

    loadConnectionNotes();

    if (connectionNotes.length === 0) {
        connectionList.innerHTML = '<p style="text-align: center; padding: 2rem; color: #666;">Henüz bağlantı notu eklenmemiş. "Yeni Bağlantı Ekle" butonuna tıklayarak başlayın.</p>';
        return;
    }

    connectionList.innerHTML = '';

    connectionNotes.forEach((connection, index) => {
        const fromSuspect = caseData.suspects.find(s => s.id === connection.from);
        const toSuspect = caseData.suspects.find(s => s.id === connection.to);

        if (!fromSuspect || !toSuspect) return;

        const fromName = fromSuspect.title ? `${fromSuspect.title} ${fromSuspect.firstName} ${fromSuspect.lastName}` : `${fromSuspect.firstName} ${fromSuspect.lastName}`;
        const toName = toSuspect.title ? `${toSuspect.title} ${toSuspect.firstName} ${toSuspect.lastName}` : `${toSuspect.firstName} ${toSuspect.lastName}`;

        const connectionCard = document.createElement('div');
        connectionCard.className = 'connection-note-card';
        connectionCard.innerHTML = `
            <span class="suspect-name">${fromName}</span>
            <span class="red-line"></span>
            <span class="suspect-name">${toName}</span>
            <p class="connection-reason">${escapeHtml(connection.note || 'Bağlantı notu yok')}</p>
            <button class="delete-connection" data-delete-connection-index="${index}">Sil</button>
        `;

        connectionList.appendChild(connectionCard);
    });
}

// Show add connection modal
function showAddConnectionModal() {
    const modal = document.getElementById('connection-modal-overlay');
    const fromSelect = document.getElementById('connection-from-select');
    const toSelect = document.getElementById('connection-to-select');
    const noteText = document.getElementById('connection-note-text');

    if (!modal || !fromSelect || !toSelect || !noteText || !caseData || !caseData.suspects) return;

    // Populate suspect selects
    fromSelect.innerHTML = '<option value="">-- Şüpheli Seçin --</option>';
    toSelect.innerHTML = '<option value="">-- Şüpheli Seçin --</option>';

    caseData.suspects.forEach(suspect => {
        const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
        const option = `<option value="${suspect.id}">${fullName}</option>`;
        fromSelect.innerHTML += option;
        toSelect.innerHTML += option;
    });

    // Clear form
    noteText.value = '';
    fromSelect.value = '';
    toSelect.value = '';

    modal.style.display = 'flex';
}

// Close connection modal
function closeConnectionModal() {
    const modal = document.getElementById('connection-modal-overlay');
    if (modal) {
        modal.style.display = 'none';
    }
}

// Save connection
function saveConnection() {
    const fromSelect = document.getElementById('connection-from-select');
    const toSelect = document.getElementById('connection-to-select');
    const noteText = document.getElementById('connection-note-text');

    if (!fromSelect || !toSelect || !noteText) return;

    const from = fromSelect.value;
    const to = toSelect.value;
    const note = noteText.value.trim();

    if (!from || !to) {
        showModal('Uyarı', 'Lütfen hem "Kimden" hem de "Kime" alanlarını doldurun.');
        return;
    }

    if (from === to) {
        showModal('Uyarı', 'Bir şüpheli kendisiyle bağlantılı olamaz.');
        return;
    }

    loadConnectionNotes();

    // Check if connection already exists
    const exists = connectionNotes.some(c =>
        (c.from === from && c.to === to) || (c.from === to && c.to === from)
    );

    if (exists) {
        showModal('Uyarı', 'Bu bağlantı zaten mevcut.');
        return;
    }

    connectionNotes.push({
        from: from,
        to: to,
        note: note
    });

    saveConnectionNotes();
    populateConnectionNotes();
    closeConnectionModal();
    renderDecisionPreview();
    showModal('Başarılı', 'Bağlantı notu eklendi.');
}

// Delete connection
function deleteConnection(index) {
    if (!confirm('Bu bağlantıyı silmek istediğinize emin misiniz?')) return;

    loadConnectionNotes();
    connectionNotes.splice(index, 1);
    saveConnectionNotes();
    populateConnectionNotes();
    renderDecisionPreview();
}

// Make functions globally accessible
window.showAddConnectionModal = showAddConnectionModal;
window.closeConnectionModal = closeConnectionModal;
window.saveConnection = saveConnection;
window.deleteConnection = deleteConnection;
window.saveEvidenceConnection = saveEvidenceConnection;
window.removeEvidenceConnection = removeEvidenceConnection;

// ============================================
// DELİL İLİŞKİLENDİRME SİSTEMİ
// ============================================

// Load evidence connections from localStorage
function loadEvidenceConnections() {
    if (!currentCase) return;
    const key = `evidence-connections-${currentCase}`;
    const saved = localStorage.getItem(key);
    if (saved) {
        try {
            evidenceConnections = JSON.parse(saved);
        } catch (e) {
            evidenceConnections = [];
        }
    } else {
        evidenceConnections = [];
    }
}

// Save evidence connections to localStorage
function saveEvidenceConnections() {
    if (!currentCase) return;
    const key = `evidence-connections-${currentCase}`;
    localStorage.setItem(key, JSON.stringify(evidenceConnections));
    queueViewerProgressSync();
}

// Populate evidence connections display
function populateEvidenceConnections() {
    const evidenceList = document.getElementById('evidence-connections-list');
    if (!evidenceList || !caseData) return;

    loadEvidenceConnections();

    if (!caseData.evidence || caseData.evidence.length === 0) {
        evidenceList.innerHTML = '<p style="text-align: center; padding: 2rem; color: #666;">Henüz delil bulunmamaktadır.</p>';
        return;
    }

    evidenceList.innerHTML = '';

    caseData.evidence.forEach(evidence => {
        const connection = evidenceConnections.find(c => c.evidenceId === evidence.id);
        const connectedSuspectId = connection ? connection.suspectId : '';

        const evidenceCard = document.createElement('div');
        evidenceCard.className = 'evidence-connection-card';
        evidenceCard.innerHTML = `
            <div class="evidence-connection-header">
                <h4 class="evidence-connection-title">${evidence.title || evidence.id}</h4>
            </div>
            ${connectedSuspectId ? `
                <div class="evidence-connection-suspect">
                    <strong>İlişkili Şüpheli:</strong> 
                    <span id="connected-suspect-${evidence.id}">${getSuspectNameById(connectedSuspectId)}</span>
                </div>
            ` : ''}
            <div class="evidence-connection-actions">
                <select id="evidence-suspect-select-${evidence.id}" name="evidence-suspect-select-${evidence.id}" class="evidence-suspect-select">
                    <option value="">-- Şüpheli Seçin --</option>
                    ${caseData.suspects ? caseData.suspects.map(suspect => {
            const fullName = suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
            return `<option value="${suspect.id}" ${suspect.id === connectedSuspectId ? 'selected' : ''}>${fullName}</option>`;
        }).join('') : ''}
                </select>
                ${connectedSuspectId ? `
                    <button class="btn-remove" data-evidence-connection-action="remove" data-evidence-id="${evidence.id}">Kaldır</button>
                ` : `
                    <button class="btn-save" data-evidence-connection-action="save" data-evidence-id="${evidence.id}">Kaydet</button>
                `}
            </div>
        `;

        evidenceList.appendChild(evidenceCard);
    });
}

// Get suspect name by ID
function getSuspectNameById(suspectId) {
    if (!caseData || !caseData.suspects) return 'Bilinmiyor';
    const suspect = caseData.suspects.find(s => s.id === suspectId);
    if (!suspect) return 'Bilinmiyor';
    return suspect.title ? `${suspect.title} ${suspect.firstName} ${suspect.lastName}` : `${suspect.firstName} ${suspect.lastName}`;
}

// Save evidence connection
function saveEvidenceConnection(evidenceId) {
    const select = document.getElementById(`evidence-suspect-select-${evidenceId}`);
    if (!select) return;

    const suspectId = select.value;
    if (!suspectId) {
        showModal('Uyarı', 'Lütfen bir şüpheli seçin.');
        return;
    }

    loadEvidenceConnections();

    // Remove existing connection for this evidence
    evidenceConnections = evidenceConnections.filter(c => c.evidenceId !== evidenceId);

    // Add new connection
    evidenceConnections.push({
        evidenceId: evidenceId,
        suspectId: suspectId
    });

    saveEvidenceConnections();
    populateEvidenceConnections();
}

// Remove evidence connection
function removeEvidenceConnection(evidenceId) {
    if (!confirm('Bu ilişkilendirmeyi kaldırmak istediğinize emin misiniz?')) return;

    loadEvidenceConnections();
    evidenceConnections = evidenceConnections.filter(c => c.evidenceId !== evidenceId);
    saveEvidenceConnections();
    populateEvidenceConnections();
}

// Make functions globally accessible
window.saveEvidenceConnection = saveEvidenceConnection;
window.removeEvidenceConnection = removeEvidenceConnection;

// ============================================
// DELİL BULMACA SİSTEMİ
// ============================================

// Show evidence puzzle modal
function showEvidencePuzzle(evidence) {
    currentPuzzleEvidence = evidence;
    const puzzleModal = document.getElementById('puzzle-modal-overlay');
    const puzzleHeader = document.getElementById('puzzle-modal-header');
    const puzzleBody = document.getElementById('puzzle-modal-body');
    const puzzleFooter = document.getElementById('puzzle-modal-footer');

    if (!puzzleModal || !puzzleHeader || !puzzleBody || !puzzleFooter) {
        console.error('Puzzle modal elements not found');
        return;
    }

    // Generate puzzle based on evidence and case
    const puzzle = generatePuzzleForEvidence(evidence);

    // Store correct answer in data attribute for later retrieval
    if (puzzle.answer) {
        puzzleModal.setAttribute('data-correct-answer', puzzle.answer);
    }

    puzzleHeader.innerHTML = `
        <h2 style="color: #8b0000; font-weight: 900; margin-bottom: 0.5rem;">ðŸ§© Delil Bulmacası</h2>
        <p style="color: #666; font-size: 0.9rem;">${evidence.title} delilini açmak için bulmacayı çöz</p>
    `;

    puzzleBody.innerHTML = puzzle.html;

    puzzleFooter.innerHTML = puzzle.footer || '';

    puzzleModal.style.display = 'flex';

    // If this is an emoji memory match game, setup the game
    if (puzzle.setupGame && typeof puzzle.setupGame === 'function') {
        // Wait a bit for DOM to be ready
        setTimeout(() => {
            puzzle.setupGame();
        }, 100);
    }
}

function askEvidenceUnlockQuestion(evidence) {
    // Delil açılışında ek şifre/ön soru isteme; oyuncu doğrudan yapboza geçer.
    return true;
}

// Close puzzle modal
function closePuzzleModal() {
    const puzzleModal = document.getElementById('puzzle-modal-overlay');
    if (puzzleModal) {
        puzzleModal.style.display = 'none';
        puzzleModal.removeAttribute('data-correct-answer');
    }
    currentPuzzleEvidence = null;
}

// Generate puzzle for evidence based on case and evidence type
function generatePuzzleForEvidence(evidence) {
    if (!caseData || !evidence) {
        return { html: '<p>Hata: Delil bilgisi bulunamadı.</p>', footer: '' };
    }

    const caseIndex = parseInt(getCurrentCaseNumber(), 10) || 1;
    const evidenceIndex = caseData.evidence.findIndex(e => e.id === evidence.id) || 0;

    // Check for mini-game types based on evidence ID, type, and title
    const evidenceId = evidence.id ? evidence.id.toLowerCase() : '';
    const evidenceTitle = evidence.title ? evidence.title.toLowerCase() : '';
    const evidenceType = evidence.type ? evidence.type.toLowerCase() : '';

    // Dijital deliller dahil tüm delillerde yapboz akışı kullanılır.
    if (evidenceType === 'digital') {
        return generateJigsawPuzzle(evidence);
    }

    // Jigsaw puzzle for physical evidence (broken items, vases, plates, medical devices, etc.)
    if (evidenceType === 'physical') {
        return generateJigsawPuzzle(evidence);
    }

    // Fallback: Check keywords for physical evidence
    if (evidenceId.includes('vazo') || evidenceId.includes('kırık') || evidenceId.includes('parça') ||
        evidenceId.includes('epipen') || evidenceId.includes('epi') || evidenceId.includes('kalem') ||
        evidenceId.includes('insulin') || evidenceId.includes('insülin') ||
        evidenceId.includes('tabak') || evidenceId.includes('tuzak') || evidenceId.includes('kısır') ||
        evidenceTitle.includes('vazo') || evidenceTitle.includes('kırık') || evidenceTitle.includes('parça') ||
        evidenceTitle.includes('epipen') || evidenceTitle.includes('epi') || evidenceTitle.includes('kalem') ||
        evidenceTitle.includes('insulin') || evidenceTitle.includes('insülin') ||
        evidenceTitle.includes('tabak') || evidenceTitle.includes('tuzak') || evidenceTitle.includes('kısır') ||
        evidenceTitle.includes('kayıp delil') || evidenceTitle.includes('fiziksel')) {
        return generateJigsawPuzzle(evidence);
    }

    // Fallback: Check keywords for digital evidence
    if (evidenceId.includes('hack') || evidenceId.includes('ip') || evidenceId.includes('network') ||
        evidenceId.includes('log') || evidenceId.includes('kayıt') || evidenceId.includes('athena') ||
        evidenceTitle.includes('hack') || evidenceTitle.includes('ip') || evidenceTitle.includes('ağ') ||
        evidenceTitle.includes('network') || evidenceTitle.includes('log') || evidenceTitle.includes('kayıt') ||
        evidenceTitle.includes('athena') || evidenceTitle.includes('dijital delil analizi')) {
        return generateJigsawPuzzle(evidence);
    }

    // Soru-cevaplı bulmacalar kapatıldı; tüm deliller görsel yapboz ile açılır.
    return generateJigsawPuzzle(evidence);
}

// ============================================
// MİNİ OYUNLAR
// ============================================

function generateTerminalMiniGame(evidence) {
    return generateJigsawPuzzle(evidence);
}

function generateSignalMiniGame(evidence) {
    return {
        html: `
            <div class="signal-minigame">
                <div class="signal-header">
                    <div>
                        <div class="signal-title">HTS Sinyal Analizörü</div>
                        <div class="signal-subtitle">4 hattın baz istasyonu davranışı</div>
                    </div>
                    <div id="signal-time" class="signal-time">ZAMAN: 01:30</div>
                </div>
                <div id="signal-scope" class="signal-scope">
                    <canvas id="signal-canvas" width="860" height="320"></canvas>
                    <div id="signal-alert" class="signal-alert">SIGNAL VOID DETECTED - ORGANIZED ACTION</div>
                </div>
                <div class="signal-controls">
                    <label for="signal-range">Zaman/Frekans</label>
                    <input id="signal-range" type="range" min="0" max="100" value="0" />
                </div>
            </div>
        `,
        answer: '',
        footer: '',
        type: 'signal',
        setupGame: startSignalGame
    };
}

function unlockCurrentEvidence(message) {
    if (!currentPuzzleEvidence) return;
    playSoundEffect('evidence-unlock', 0.7);
    unlockedEvidence[currentPuzzleEvidence.id] = true;
    saveLockedState();
    closePuzzleModal();
    populateEvidence();
    updateVisualBoardOnEvidenceUnlock();
    renderDecisionPreview();
    showModal('Başarılı! âœ…', message || 'Delil başarıyla açıldı!');
}

function startTerminalGame() {
    // Terminal mini-game kaldırıldı; tüm deliller yapboz ile açılıyor.
}

function startSignalGame() {
    const canvas = document.getElementById('signal-canvas');
    const range = document.getElementById('signal-range');
    const timeLabel = document.getElementById('signal-time');
    const alert = document.getElementById('signal-alert');
    const scope = document.getElementById('signal-scope');

    if (!canvas || !range || !timeLabel || !alert || !scope) return;

    const ctx = canvas.getContext('2d');
    const targetValue = 40;
    let phase = 0;
    let unlocked = false;

    const formatTime = (value) => {
        const minutes = Math.round((value / 100) * 30);
        const totalMinutes = 90 + minutes; // 01:30 -> 90 minutes
        const hour = Math.floor(totalMinutes / 60);
        const minute = totalMinutes % 60;
        return `${hour.toString().padStart(2, '0')}:${minute.toString().padStart(2, '0')}`;
    };

    const isVoid = () => Math.abs(parseInt(range.value, 10) - targetValue) <= 2;

    const draw = () => {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = '#050a05';
        ctx.fillRect(0, 0, canvas.width, canvas.height);

        const channels = 4;
        const gap = canvas.height / (channels + 1);
        const voidActive = isVoid();

        for (let i = 0; i < channels; i++) {
            const centerY = gap * (i + 1);
            ctx.beginPath();
            ctx.strokeStyle = ['#42f5f2', '#46ff90', '#ffd166', '#ff6b6b'][i];
            ctx.lineWidth = 2;
            for (let x = 0; x < canvas.width; x += 6) {
                const noise = Math.sin((x / 60) + phase + i) * 12;
                const wave = Math.sin((x / 20) + phase * 1.5 + i) * 8;
                const y = voidActive ? centerY : centerY + noise + wave;
                if (x === 0) ctx.moveTo(x, y);
                else ctx.lineTo(x, y);
            }
            ctx.stroke();
        }

        phase += 0.03;
        requestAnimationFrame(draw);
    };

    range.addEventListener('input', () => {
        const time = formatTime(parseInt(range.value, 10));
        timeLabel.textContent = `ZAMAN: ${time}`;

        if (isVoid()) {
            alert.classList.add('active');
            scope.classList.add('signal-void');
            if (!unlocked) {
                unlocked = true;
                playSound('access-granted', 0.6);
                setTimeout(() => unlockCurrentEvidence('SIGNAL VOID doğrulandı. Delil açıldı!'), 800);
            }
        } else {
            alert.classList.remove('active');
            scope.classList.remove('signal-void');
        }
    });

    draw();
}

// Jigsaw Puzzle Mini-Game: Broken Vase Assembly
function generateJigsawPuzzle(evidence) {
    // Create a simple 2x2 or 3x2 grid puzzle
    const rows = 2;
    const cols = 3;
    const totalPieces = rows * cols;

    // Generate piece IDs
    const pieces = [];
    for (let i = 0; i < totalPieces; i++) {
        pieces.push(i);
    }

    // Shuffle pieces
    const shuffledPieces = [...pieces].sort(() => Math.random() - 0.5);

    const imageUrl = resolveViewerAssetPath(evidence?.image || getEvidenceImagePath(evidence) || '');
    const title = evidence?.title || 'Delil Parcalari';
    const backgroundSize = `${cols * 100}% ${rows * 100}%`;
    const hasGuideImage = Boolean(imageUrl);

    // Create puzzle HTML
    const puzzleHTML = `
        <div class="jigsaw-puzzle-container" style="text-align: center;">
            <h3 style="color: #8b0000; margin-bottom: 0.75rem;">ðŸ§© Delili Birleştir</h3>
            <p style="color: #666; margin-bottom: 1.5rem;">${title} parcalarini dogru siraya koy.</p>
            <p style="color: #8b0000; font-size: 0.85rem; margin-top: -0.6rem; margin-bottom: 1rem; font-weight: 600;">
                ${hasGuideImage ? 'Silik rehber görünüm açık: boş kutular birleşmiş görseli ipucu olarak gösterir.' : 'Kutulardaki numaraları takip ederek parçaları yerleştir.'}
            </p>
            
            <div id="jigsaw-puzzle-board" style="display: grid; grid-template-columns: repeat(${cols}, 1fr); gap: 0.25rem; max-width: 520px; margin: 0 auto 1.25rem; padding: 0.5rem; background: #f5f5f5; border-radius: 8px; border: 3px solid #8b0000;">
                ${pieces.map((piece, index) => `
                    ${(() => {
                        const xIndex = piece % cols;
                        const yIndex = Math.floor(piece / cols);
                        const xPos = cols === 1 ? 0 : (xIndex / (cols - 1)) * 100;
                        const yPos = rows === 1 ? 0 : (yIndex / (rows - 1)) * 100;
                        const slotGuideStyle = hasGuideImage
                            ? `background-image: linear-gradient(rgba(255, 255, 255, 0.58), rgba(255, 255, 255, 0.58)), url(${imageUrl}); background-size: ${backgroundSize}; background-position: ${xPos}% ${yPos}%; background-repeat: no-repeat;`
                            : 'background: #fff;';
                        return `
                    <div class="jigsaw-slot" data-slot="${index}" 
                         style="aspect-ratio: 1; border: 2px dashed #b8b8b8; border-radius: 5px; ${slotGuideStyle}
                                position: relative; display: flex; align-items: center; justify-content: center; 
                                min-height: 100px; cursor: pointer; transition: all 0.3s ease;"
                         ondrop="dropJigsawPiece(event)" ondragover="allowDrop(event)">
                        <span class="jigsaw-slot-index" style="position:absolute; top:6px; left:8px; font-size:0.75rem; color:#7a7a7a; font-weight:700; pointer-events:none;">${index + 1}</span>
                    </div>
                        `;
                    })()}
                `).join('')}
            </div>
            
            <div id="jigsaw-pieces-container" style="display: flex; flex-wrap: wrap; gap: 0.5rem; justify-content: center; padding: 1rem; background: #f9f9f9; border-radius: 8px; margin-bottom: 1rem;">
                ${shuffledPieces.map((piece) => {
                    const xIndex = piece % cols;
                    const yIndex = Math.floor(piece / cols);
                    const xPos = cols === 1 ? 0 : (xIndex / (cols - 1)) * 100;
                    const yPos = rows === 1 ? 0 : (yIndex / (rows - 1)) * 100;
                    const backgroundImage = imageUrl ? `url(${imageUrl})` : 'none';
                    return `
                        <div class="jigsaw-piece" draggable="true" data-piece="${piece}" 
                             style="width: 96px; height: 96px; border: 2px solid #8b0000; border-radius: 6px; 
                                    background-image: ${backgroundImage};
                                    background-size: ${backgroundSize};
                                    background-position: ${xPos}% ${yPos}%;
                                    background-repeat: no-repeat;
                                    background-color: #1b1b1b;
                                    cursor: move; transition: all 0.3s ease; user-select: none;"
                             ondragstart="dragJigsawPiece(event)"
                             onmouseover="this.style.transform='scale(1.05)'; this.style.boxShadow='0 6px 18px rgba(139, 0, 0, 0.35)';"
                             onmouseout="this.style.transform='scale(1)'; this.style.boxShadow='none';">
                        </div>
                    `;
                }).join('')}
            </div>
            
            <div id="jigsaw-feedback" style="margin-top: 1rem; padding: 1rem; border-radius: 5px; display: none;"></div>
        </div>
    `;

    return {
        html: puzzleHTML,
        answer: pieces.join(','), // Correct order: 0,1,2,3,4,5
        footer: `
            <button data-jigsaw-check class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Kontrol Et
            </button>
        `,
        type: 'jigsaw',
        puzzleData: { rows, cols, totalPieces, correctOrder: pieces }
    };
}

// Terminal IP Selection Handler
function selectTerminalIP(selectedIP) {
    // Legacy terminal handler intentionally disabled.
}

// Jigsaw Puzzle Drag and Drop Handlers
let draggedPiece = null;

function dragJigsawPiece(event) {
    draggedPiece = event.target;
    event.dataTransfer.effectAllowed = 'move';
    event.target.style.opacity = '0.5';
}

function allowDrop(event) {
    event.preventDefault();
    event.dataTransfer.dropEffect = 'move';
    const slot = event.target.closest('.jigsaw-slot');
    if (slot && !slot.querySelector('.jigsaw-piece')) {
        slot.style.outline = '2px solid rgba(139, 0, 0, 0.55)';
        slot.style.outlineOffset = '-2px';
        slot.classList.add('drag-over');
    }
}

// Remove drag-over class when leaving
document.addEventListener('dragleave', (e) => {
    const slot = e.target.closest('.jigsaw-slot');
    if (slot) {
        slot.style.outline = 'none';
        slot.classList.remove('drag-over');
    }
});

function dropJigsawPiece(event) {
    event.preventDefault();
    const slot = event.target.closest('.jigsaw-slot');
    if (!slot || !draggedPiece) return;

    // Check if slot is empty
    if (slot.querySelector('.jigsaw-piece')) {
        draggedPiece.style.opacity = '1';
        return;
    }

    // Move piece to slot
    draggedPiece.style.opacity = '1';
    slot.appendChild(draggedPiece);
    slot.style.outline = 'none';
    slot.classList.remove('drag-over');

    // Check if puzzle is complete
    checkJigsawPuzzle();

    // Reset dragged piece
    draggedPiece = null;
}

function checkJigsawPuzzle() {
    const puzzleModal = document.getElementById('puzzle-modal-overlay');
    const correctAnswer = puzzleModal.getAttribute('data-correct-answer');
    const feedbackDiv = document.getElementById('jigsaw-feedback');
    const slots = document.querySelectorAll('.jigsaw-slot');

    if (!feedbackDiv || !slots.length) return;

    // Get current order
    const currentOrder = Array.from(slots).map(slot => {
        const piece = slot.querySelector('.jigsaw-piece');
        return piece ? piece.getAttribute('data-piece') : '';
    }).join(',');

    if (currentOrder === correctAnswer) {
        feedbackDiv.style.display = 'block';
        feedbackDiv.style.background = 'rgba(40, 167, 69, 0.1)';
        feedbackDiv.style.border = '2px solid #28a745';
        feedbackDiv.style.color = '#28a745';
        feedbackDiv.innerHTML = `
            <strong>âœ… Mükemmel!</strong> Vazo başarıyla birleştirildi!
            <br><small>Delil açılıyor...</small>
        `;

        // Unlock evidence after short delay
        setTimeout(() => {
            if (currentPuzzleEvidence) {
                // Play evidence unlock sound effect
                playSoundEffect('evidence-unlock', 0.7);
                unlockedEvidence[currentPuzzleEvidence.id] = true;
                saveLockedState();
                closePuzzleModal();
                populateEvidence();
                updateVisualBoardOnEvidenceUnlock();
                showModal('Başarılı! âœ…', 'Delil başarıyla açıldı!');
            }
        }, 1500);
    } else {
        // Check if all pieces are placed
        const allPlaced = Array.from(slots).every(slot => slot.querySelector('.jigsaw-piece'));
        if (allPlaced) {
            feedbackDiv.style.display = 'block';
            feedbackDiv.style.background = 'rgba(255, 193, 7, 0.1)';
            feedbackDiv.style.border = '2px solid #ffc107';
            feedbackDiv.style.color = '#ffc107';
            feedbackDiv.innerHTML = `
                <strong>âš ï¸ Sıralama Yanlış</strong> Parçaları doğru sıraya koyun (1, 2, 3, 4, 5, 6).
            `;
        }
    }
}

// Make functions globally accessible
window.selectTerminalIP = selectTerminalIP;
window.dragJigsawPiece = dragJigsawPiece;
window.allowDrop = allowDrop;
window.dropJigsawPiece = dropJigsawPiece;
window.checkJigsawPuzzle = checkJigsawPuzzle;

// Vaka1 için özel bulmaca fonksiyonu (ifadeler + BTK + Adli Tıp bilgilerine dayalı)
function generateVaka1Puzzle(evidence, evidenceIndex) {
    const puzzleTypes = [
        // 0: BTK görüşmesi saati (Sema'nın avukatı ile görüştüğü saat)
        () => {
            const phoneCalls = caseData.phoneCalls || [];
            const semaCall = phoneCalls.find(c => c.participants && c.participants.includes('Sema Karam'));
            const messages = semaCall?.messages || [];
            const firstMessage = messages[0];
            const time = firstMessage?.time || '21:05';
            const hour = time.match(/(\d{1,2}):/)?.[1] || '21';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“ž BTK Görüşme Sorusu</strong><br>
                            Görüşme kayıtlarını inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Sema Karam'ın avukatı ile görüştüğü saat kaçtır? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 1: Adli Tıp - Digoksin seviyesi
        () => {
            const reports = caseData.reports || [];
            const autopsyReport = reports.find(r => r.type === 'autopsy') || {};
            const details = autopsyReport.details || '';
            const digoxinMatch = details.match(/0\.\d+ ng\/mL/);
            const digoxinLevel = digoxinMatch ? digoxinMatch[0].split(' ')[0] : '0.8';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                            Adli Tıp raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Maktulün kanındaki Digoksin seviyesi kaçtır? (Sadece sayı, ondalık sayı olarak girin)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece sayı):</label>
                            <input type="text" id="puzzle-answer" 
                                   placeholder="Sayıyı girin" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = this.value.replace(/[^0-9.]/g, '');">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: digoxinLevel,
                footer: `
                    <button data-puzzle-answer="${digoxinLevel}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 2: İfade - Sema'nın yemeği yarıda bıraktığı saat
        () => {
            const suspects = caseData.suspects || [];
            const sema = suspects.find(s => s.id === 'sema-karam');
            const statement = sema?.statement?.content || '';
            const hourMatch = statement.match(/Saat (\d{1,2})/);
            const hour = hourMatch ? hourMatch[1] : '20';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“ İfade Sorusu</strong><br>
                            Şüpheli ifadelerini inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Sema Karam'ın ifadesine göre, yemeği yarıda bıraktığı saat kaçtır? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 3: BTK - Burak'ın tefecilerle görüştüğü saat
        () => {
            const whatsappConvs = caseData.whatsappConversations || [];
            const burakConv = whatsappConvs.find(c => c.participants && c.participants.includes('Burak Demir'));
            const messages = burakConv?.messages || [];
            const firstMessage = messages[0];
            const time = firstMessage?.time || '19:45';
            const hour = time.match(/(\d{1,2}):/)?.[1] || '19';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“ž BTK Görüşme Sorusu</strong><br>
                            Görüşme kayıtlarını inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Burak Demir'in tefecilerle görüştüğü saat kaçtır? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 4: Adli Tıp - Ölüm zamanı başlangıç saati
        () => {
            const reports = caseData.reports || [];
            const autopsyReport = reports.find(r => r.type === 'autopsy') || {};
            const timeOfDeath = autopsyReport.timeOfDeath || '23:00 - 01:00';
            const hourMatch = timeOfDeath.match(/(\d{1,2}):\d{2}/);
            const hour = hourMatch ? hourMatch[1] : '23';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                            Adli Tıp raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Adli Tıp raporuna göre, ölüm zamanı aralığının başlangıç saati kaçtır? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 5: BTK - Elif'in Sema ile görüştüğü saat
        () => {
            const whatsappConvs = caseData.whatsappConversations || [];
            const elifSemaConv = whatsappConvs.find(c => c.participants && c.participants.includes('Elif Soykan') && c.participants.includes('Sema Karam'));
            const messages = elifSemaConv?.messages || [];
            const firstMessage = messages[0];
            const time = firstMessage?.time || '18:30';
            const hour = time.match(/(\d{1,2}):/)?.[1] || '18';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“ž BTK Görüşme Sorusu</strong><br>
                            Görüşme kayıtlarını inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Elif Soykan'ın Sema Karam ile WhatsApp görüşmesi saat kaçta başlamıştır? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 6: Adli Tıp - Ölüm nedeni (ana kelime)
        () => {
            const reports = caseData.reports || [];
            const autopsyReport = reports.find(r => r.type === 'autopsy') || {};
            const causeOfDeath = autopsyReport.causeOfDeath || 'Kalp Durması';
            const answer = causeOfDeath.split(' ')[0].toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '') || 'KALP';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                            Adli Tıp raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Adli Tıp raporuna göre ölüm nedeni nedir? (Sadece ana kelime, büyük harfle)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Ana kelime):</label>
                            <input type="text" id="puzzle-answer" 
                                   placeholder="Kelimeyi girin" 
                                   style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; text-transform: uppercase;"
                                   oninput="this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: answer,
                footer: `
                    <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        }
    ];

    // Delil indeksine göre bulmaca tipi seç
    const puzzleType = evidenceIndex % puzzleTypes.length;
    return puzzleTypes[puzzleType]();
}

// Kaldirilan Vaka için özel bulmaca fonksiyonu (BTK + Adli Tıp + Dijital raporlar)
function generateRemovedCase2Puzzle(evidence, evidenceIndex) {
    const puzzleTypes = [
        // 0: ATHENA Sistem Kayıtları - Anormal biyometrik veri saati
        () => {
            const reports = caseData.reports || [];
            const digitalReport = reports.find(r => r.type === 'digital') || {};
            const findings = digitalReport.findings || [];
            const athenaLog = findings.find(f => f.item && f.item.includes('ATHENA Sistem Log'));
            const result = athenaLog?.result || '';
            const hourMatch = result.match(/22:15/);
            const hour = hourMatch ? '22' : '22';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ’» Dijital Delil Analizi Sorusu</strong><br>
                            Dijital Delil Analizi raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">ATHENA sistem kayıtlarına göre, anormal biyometrik veri alarmı saat kaçta kaydedilmiştir? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: '22',
                footer: `
                    <button data-puzzle-answer="22" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 1: İnsülin Kalemi - Potasyum Klorür konsantrasyonu
        () => {
            const reports = caseData.reports || [];
            const autopsyReport = reports.find(r => r.type === 'autopsy') || {};
            const keyFinding = autopsyReport.keyFinding || '';
            const concentrationMatch = keyFinding.match(/%(\d+)/);
            const concentration = concentrationMatch ? concentrationMatch[1] : '10';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                            Adli Tıp raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Otopsi raporuna göre, İnsülin Kalemi içindeki Potasyum Klorür solüsyonunun konsantrasyonu yüzde kaçtır? (Sadece sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece sayı):</label>
                            <input type="number" id="puzzle-answer" min="0" max="100" 
                                   placeholder="Yüzde (0-100)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(100, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: concentration,
                footer: `
                    <button data-puzzle-answer="${concentration}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 2: E-posta - Mert Sönmez'in e-postası saati
        () => {
            const evidence = caseData.evidence.find(e => e.id === 'evidence-email') || {};
            const description = evidence.description || '';
            const timeMatch = description.match(/(\d{1,2}):(\d{2})/);
            const hour = timeMatch ? timeMatch[1] : '18';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“§ Delil Sorusu</strong><br>
                            Delil açıklamalarını inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Mert Sönmez'in Aslı Gökçe'ye gönderdiği e-posta saat kaçta gönderilmiştir? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 3: ATHENA Ses Kaydı - Ses klonlama yüzdesi
        () => {
            const reports = caseData.reports || [];
            const digitalReport = reports.find(r => r.type === 'digital') || {};
            const findings = digitalReport.findings || [];
            const voiceAnalysis = findings.find(f => f.item && f.item.includes('Ses Analizi'));
            const result = voiceAnalysis?.result || '';
            const percentMatch = result.match(/%(\d+)/);
            const percent = percentMatch ? percentMatch[1] : '85';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ’» Dijital Delil Analizi Sorusu</strong><br>
                            Dijital Delil Analizi raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Ses analizi raporuna göre, ATHENA ses kaydının AI tabanlı ses klonlama olma olasılığı yüzde kaçtır? (Sadece sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece sayı):</label>
                            <input type="number" id="puzzle-answer" min="0" max="100" 
                                   placeholder="Yüzde (0-100)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(100, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: percent,
                footer: `
                    <button data-puzzle-answer="${percent}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 4: Apple Watch - Kalp durması saati
        () => {
            const evidence = caseData.evidence.find(e => e.id === 'evidence-smartwatch') || {};
            const description = evidence.description || '';
            const timeMatch = description.match(/22:(\d{2})/);
            const hour = timeMatch ? '22' : '22';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“± Biyometrik Veri Sorusu</strong><br>
                            Delil açıklamalarını inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Apple Watch biyometrik verilerine göre, kalp durması saat kaçta kaydedilmiştir? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 5: BTK - Selin Vural'ın arama saati
        () => {
            const phoneCalls = caseData.phoneCalls || [];
            const selinCall = phoneCalls.find(c => c.participants && c.participants.includes('Selin Vural'));
            const messages = selinCall?.messages || [];
            const firstMessage = messages[0];
            const time = firstMessage?.time || selinCall?.date || '21:58';
            const hourMatch = time.match(/(\d{1,2}):/);
            const hour = hourMatch ? hourMatch[1] : '21';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ“ž BTK Görüşme Sorusu</strong><br>
                            Görüşme kayıtlarını inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Selin Vural'ın maktulle görüştüğü saat kaçtır? (Sadece saat, 0-23 arası sayı)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                            <input type="number" id="puzzle-answer" min="0" max="23" 
                                   placeholder="Saat (0-23)" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: hour,
                footer: `
                    <button data-puzzle-answer="${hour}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        },
        // 6: Otopsi - Potasyum seviyesi
        () => {
            const reports = caseData.reports || [];
            const autopsyReport = reports.find(r => r.type === 'autopsy') || {};
            const details = autopsyReport.details || '';
            const potassiumMatch = details.match(/(\d+\.\d+) mEq\/L/);
            const potassium = potassiumMatch ? potassiumMatch[1] : '6.8';

            return {
                html: `
                    <div class="puzzle-content">
                        <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                            <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                            Adli Tıp raporunu inceleyerek soruyu cevaplayın.
                        </p>
                        <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                            <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                            <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Otopsi raporuna göre, maktulün kanındaki potasyum seviyesi kaç mEq/L'dir? (Sadece sayı, ondalık sayı olarak girin)</p>
                        </div>
                        <div style="margin-bottom: 1.5rem;">
                            <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece sayı):</label>
                            <input type="text" id="puzzle-answer" 
                                   placeholder="Sayıyı girin" 
                                   style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                                   oninput="this.value = this.value.replace(/[^0-9.]/g, '');">
                        </div>
                        <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
                    </div>
                `,
                answer: potassium,
                footer: `
                    <button data-puzzle-answer="${potassium}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                        âœ… Cevabı Kontrol Et
                    </button>
                `
            };
        }
    ];

    // Delil indeksine göre bulmaca tipi seç
    const puzzleType = evidenceIndex % puzzleTypes.length;
    return puzzleTypes[puzzleType]();
}

// Puzzle Type 1: Autopsy Report Question
function generateNumberCodePuzzle(evidence) {
    // Question about autopsy report - cause of death or time of death
    const reports = caseData.reports || [];
    const autopsyReport = reports.find(r => r.type === 'autopsy') || reports[0] || {};
    const causeOfDeath = autopsyReport.causeOfDeath || '';
    const timeOfDeath = autopsyReport.timeOfDeath || '';

    // Extract hour from time of death (e.g., "23:00 - 01:00" -> "23")
    const timeMatch = timeOfDeath.match(/(\d{1,2}):\d{2}/);
    const deathHour = timeMatch ? timeMatch[1] : '';

    // Question: What hour did the death occur? (first hour mentioned)
    const question = `Adli Tıp raporuna göre, ölüm zamanı aralığının başlangıç saati kaçtır? (Sadece saat, 0-23 arası sayı)`;
    const answer = deathHour || '23';

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                    Adli Tıp raporunu inceleyerek soruyu cevaplayın.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                    ${timeOfDeath ? `<p style="color: #666; font-size: 0.9rem; margin-top: 1rem; font-style: italic;">Ölüm zamanı: ${timeOfDeath}</p>` : ''}
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece saat):</label>
                    <input type="number" id="puzzle-answer" min="0" max="23" 
                           placeholder="Saat (0-23)" 
                           style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                           oninput="this.value = Math.max(0, Math.min(23, parseInt(this.value) || 0));">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Puzzle Type 2: BTK Conversation Question
function generateWordPuzzle(evidence) {
    // Question about WhatsApp/phone conversations
    const conversations = caseData.conversations || [];
    if (conversations.length === 0) {
        return generateAutopsyQuestion(evidence);
    }

    // Pick a random conversation
    const conv = conversations[Math.floor(Math.random() * conversations.length)];
    const messages = conv.messages || [];
    if (messages.length === 0) {
        return generateAutopsyQuestion(evidence);
    }

    // Question: Who sent the first message? or What time was the first message?
    const firstMessage = messages[0];
    const senderName = firstMessage.senderName || firstMessage.sender || '';
    const messageTime = firstMessage.time || '';

    // Extract hour from time
    const timeMatch = messageTime.match(/(\d{1,2}):\d{2}/);
    const messageHour = timeMatch ? timeMatch[1] : '';

    // Randomly choose between sender name or hour
    const useSender = Math.random() > 0.5;
    const question = useSender
        ? `"${conv.title || 'Bu konuşma'}" konuşmasında ilk mesajı kim göndermiştir? (Sadece isim, büyük harfle)`
        : `"${conv.title || 'Bu konuşma'}" konuşmasında ilk mesaj saat kaçta gönderilmiştir? (Sadece saat, 0-23 arası sayı)`;
    const answer = useSender ? senderName.split(' ')[0].toUpperCase() : messageHour;

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ“ž BTK Konuşma Sorusu</strong><br>
                    Görüşme kayıtlarını inceleyerek soruyu cevaplayın.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                    <p style="color: #666; font-size: 0.9rem; margin-top: 1rem; font-style: italic;">
                        Konuşma: <strong>${conv.title || 'Bilinmeyen'}</strong>
                    </p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap:</label>
                    <input type="text" id="puzzle-answer" 
                           placeholder="${useSender ? 'İsmi girin' : 'Saat (0-23)'}" 
                           style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; text-transform: uppercase;"
                           oninput="${useSender ? "this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');" : "this.value = this.value.replace(/[^0-9]/g, '');"}">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Puzzle Type 3: Autopsy Finding Question
function generateLogicPuzzle(evidence) {
    // Question about autopsy report findings
    const reports = caseData.reports || [];
    const autopsyReport = reports.find(r => r.type === 'autopsy') || reports[0] || {};
    const causeOfDeath = autopsyReport.causeOfDeath || '';
    const keyFinding = autopsyReport.keyFinding || '';

    // Extract key word from cause of death (first significant word)
    const causeWords = causeOfDeath.split(' ').filter(w => w.length > 3);
    const answer = causeWords[0]?.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '') || 'KALP';

    const question = `Adli Tıp raporuna göre ölüm nedeni nedir? (Sadece ana kelime, büyük harfle)`;

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ”¬ Adli Tıp Bulgu Sorusu</strong><br>
                    Adli Tıp raporundaki ölüm nedenini hatırlayın.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Ana kelime):</label>
                    <input type="text" id="puzzle-answer" 
                           placeholder="Kelimeyi girin" 
                           style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; text-transform: uppercase;"
                           oninput="this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Puzzle Type 4: Suspect Question
function generateSequencePuzzle(evidence) {
    // Question about suspects
    const suspects = caseData.suspects || [];
    if (suspects.length === 0) {
        return generateAutopsyQuestion(evidence);
    }

    // Question: How many suspects? or First suspect's first name?
    const suspectCount = suspects.length;
    const firstSuspect = suspects[0];
    const firstName = firstSuspect.firstName || firstSuspect.name?.split(' ')[0] || '';

    const useCount = Math.random() > 0.5;
    const question = useCount
        ? `Bu vakada kaç şüpheli vardır? (Sadece sayı)`
        : `İlk şüphelinin adı nedir? (Sadece isim, büyük harfle)`;
    const answer = useCount ? String(suspectCount) : firstName.toUpperCase();

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ‘¥ Şüpheli Sorusu</strong><br>
                    Vaka dosyasındaki şüpheliler hakkında soru.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap:</label>
                    <input type="${useCount ? 'number' : 'text'}" id="puzzle-answer" 
                           placeholder="${useCount ? 'Sayı' : 'İsmi girin'}" 
                           style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; ${useCount ? '' : 'text-transform: uppercase;'}"
                           oninput="${useCount ? '' : "this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');"}">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Puzzle Type 5: Victim Question
function generatePatternPuzzle(evidence) {
    // Question about victim
    const victim = caseData.victim || {};
    const victimName = victim.name || '';
    const victimAge = victim.age || 0;

    const useName = Math.random() > 0.5;
    const question = useName
        ? `Maktulün adı nedir? (Sadece ilk isim, büyük harfle)`
        : `Maktulün yaşı kaçtır? (Sadece sayı)`;
    const answer = useName ? victimName.split(' ')[0].toUpperCase() : String(victimAge);

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ•µï¸ Maktul Sorusu</strong><br>
                    Vaka dosyasındaki maktul hakkında soru.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap:</label>
                    <input type="${useName ? 'text' : 'number'}" id="puzzle-answer" 
                           placeholder="${useName ? 'İsmi girin' : 'Yaş'}" 
                           style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; ${useName ? 'text-transform: uppercase;' : ''}"
                           oninput="${useName ? "this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');" : ''}">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Puzzle Type 6: Memory Question (Suspect Count)
function generateMemoryPuzzle(evidence) {
    // Question about number of suspects
    const suspects = caseData.suspects || [];
    const suspectCount = suspects.length;

    const question = `Bu vakada kaç şüpheli bulunmaktadır? (Sadece sayı)`;

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ‘¥ Şüpheli Sayısı Sorusu</strong><br>
                    Vaka dosyasındaki şüpheli sayısı hakkında soru.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap (Sadece sayı):</label>
                    <input type="number" id="puzzle-answer" min="1" max="20" 
                           placeholder="Sayı" 
                           style="width: 100%; padding: 1rem; font-size: 1.5rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 700;"
                           oninput="this.value = Math.max(1, Math.min(20, parseInt(this.value) || 1));">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: String(suspectCount),
        footer: `
            <button data-puzzle-answer="${suspectCount}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Emoji Memory Match Game
function generateEmojiMemoryMatch(evidence) {
    const emojis = ['ðŸ”', 'ðŸ”', 'âš–ï¸', 'ðŸŽ¯', 'ðŸ’¼', 'ðŸ“‹', 'ðŸ”‘', 'ðŸ”Ž', 'ðŸ“', 'âš¡', 'ðŸŽª', 'ðŸ”¬'];

    // Select 6 random emojis for the game
    const selectedEmojis = [];
    while (selectedEmojis.length < 6) {
        const randomEmoji = emojis[Math.floor(Math.random() * emojis.length)];
        if (!selectedEmojis.includes(randomEmoji)) {
            selectedEmojis.push(randomEmoji);
        }
    }

    // Create doubled array and shuffle
    const doubledEmojis = [...selectedEmojis, ...selectedEmojis].sort(() => 0.5 - Math.random());

    let gameHtml = `
        <div class="emoji-memory-game-container">
            <div class="emoji-memory-game-header">
                <p style="margin-bottom: 1rem; color: #1a1a1a; font-weight: 500; line-height: 1.7; text-align: center;">
                    <strong>ðŸ§  Emoji Hafıza Oyunu</strong><br>
                    Tüm çiftleri eşleştirerek delili aç!
                </p>
                <div class="emoji-game-score">Eşleşen: <span id="emoji-game-score">0</span>/6</div>
            </div>
            <div class="emoji-game-board" id="emoji-game-board"></div>
            <div class="emoji-win-message" id="emoji-win-message" style="display: none;">
                ðŸŽ‰ Tüm çiftleri eşleştirdiniz! Delil açılıyor... ðŸŽ‰
            </div>
        </div>
    `;

    // Store game state in a closure
    const gameState = {
        doubledEmojis: doubledEmojis,
        firstCard: null,
        lockBoard: false,
        matchesFound: 0,
        totalPairs: 6,
        completed: false
    };

    // Return HTML and a custom handler
    return {
        html: gameHtml,
        answer: 'COMPLETE', // Special answer that indicates completion-based puzzle
        footer: '', // No footer button needed - completion unlocks automatically
        gameState: gameState,
        setupGame: function () {
            const gameBoard = document.getElementById('emoji-game-board');
            const scoreDisplay = document.getElementById('emoji-game-score');
            const winMessage = document.getElementById('emoji-win-message');

            if (!gameBoard) return;

            gameBoard.innerHTML = '';

            gameState.doubledEmojis.forEach((emoji, index) => {
                const card = document.createElement('div');
                card.className = 'emoji-memory-card';
                card.dataset.emoji = emoji;
                card.dataset.index = index;
                card.textContent = '';
                card.onclick = () => revealEmojiCard(card, gameState, scoreDisplay, winMessage);
                gameBoard.appendChild(card);
            });
        }
    };
}

function revealEmojiCard(card, gameState, scoreDisplay, winMessage) {
    if (gameState.lockBoard || card.classList.contains('revealed') || card.classList.contains('matched') || gameState.completed) return;

    card.classList.add('revealed');
    card.textContent = card.dataset.emoji;

    if (!gameState.firstCard) {
        gameState.firstCard = card;
    } else {
        gameState.lockBoard = true;

        if (gameState.firstCard.dataset.emoji === card.dataset.emoji) {
            // Match found!
            gameState.firstCard.classList.add('matched');
            card.classList.add('matched');
            gameState.matchesFound++;

            if (scoreDisplay) {
                scoreDisplay.textContent = gameState.matchesFound;
            }

            if (gameState.matchesFound === gameState.totalPairs) {
                // Game completed!
                gameState.completed = true;
                if (winMessage) {
                    winMessage.style.display = 'block';
                }

                // Auto-unlock evidence after 1.5 seconds
                setTimeout(() => {
                    unlockEvidenceAfterPuzzle();
                }, 1500);
            }

            resetEmojiTurn(gameState);
        } else {
            // No match - flip back
            setTimeout(() => {
                gameState.firstCard.classList.remove('revealed');
                card.classList.remove('revealed');
                gameState.firstCard.textContent = '';
                card.textContent = '';
                resetEmojiTurn(gameState);
            }, 800);
        }
    }
}

function resetEmojiTurn(gameState) {
    gameState.firstCard = null;
    gameState.lockBoard = false;
}

// Unlock evidence after emoji memory match game is completed
function unlockEvidenceAfterPuzzle() {
    if (currentPuzzleEvidence) {
        // Play evidence unlock sound effect
        playSoundEffect('evidence-unlock', 0.7);
        unlockedEvidence[currentPuzzleEvidence.id] = true;
        saveLockedState();
        populateEvidence();
        updateVisualBoardOnEvidenceUnlock();
        closePuzzleModal();
        showModal('Başarılı âœ…', `${currentPuzzleEvidence.title} delili başarıyla açıldı! Artık detaylarını inceleyebilirsiniz.`);
    }
}

// Puzzle Type 7: Evidence Question
function generateCipherPuzzle(evidence) {
    // Question about evidence or case details
    const evidenceList = caseData.evidence || [];
    const caseType = caseData.caseType || '';

    // Question: How many evidence items? or Case type?
    const evidenceCount = evidenceList.length;
    const caseTypeWords = caseType.split(' ').filter(w => w.length > 3);
    const caseTypeWord = caseTypeWords[0]?.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '') || 'CİNAYET';

    const useCount = Math.random() > 0.5;
    const question = useCount
        ? `Bu vakada kaç delil bulunmaktadır? (Sadece sayı)`
        : `Vaka türü nedir? (Sadece ana kelime, büyük harfle)`;
    const answer = useCount ? String(evidenceCount) : caseTypeWord;

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ“‹ Vaka Detayı Sorusu</strong><br>
                    Vaka dosyasındaki genel bilgiler hakkında soru.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">${question}</p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap:</label>
                    <input type="${useCount ? 'number' : 'text'}" id="puzzle-answer" 
                           placeholder="${useCount ? 'Sayı' : 'Kelimeyi girin'}" 
                           style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; ${useCount ? '' : 'text-transform: uppercase;'}"
                           oninput="${useCount ? '' : "this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');"}">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Helper function for fallback autopsy question
function generateAutopsyQuestion(evidence) {
    const reports = caseData.reports || [];
    const autopsyReport = reports.find(r => r.type === 'autopsy') || reports[0] || {};
    const causeOfDeath = autopsyReport.causeOfDeath || 'KALP DURMASI';
    const answer = causeOfDeath.split(' ')[0].toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '') || 'KALP';

    return {
        html: `
            <div class="puzzle-content">
                <p style="margin-bottom: 1.5rem; color: #1a1a1a; font-weight: 500; line-height: 1.7;">
                    <strong>ðŸ¥ Adli Tıp Raporu Sorusu</strong><br>
                    Adli Tıp raporundaki ölüm nedenini hatırlayın.
                </p>
                <div style="background: #f9f9f9; padding: 1.5rem; border-radius: 8px; margin-bottom: 1.5rem; border-left: 4px solid #8b0000;">
                    <p style="color: #8b0000; font-weight: 700; margin-bottom: 0.5rem;">â“ Soru:</p>
                    <p style="color: #1a1a1a; font-weight: 500; font-size: 1.1rem;">Adli Tıp raporuna göre ölüm nedeni nedir? (Sadece ana kelime, büyük harfle)</p>
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="display: block; margin-bottom: 0.5rem; color: #1a1a1a; font-weight: 600;">Cevap:</label>
                    <input type="text" id="puzzle-answer" 
                           placeholder="Kelimeyi girin" 
                           style="width: 100%; padding: 1rem; font-size: 1.2rem; text-align: center; border: 2px solid #ddd; border-radius: 5px; font-weight: 600; text-transform: uppercase;"
                           oninput="this.value = this.value.toUpperCase().replace(/[^A-ZÇĞİÖŞÜ]/g, '');">
                </div>
                <div id="puzzle-feedback" style="margin-top: 1rem; font-weight: 600;"></div>
            </div>
        `,
        answer: answer,
        footer: `
            <button data-puzzle-answer="${answer}" class="btn-primary" style="width: 100%; padding: 1rem; font-size: 1.1rem; font-weight: 700;">
                âœ… Cevabı Kontrol Et
            </button>
        `
    };
}

// Check puzzle answer
function checkPuzzleAnswer(correctAnswer) {
    const answerInput = document.getElementById('puzzle-answer');
    const feedbackDiv = document.getElementById('puzzle-feedback');
    const puzzleModal = document.getElementById('puzzle-modal-overlay');

    if (!answerInput || !feedbackDiv) {
        console.error('Puzzle answer elements not found');
        return;
    }

    // Get correct answer from parameter or data attribute
    let correct = correctAnswer;
    if (!correct && puzzleModal) {
        correct = puzzleModal.getAttribute('data-correct-answer') || '';
    }

    if (!correct) {
        console.error('Correct answer not found');
        feedbackDiv.innerHTML = '<p style="color: #dc3545; font-weight: 700; font-size: 1.1rem;">âŒ Hata: Doğru cevap bulunamadı.</p>';
        return;
    }

    const userAnswer = answerInput.value.trim().toUpperCase();
    const correctUpper = correct.toUpperCase();

    if (userAnswer === correctUpper) {
        // Correct answer - unlock evidence
        feedbackDiv.innerHTML = '<p style="color: #28a745; font-weight: 700; font-size: 1.1rem;">âœ… Doğru! Delil açılıyor...</p>';

        setTimeout(() => {
            if (currentPuzzleEvidence) {
                // Play evidence unlock sound effect
                playSoundEffect('evidence-unlock', 0.7);
                unlockedEvidence[currentPuzzleEvidence.id] = true;
                saveLockedState();
                populateEvidence();
                updateVisualBoardOnEvidenceUnlock();
                closePuzzleModal();
                showModal('Başarılı âœ…', `${currentPuzzleEvidence.title} delili başarıyla açıldı! Artık detaylarını inceleyebilirsiniz.`);
            }
        }, 1000);
    } else {
        // Wrong answer
        feedbackDiv.innerHTML = '<p style="color: #dc3545; font-weight: 700; font-size: 1.1rem;">âŒ Yanlış cevap. Tekrar deneyin.</p>';
        answerInput.value = '';
        answerInput.focus();
    }
}

// Make functions globally accessible
window.showEvidencePuzzle = showEvidencePuzzle;
window.closePuzzleModal = closePuzzleModal;
window.checkPuzzleAnswer = checkPuzzleAnswer;
window.unlockEvidenceAfterPuzzle = unlockEvidenceAfterPuzzle;

// ============================================
// GÖRSEL DEDEKTİF PANOSU
// ============================================

// Global variables for visual board
// boardItems declared at top
// visualConnections declared at top
let isConnectingMode = false;
// connectingFrom/connectingFromType declared at top

// Initialize visual board
function initializeVisualBoard() {
    const visualBoard = document.getElementById('visual-board');
    const canvas = document.getElementById('connection-canvas');
    if (!visualBoard || !canvas) return;

    // Load saved board state
    loadBoardState();

    // Setup canvas
    setupCanvas();

    // Populate visual board with suspects and evidence
    populateVisualBoard();

    // Setup drag and drop
    setupDragAndDrop();

    // Setup connection mode
    setupConnectionMode();

    // Draw connections
    drawConnections();
}

// Setup canvas for drawing connections
let canvasContext = null;
function setupCanvas() {
    const canvas = document.getElementById('connection-canvas');
    const container = document.getElementById('visual-board-container');
    if (!canvas || !container) return;

    const resizeCanvas = () => {
        // Use device pixel ratio for crisp lines on high-DPI displays
        const dpr = window.devicePixelRatio || 1;
        const rect = container.getBoundingClientRect();

        // Get container dimensions (actual size)
        const width = rect.width;
        const height = rect.height;

        // Set internal canvas size (scaled by DPR for crisp rendering)
        canvas.width = width * dpr;
        canvas.height = height * dpr;

        // Set display size (CSS pixels - actual visual size)
        canvas.style.width = width + 'px';
        canvas.style.height = height + 'px';

        // Get context and scale it by DPR (so we draw in CSS pixels, not device pixels)
        canvasContext = canvas.getContext('2d');
        canvasContext.setTransform(1, 0, 0, 1, 0, 0); // Reset transform
        canvasContext.scale(dpr, dpr);

        // Redraw connections after resize (with a small delay to ensure layout is settled)
        setTimeout(() => drawConnections(), 100);
    };

    resizeCanvas();

    // Use ResizeObserver for better performance
    if (window.ResizeObserver) {
        const resizeObserver = new ResizeObserver(() => {
            resizeCanvas();
        });
        resizeObserver.observe(container);
    } else {
        // Fallback to window resize
        window.addEventListener('resize', resizeCanvas);
    }

    // Also redraw when visual board changes (e.g., items are added or moved)
    const visualBoard = document.getElementById('visual-board');
    if (visualBoard && window.MutationObserver) {
        const mutationObserver = new MutationObserver(() => {
            // Small delay to ensure DOM has updated
            setTimeout(() => drawConnections(), 10);
        });
        mutationObserver.observe(visualBoard, {
            childList: true,
            attributes: true,
            attributeFilter: ['style'],
            subtree: true
        });
    }
}

// Load board state from localStorage
function loadBoardState() {
    if (!currentCase) return;
    const key = `visual-board-state-${currentCase}`;
    const saved = localStorage.getItem(key);
    if (saved) {
        try {
            const state = JSON.parse(saved);
            boardItems = state.items || {};
            visualConnections = state.connections || [];
        } catch (e) {
            console.error('Error loading board state:', e);
            boardItems = {};
            visualConnections = [];
        }
    }
}

// Save board state to localStorage
function saveBoardState() {
    if (!currentCase) return;
    const key = `visual-board-state-${currentCase}`;
    const state = {
        items: boardItems,
        connections: visualConnections
    };
    localStorage.setItem(key, JSON.stringify(state));
    renderDecisionPreview();
    queueViewerProgressSync();
}

// Populate visual board with suspects and evidence
function populateVisualBoard() {
    const visualBoard = document.getElementById('visual-board');
    if (!visualBoard || !caseData) return;

    // Don't clear existing items - only add missing ones
    const existingItems = new Set();
    visualBoard.querySelectorAll('.board-item').forEach(item => {
        const itemId = item.getAttribute('data-item-id');
        if (itemId) existingItems.add(itemId);
    });

    // Get container width for layout calculations
    const containerWidth = visualBoard.parentElement.offsetWidth || 1200;

    // Add suspects to board - organized at the top
    if (caseData.suspects) {
        const suspectsCount = caseData.suspects.length;
        const cardWidth = 150;
        const cardHeight = 190;
        const horizontalPadding = 30;
        const topPadding = 30;
        const horizontalGap = 15;

        // Calculate how many cards fit per row
        const availableWidth = containerWidth - (horizontalPadding * 2);
        const cardsPerRow = Math.max(1, Math.floor(availableWidth / (cardWidth + horizontalGap)));

        caseData.suspects.forEach((suspect, index) => {
            const itemId = `suspect-${suspect.id}`;

            // Skip if already exists
            if (existingItems.has(itemId)) {
                // Update position from saved state if exists
                const savedPos = boardItems[itemId];
                if (savedPos) {
                    const existingCard = visualBoard.querySelector(`[data-item-id="${itemId}"]`);
                    if (existingCard) {
                        existingCard.style.left = `${savedPos.x}px`;
                        existingCard.style.top = `${savedPos.y}px`;
                    }
                }
                return;
            }

            // Shorten names for display
            const shortFirstName = suspect.firstName.length > 7 ? suspect.firstName.substring(0, 7) + '.' : suspect.firstName;
            const shortLastName = suspect.lastName.length > 6 ? suspect.lastName.substring(0, 6) + '.' : suspect.lastName;
            const displayName = suspect.title ? `${shortFirstName} ${shortLastName}` : `${shortFirstName} ${shortLastName}`;

            // Shorten relation text
            let shortRelation = suspect.relation;
            if (shortRelation.length > 18) {
                shortRelation = shortRelation.substring(0, 15) + '...';
            }

            const imagePath = getSuspectImagePath(suspect);
            const savedNote = loadSuspectNote(suspect.id);
            const notePreview = savedNote ? (savedNote.length > 50 ? savedNote.substring(0, 50) + '...' : savedNote) : '';

            // Get saved position or use organized layout at top
            const savedPos = boardItems[itemId];
            const defaultPos = {
                x: horizontalPadding + (index % cardsPerRow) * (cardWidth + horizontalGap),
                y: topPadding + Math.floor(index / cardsPerRow) * (cardHeight + 15)
            };
            const finalPos = savedPos || defaultPos;

            const card = document.createElement('div');
            card.className = 'board-item board-suspect-card';
            card.setAttribute('data-item-id', itemId);
            card.setAttribute('data-item-type', 'suspect');
            card.style.position = 'absolute';
            card.style.left = `${finalPos.x}px`;
            card.style.top = `${finalPos.y}px`;
            card.style.margin = '0';
            card.innerHTML = `
                <div class="suspect-photo-container">
                    <img src="${imagePath}" alt="${displayName}" onerror="this.src='../images/face/default.jpg'; this.onerror=null;" draggable="false">
                </div>
                <h4>${displayName}</h4>
                <p class="suspect-relation">${shortRelation}</p>
                ${notePreview ? `<div class="suspect-note-preview">${notePreview}</div>` : ''}
            `;

            visualBoard.appendChild(card);
            boardItems[itemId] = finalPos;
        });
    }

    // Add unlocked evidence to board - organized below suspects
    if (caseData.evidence) {
        const unlockedEvidences = caseData.evidence.filter(ev => unlockedEvidence[ev.id]);
        const suspectsCount = caseData.suspects ? caseData.suspects.length : 0;

        // Use actual suspect card dimensions for calculation
        const suspectCardWidth = 100;
        const suspectCardHeight = 130;
        const suspectHorizontalPadding = 20;
        const suspectTopPadding = 20;
        const suspectHorizontalGap = 10;
        const suspectAvailableWidth = containerWidth - (suspectHorizontalPadding * 2);
        const suspectCardsPerRow = Math.max(1, Math.floor(suspectAvailableWidth / (suspectCardWidth + suspectHorizontalGap)));
        const suspectsRows = Math.ceil(suspectsCount / suspectCardsPerRow);

        // Calculate starting Y position for evidence (below suspects with smaller gap)
        const evidenceStartY = suspectTopPadding + suspectsRows * (suspectCardHeight + 15) + 25;
        const evidenceCardWidth = 120;
        const evidenceCardHeight = 150;
        const evidenceHorizontalPadding = 20;
        const evidenceHorizontalGap = 10;
        const evidenceAvailableWidth = containerWidth - (evidenceHorizontalPadding * 2);
        const evidenceCardsPerRow = Math.max(1, Math.floor(evidenceAvailableWidth / (evidenceCardWidth + evidenceHorizontalGap)));

        unlockedEvidences.forEach((evidence, index) => {
            const itemId = `evidence-${evidence.id}`;

            // Skip if already exists
            if (existingItems.has(itemId)) {
                // Update position from saved state if exists
                const savedPos = boardItems[itemId];
                if (savedPos) {
                    const existingCard = visualBoard.querySelector(`[data-item-id="${itemId}"]`);
                    if (existingCard) {
                        existingCard.style.left = `${savedPos.x}px`;
                        existingCard.style.top = `${savedPos.y}px`;
                    }
                }
                return;
            }

            const imagePath = getEvidenceImagePath(evidence);
            const evidenceIcon = imagePath ? `<img src="${imagePath}" alt="${evidence.title}" draggable="false">` : `<span>${evidence.type === 'physical' ? 'Ã°Å¸â€Â' : evidence.type === 'digital' ? 'Ã°Å¸â€™Â»' : 'Ã°Å¸â€œâ€ž'}</span>`;

            // Get saved position or use organized layout below suspects
            const savedPos = boardItems[itemId];
            const defaultPos = {
                x: evidenceHorizontalPadding + (index % evidenceCardsPerRow) * (evidenceCardWidth + evidenceHorizontalGap),
                y: evidenceStartY + Math.floor(index / evidenceCardsPerRow) * (evidenceCardHeight + 15)
            };
            const finalPos = savedPos || defaultPos;

            const card = document.createElement('div');
            card.className = 'board-item board-evidence-card';
            card.setAttribute('data-item-id', itemId);
            card.setAttribute('data-item-type', 'evidence');
            card.style.position = 'absolute';
            card.style.left = `${finalPos.x}px`;
            card.style.top = `${finalPos.y}px`;
            card.style.margin = '0';
            card.innerHTML = `
                <div class="evidence-icon">
                    ${evidenceIcon}
                </div>
                <h4>${evidence.title}</h4>
                <div class="evidence-type">${evidence.type.toUpperCase()}</div>
            `;

            visualBoard.appendChild(card);
            boardItems[itemId] = finalPos;
        });
    }

    saveBoardState();
}

// Setup drag and drop for board items - improved version
let dragHandler = null;
function setupDragAndDrop() {
    const visualBoard = document.getElementById('visual-board');
    if (!visualBoard) return;

    // Remove old handler if exists
    if (dragHandler) {
        visualBoard.removeEventListener('pointerdown', dragHandler);
    }

    let isDragging = false;
    let dragStartX = 0;
    let dragStartY = 0;
    let startItemX = 0;
    let startItemY = 0;
    let currentDraggedItem = null;
    const dragThreshold = 1; // Minimum pixels to move before drag starts - instant response

    // Throttle connection redraws during dragging
    let drawTimeout = null;
    const throttledDrawConnections = () => {
        if (drawTimeout) return;
        drawTimeout = requestAnimationFrame(() => {
            drawConnections();
            drawTimeout = null;
        });
    };

    dragHandler = (e) => {
        const item = e.target.closest('.board-item');
        if (!item) return;

        // Don't allow dragging in connection mode
        if (isConnectingMode) {
            return;
        }

        // Don't drag if clicking on text/inputs inside the card
        if (e.target.tagName === 'TEXTAREA' || e.target.tagName === 'INPUT' || e.target.tagName === 'BUTTON' || e.target.tagName === 'IMG') {
            return;
        }

        // Prevent default to avoid text selection
        e.preventDefault();
        e.stopPropagation();

        // Get initial positions
        dragStartX = e.clientX;
        dragStartY = e.clientY;

        // Get current item position from style (already saved position)
        const itemId = item.getAttribute('data-item-id');
        let currentX = 0;
        let currentY = 0;

        if (item.style.left && item.style.top) {
            currentX = parseFloat(item.style.left) || 0;
            currentY = parseFloat(item.style.top) || 0;
        } else if (itemId && boardItems[itemId]) {
            currentX = boardItems[itemId].x || 0;
            currentY = boardItems[itemId].y || 0;
        } else {
            // Fallback: get from getBoundingClientRect
            const boardRect = visualBoard.getBoundingClientRect();
            const itemRect = item.getBoundingClientRect();
            currentX = itemRect.left - boardRect.left;
            currentY = itemRect.top - boardRect.top;
        }

        startItemX = currentX;
        startItemY = currentY;

        // Calculate offset from click point to item's top-left corner
        const boardRect = visualBoard.getBoundingClientRect();
        const itemRect = item.getBoundingClientRect();
        const clickOffsetX = dragStartX - itemRect.left;
        const clickOffsetY = dragStartY - itemRect.top;

        currentDraggedItem = item;
        isDragging = false; // Not dragging yet, waiting for threshold
        if (typeof item.setPointerCapture === 'function' && e.pointerId !== undefined) {
            item.setPointerCapture(e.pointerId);
        }

        const onMouseMove = (moveEvent) => {
            if (!currentDraggedItem || isConnectingMode) {
                cleanup();
                return;
            }

            // Start dragging immediately on first mouse move (instant response)
            if (!isDragging) {
                isDragging = true;
                currentDraggedItem.classList.add('dragging');
                currentDraggedItem.style.pointerEvents = 'none';
            }

            if (isDragging) {
                const currentBoardRect = visualBoard.getBoundingClientRect();

                // Calculate mouse position relative to board
                const mouseX = moveEvent.clientX - currentBoardRect.left;
                const mouseY = moveEvent.clientY - currentBoardRect.top;

                // Calculate new position: mouse position minus the click offset
                const newX = mouseX - clickOffsetX;
                const newY = mouseY - clickOffsetY;

                // Keep item within board bounds
                const padding = 10;
                const itemWidth = currentDraggedItem.offsetWidth;
                const itemHeight = currentDraggedItem.offsetHeight;
                const maxX = visualBoard.offsetWidth - itemWidth - padding;
                const maxY = visualBoard.offsetHeight - itemHeight - padding;

                const clampedX = Math.max(padding, Math.min(newX, maxX));
                const clampedY = Math.max(padding, Math.min(newY, maxY));

                currentDraggedItem.style.left = `${clampedX}px`;
                currentDraggedItem.style.top = `${clampedY}px`;

                // Update position in boardItems
                const itemId = currentDraggedItem.getAttribute('data-item-id');
                if (itemId) {
                    boardItems[itemId] = { x: clampedX, y: clampedY };
                }

                // Throttled redraw for performance
                throttledDrawConnections();
            }
        };

        const onMouseUp = () => {
            if (isDragging && currentDraggedItem) {
                currentDraggedItem.classList.remove('dragging');
                currentDraggedItem.style.pointerEvents = '';
                saveBoardState();
                drawConnections();
            }

            cleanup();
        };

        const onPointerCancel = () => {
            cleanup();
        };

        const cleanup = () => {
            isDragging = false;
            currentDraggedItem = null;
            document.removeEventListener('pointermove', onMouseMove);
            document.removeEventListener('pointercancel', onPointerCancel);
        };

            document.addEventListener('pointermove', onMouseMove);
            document.addEventListener('pointerup', onMouseUp, { once: true });
            document.addEventListener('pointercancel', onPointerCancel, { once: true });
    };

    visualBoard.addEventListener('pointerdown', dragHandler);
}

// Setup connection mode (click to connect items)
function setupConnectionMode() {
    const visualBoard = document.getElementById('visual-board');
    if (!visualBoard) return;

    visualBoard.addEventListener('click', (e) => {
        if (!isConnectingMode) return;

        // Don't process clicks on buttons or textareas
        if (e.target.tagName === 'BUTTON' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'INPUT') {
            return;
        }

        const item = e.target.closest('.board-item');
        if (!item) {
            // Clicked outside, cancel connection
            if (connectingFrom) {
                cancelConnection();
            }
            return;
        }

        e.preventDefault();
        e.stopPropagation();

        const itemId = item.getAttribute('data-item-id');
        const itemType = item.getAttribute('data-item-type');

        if (!connectingFrom) {
            // Start connection - highlight first item
            connectingFrom = itemId;
            connectingFromType = itemType;
            item.classList.add('connecting-selected');

            // Show helper message
            showConnectionHelper(itemType);
        } else if (connectingFrom === itemId) {
            // Clicked same item, cancel
            cancelConnection();
        } else {
            // Complete connection
            const toType = itemType;

            // Only allow suspect-suspect and suspect-evidence connections
            if ((connectingFromType === 'suspect' && toType === 'suspect') ||
                (connectingFromType === 'suspect' && toType === 'evidence')) {
                addVisualConnection(connectingFrom, itemId, connectingFromType, toType);
                // Bağlantı başarıyla kuruldu, modal gösterme
            } else {
                showModal('Uyarı', 'Bu bağlantı türü desteklenmiyor. Sadece Şüpheli-Şüpheli veya Şüpheli-Delil bağlantıları kurulabilir.');
            }

            cancelConnection();
        }
    });
}

// Show connection helper message
function showConnectionHelper(fromType) {
    const helperMsg = fromType === 'suspect'
        ? 'Bir şüpheli veya delil seçin'
        : 'Bir şüpheli seçin';

    // Helper message is shown via CSS ::before pseudo-element
    // This function can be used for additional UI feedback if needed
}

// Add visual connection
function addVisualConnection(fromId, toId, fromType, toType) {
    // Check if connection already exists
    const exists = visualConnections.some(c =>
        (c.from === fromId && c.to === toId) || (c.from === toId && c.to === fromId)
    );

    if (exists) {
        showModal('Bilgi', 'Bu bağlantı zaten mevcut.');
        return;
    }

    visualConnections.push({
        from: fromId,
        to: toId,
        fromType: fromType,
        toType: toType,
        id: `conn-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`
    });

    saveBoardState();
    drawConnections();
}

// Cancel connection mode
function cancelConnection() {
    connectingFrom = null;
    connectingFromType = null;

    const visualBoard = document.getElementById('visual-board');
    if (visualBoard) {
        // Remove connecting-selected class from all items
        visualBoard.querySelectorAll('.board-item').forEach(item => {
            item.classList.remove('connecting-selected');
        });
    }

    // Note: We don't set isConnectingMode to false here
    // It should only be toggled via the toggle button
}

// Draw connections on canvas
function drawConnections() {
    const canvas = document.getElementById('connection-canvas');
    const visualBoard = document.getElementById('visual-board');
    const container = document.getElementById('visual-board-container');

    if (!canvas || !visualBoard || !container) return;

    // Use requestAnimationFrame for smoother rendering
    requestAnimationFrame(() => {
        // Use the canvas context (already scaled by DPR in setupCanvas)
        // Note: We get a fresh context each time, but setupCanvas scales it properly
        const ctx = canvas.getContext('2d');
        const dpr = window.devicePixelRatio || 1;
        const containerRect = container.getBoundingClientRect();
        const containerStyle = window.getComputedStyle(container);
        const borderLeft = parseFloat(containerStyle.borderLeftWidth) || 0;
        const borderTop = parseFloat(containerStyle.borderTopWidth) || 0;

        // Reset transform and scale (in case context was reset)
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.scale(dpr, dpr);

        // Clear canvas (in CSS pixels, context is scaled by DPR)
        const canvasDisplayWidth = containerRect.width;
        const canvasDisplayHeight = containerRect.height;
        ctx.clearRect(0, 0, canvasDisplayWidth, canvasDisplayHeight);

        visualConnections.forEach((connection, index) => {
            const fromItem = document.querySelector(`[data-item-id="${connection.from}"]`);
            const toItem = document.querySelector(`[data-item-id="${connection.to}"]`);

            if (!fromItem || !toItem) return;

            // Get item positions
            const fromRect = fromItem.getBoundingClientRect();
            const toRect = toItem.getBoundingClientRect();

            // Calculate center points relative to container (in CSS pixels, context is already scaled)
            const fromX = fromRect.left - containerRect.left - borderLeft + fromRect.width / 2;
            const fromY = fromRect.top - containerRect.top - borderTop + fromRect.height / 2;
            const toX = toRect.left - containerRect.left - borderLeft + toRect.width / 2;
            const toY = toRect.top - containerRect.top - borderTop + toRect.height / 2;

            // Draw connection line - red string style
            // Draw shadow first (behind the line) for depth
            ctx.strokeStyle = 'rgba(0, 0, 0, 0.25)';
            ctx.lineWidth = 5;
            ctx.lineCap = 'round';
            ctx.lineJoin = 'round';
            ctx.globalCompositeOperation = 'destination-over';
            ctx.beginPath();
            ctx.moveTo(fromX + 1, fromY + 1);
            ctx.lineTo(toX + 1, toY + 1);
            ctx.stroke();
            ctx.globalCompositeOperation = 'source-over';

            // Draw main red string line
            ctx.strokeStyle = '#b71c1c';
            ctx.lineWidth = 3;
            ctx.lineCap = 'round';
            ctx.lineJoin = 'round';
            ctx.setLineDash([]);
            ctx.shadowColor = 'rgba(183, 28, 28, 0.3)';
            ctx.shadowBlur = 4;

            ctx.beginPath();
            ctx.moveTo(fromX, fromY);
            ctx.lineTo(toX, toY);
            ctx.stroke();

            // Reset shadow
            ctx.shadowColor = 'transparent';
            ctx.shadowBlur = 0;

            // Draw arrow at the end
            const angle = Math.atan2(toY - fromY, toX - fromX);
            const arrowLength = 12;
            const arrowAngle = Math.PI / 6;
            const arrowBackOffset = 10; // Distance from item center to start arrow (in pixels)

            // Calculate arrow start point (slightly before reaching the item edge)
            const arrowStartX = toX - Math.cos(angle) * arrowBackOffset;
            const arrowStartY = toY - Math.sin(angle) * arrowBackOffset;

            // Draw arrow head (filled triangle) - red string style
            ctx.fillStyle = '#b71c1c';
            ctx.strokeStyle = '#8b0000';
            ctx.lineWidth = 2;

            ctx.beginPath();
            ctx.moveTo(toX, toY);
            ctx.lineTo(
                toX - arrowLength * Math.cos(angle - arrowAngle),
                toY - arrowLength * Math.sin(angle - arrowAngle)
            );
            ctx.lineTo(
                toX - arrowLength * Math.cos(angle + arrowAngle),
                toY - arrowLength * Math.sin(angle + arrowAngle)
            );
            ctx.closePath();
            ctx.fill();
            ctx.stroke();
        });
    });
}

// Toggle board view (visual/list)
function toggleBoardView() {
    const visualContainer = document.getElementById('visual-board-container');
    const listContainer = document.getElementById('list-view-container');
    const toggleBtn = document.querySelector('[data-action="toggle-board-view"]');

    if (!visualContainer || !listContainer || !toggleBtn) return;

    if (visualContainer.style.display === 'none') {
        // Show visual board
        visualContainer.style.display = 'block';
        listContainer.style.display = 'none';
        toggleBtn.textContent = 'ðŸ“‹ Liste Görünümü';

        // Initialize visual board if not already done
        const boardItems = visualContainer.querySelectorAll('.board-item');
        if (boardItems.length === 0) {
            initializeVisualBoard();
        } else {
            drawConnections();
        }
    } else {
        // Show list view
        visualContainer.style.display = 'none';
        listContainer.style.display = 'block';
        toggleBtn.textContent = 'ðŸŽ¨ Görsel Pano';

        // Populate list view
        populateSuspectNotes();
        populateConnectionNotes();
        populateEvidenceConnections();
    }
}

// Clear visual board
function clearVisualBoard() {
    if (!confirm('Panodaki tüm öğelerin pozisyonlarını ve bağlantıları silmek istediğinize emin misiniz? Bu işlem geri alınamaz!')) {
        return;
    }

    boardItems = {};
    visualConnections = [];
    saveBoardState();

    const visualBoard = document.getElementById('visual-board');
    if (visualBoard) {
        visualBoard.innerHTML = '';
    }

    const canvas = document.getElementById('connection-canvas');
    if (canvas) {
        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, canvas.width, canvas.height);
    }

    // Repopulate board with default positions
    populateVisualBoard();

    showModal('Başarılı', 'Pano temizlendi. Öğeler varsayılan pozisyonlarına döndü.');
}

// Update visual board when evidence is unlocked
function updateVisualBoardOnEvidenceUnlock() {
    // Check if visual board is visible
    const visualContainer = document.getElementById('visual-board-container');
    if (visualContainer && visualContainer.style.display !== 'none') {
        populateVisualBoard();
        drawConnections();
    }
}

// Toggle connection mode
function toggleConnectionMode() {
    isConnectingMode = !isConnectingMode;
    const visualBoard = document.getElementById('visual-board');
    const visualContainer = document.getElementById('visual-board-container');
    const toggleBtn = document.querySelector('[data-action="toggle-connection-mode"]');

    if (!visualBoard || !toggleBtn) return;

    if (isConnectingMode) {
        visualBoard.classList.add('connecting');
        if (visualContainer) {
            visualContainer.classList.add('connecting');
        }
        toggleBtn.textContent = 'Bağlantı Modunu Kapat';
        toggleBtn.style.background = '#dc3545';
        toggleBtn.style.color = '#ffffff';
        toggleBtn.style.borderColor = '#dc3545';

        // Cancel any active connection
        cancelConnection();
    } else {
        visualBoard.classList.remove('connecting');
        if (visualContainer) {
            visualContainer.classList.remove('connecting');
        }
        toggleBtn.textContent = 'Bağlantı Modu';
        toggleBtn.style.background = '';
        toggleBtn.style.color = '';
        toggleBtn.style.borderColor = '';

        // Cancel any active connection
        cancelConnection();
    }
}

async function initCaseViewer() {
    try {
        startMojibakeAutoFix();

        const params = new URLSearchParams(window.location.search);
        const requestedCase = params.get('case') || 'vaka-1';
        const requestedCaseLegacy = requestedCase.replace(/-/g, '');
        const registry = window.caseData || {};
        const registryKeys = Object.keys(registry);

        const fallbackCase = registry[requestedCase]
            ? requestedCase
            : (registry[requestedCaseLegacy]
                ? requestedCaseLegacy
                : (registry['vaka-1'] ? 'vaka-1' : (registry.vaka1 ? 'vaka1' : registryKeys[0])));

        currentCase = fallbackCase || requestedCase;
        caseData = sanitizeCaseDataForRendering(registry[currentCase]);

        if (!caseData) {
            const caseTitleEl = document.getElementById('case-title');
            if (caseTitleEl) caseTitleEl.textContent = 'Dava Dosyasi';
            const summaryEl = document.getElementById('case-summary');
            if (summaryEl) {
                summaryEl.textContent = 'Vaka verisi bulunamadı. Lütfen API bağlantısını ve vaka parametresini kontrol edin.';
            }
            return;
        }

        loadLockedState();
        await loadBackendViewerProgress();
        populateCaseInfo();
        populateSuspects();
        populateEvidence();
        populateReports();
        populateConversations();
        populateSolutionForm();
        populateBTK();
        populateAdliTip();
        populateCrossExaminationMenu();
        loadNotes();
        loadEvidenceNotes();
        loadConnectionNotes();
        loadEvidenceConnections();
        renderDecisionPreview();
        setupEventListeners();
        setupSlideButtons();

        const initialTab = window.location.hash ? window.location.hash.replace('#', '') : 'overview';
        if (initialTab) {
            switchTab(initialTab);
        }
    } catch (error) {
        console.error('case viewer init failed', error);
        const summaryEl = document.getElementById('case-summary');
        if (summaryEl) {
            summaryEl.innerHTML = '<p>Dosya yüklenirken beklenmeyen bir hata oluştu. Sayfayı yenileyin; sorun sürerse vaka verisini kontrol edin.</p>';
        }
    }
}

document.addEventListener('DOMContentLoaded', initCaseViewer);

