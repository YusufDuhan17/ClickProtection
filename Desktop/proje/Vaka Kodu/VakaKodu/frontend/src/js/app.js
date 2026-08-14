import { fetchHealth } from "./api.js";
import { buildCaseViewerUrl, loadCaseList, runCaseAccessCheck } from "./case-loader.js";
import { clearToken, getToken, setToken } from "./auth.js";
import { applyMockQueryUpdate, getApiBaseUrl, getMockQueryParamsObject } from "./utils.js";

const API_BASE = getApiBaseUrl();

const FALLBACK_CASES = [
  {
    slug: "vaka-1",
    title: "Yalıdaki Fırtına",
    summary:
      "Fırtınalı bir gecenin ardından Sarıyer'deki tarihi bir yalıda açılan dosya, kapalı kapılar ardındaki ilişkileri ve belirsiz gece akışını önüne koyuyor.",
    coverImage: "",
    accessLevel: "public"
  },
  {
    slug: "vaka-2",
    title: "Morgdaki Katil",
    summary:
      "Bir hastanede başlayan kritik olaylar zinciri, eksik kayıtlar ve çelişkili ifadelerle giderek daha karmaşık bir dosyaya dönüşüyor.",
    coverImage: "",
    accessLevel: "auth"
  },
  {
    slug: "vaka-3",
    title: "Ankara'da Soğuk Ayaz",
    summary:
      "Ankara'daki görkemli bir gala gecesinden sonra açılan bu dosya, kesişen rotalar ve tutarsız anlatımlarla ilerleyen soğuk bir soruşturma sunuyor.",
    coverImage: "",
    accessLevel: "auth"
  },
  {
    slug: "vaka-4",
    title: "Vaka 4: Taslak Dosya",
    summary:
      "Bu dosya henüz yazım aşamasındadır. Vaka 4 içeriği yakında eklenecektir.",
    coverImage: "",
    accessLevel: "public"
  }
];

const LEGACY_CARD_CONTENT = {
  1: {
    title: "Yalıdaki Fırtına",
    summary:
      "Fırtınalı bir gecenin ardından Sarıyer'deki tarihi bir yalıda açılan dosya, kapalı kapılar ardındaki ilişkileri ve belirsiz gece akışını önüne koyuyor. İçerideki herkesin anlatacak bir şeyi var; gerçeğe ulaşmak ise sana kalıyor."
  },
  2: {
    title: "Morgdaki Katil",
    summary:
      "Bir hastanede başlayan kritik olaylar zinciri, eksik kayıtlar ve çelişkili ifadelerle giderek daha karmaşık bir dosyaya dönüşüyor. Düzenin arkasındaki gerçek akışı çözmek için her ayrıntıyı dikkatle takip et."
  },
  3: {
    title: "Ankara'da Soğuk Ayaz",
    summary:
      "Ankara'daki görkemli bir gala gecesinden sonra açılan bu dosya, kesişen rotalar ve tutarsız anlatımlarla ilerleyen soğuk bir soruşturma sunuyor. Kalabalığın içindeki gerçek akışı kurmak tamamen senin dikkatine bağlı."
  },
  4: {
    title: "Vaka 4: Taslak Dosya",
    summary:
      "Bu dosya henüz yazım aşamasındadır. Vaka 4 için şüpheliler, deliller ve karar ekranı daha sonra eklenecektir."
  }
};

const homeOverviewState = {
  caseCount: 4,
  isFallback: false,
  healthOk: null,
  user: null
};

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeAttribute(value) {
  return escapeHtml(value).replace(/`/g, "&#96;");
}

function renderStatus(message, isError = false) {
  const statusEl = document.getElementById("status");
  if (!statusEl) return;

  const hasMessage = Boolean(String(message || "").trim());
  statusEl.textContent = hasMessage ? String(message) : "";
  statusEl.classList.toggle("hidden", !hasMessage);
  statusEl.classList.toggle("error", isError && hasMessage);
}

function getCaseImagePath(item) {
  const match = String(item.slug || "").match(/(\d+)/);
  const parsed = match ? Number(match[1]) : 1;
  if (parsed === 4) {
    return "../images/cases/vaka3.jpg";
  }
  const number = Number.isFinite(parsed) && parsed >= 1 && parsed <= 3 ? String(parsed) : "1";
  return `../images/cases/vaka${number}.jpg`;
}

function getCaseNumber(value) {
  const match = String(value || "").match(/(\d+)/);
  const parsed = match ? Number(match[1]) : 1;
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 1;
}

function clampSummary(text, maxLen = 230) {
  const normalized = String(text || "").replace(/\s+/g, " ").trim();
  if (!normalized) return "Bu dava için özet bulunamadı.";
  if (normalized.length <= maxLen) return normalized;
  return `${normalized.slice(0, maxLen).trimEnd()}...`;
}

function normalizeAccessLevel(value) {
  const normalized = String(value || "public").trim().toLowerCase();
  if (normalized === "auth" || normalized === "paid" || normalized === "public") {
    return normalized;
  }
  return "public";
}

function getAccessPresentation(accessLevel) {
  if (accessLevel === "auth") {
    return {
      label: "Kayıtlı Dosya",
      note: "Bu dosya için önce kimlik doğrulama gerekir.",
      className: "case-card__access--auth"
    };
  }

  if (accessLevel === "paid") {
    return {
      label: "Premium Dosya",
      note: "Bu dosya sadece premium erişim ile açılır.",
      className: "case-card__access--paid"
    };
  }

  return {
    label: "Açık Dosya",
    note: "Bu dosyaya hemen girip incelemeye başlayabilirsin.",
    className: "case-card__access--public"
  };
}

function normalizeCaseCardData(item) {
  const number = getCaseNumber(item.slug || item.caseNumber || item.title);
  const slug = `vaka-${number}`;
  const legacy = LEGACY_CARD_CONTENT[number] || null;
  const apiTitle = String(item.title || "").replace(/^\s*vaka\s*\d+\s*:?\s*/i, "").trim();

  return {
    ...item,
    slug,
    title: legacy?.title || apiTitle || `Vaka ${number}`,
    summary: legacy?.summary || clampSummary(item.summary),
    coverImage: getCaseImagePath({ slug }),
    accessLevel: normalizeAccessLevel(item.accessLevel)
  };
}

function toCaseBadge(index) {
  return `Vaka #${String(index + 1).padStart(3, "0")}`;
}

function renderGatePanel(accessInfo, caseItem) {
  const panel = document.getElementById("gate-panel");
  if (!panel) return;

  panel.classList.remove("hidden");
  panel.innerHTML = "";

  const reason = accessInfo.lockReason || "Erişim yok";

  const title = document.createElement("h3");
  title.textContent = `${caseItem.title} şu anda kilitli`;

  const detail = document.createElement("p");
  detail.className = "panel-note";
  detail.textContent = `Durum: ${reason}`;

  const actions = document.createElement("div");
  actions.className = "gate-actions";

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "open-case-btn";
  closeBtn.textContent = "Kapat";
  closeBtn.addEventListener("click", () => {
    panel.classList.add("hidden");
    panel.innerHTML = "";
    renderStatus("Vaka listesine geri dönüldü.");
  });
  actions.appendChild(closeBtn);

  if (reason === "Giriş Gerekli") {
    const loginBtn = document.createElement("button");
    loginBtn.type = "button";
    loginBtn.className = "open-case-btn";
    loginBtn.textContent = "Kayıt Masasına Git";
    loginBtn.addEventListener("click", () => {
      panel.classList.add("hidden");
      panel.innerHTML = "";
      setAuthDeskOpen(true);
    });
    actions.appendChild(loginBtn);
  }

  if (reason === "Satın Al") {
    const purchaseBtn = document.createElement("button");
    purchaseBtn.type = "button";
    purchaseBtn.className = "open-case-btn";
    purchaseBtn.textContent = "Mock Satın Al";
    purchaseBtn.addEventListener("click", () => {
      const current = getMockQueryParamsObject();
      const paidSet = new Set(current.paidList);
      paidSet.add(caseItem.slug);
      applyMockQueryUpdate({
        mockUser: "1",
        paidList: Array.from(paidSet)
      });
    });
    actions.appendChild(purchaseBtn);
  }

  panel.appendChild(title);
  panel.appendChild(detail);
  panel.appendChild(actions);
}

function buildCardMarkup(item, index) {
  const image = escapeAttribute(item.coverImage || getCaseImagePath(item));
  const caseNo = getCaseNumber(item.slug);
  const draftBadge = caseNo === 4 ? '<div class="case-card__badge-popular">Taslak</div>' : "";
  const safeTitle = escapeHtml(item.title);
  const safeSummary = escapeHtml(item.summary || "Bu dava için özet bulunamadı.");
  const safeUrl = escapeAttribute(buildCaseViewerUrl(item.slug));
  const safeBadge = escapeHtml(toCaseBadge(index));
  const access = getAccessPresentation(normalizeAccessLevel(item.accessLevel));
  const safeAccessLabel = escapeHtml(access.label);
  const safeAccessNote = escapeHtml(access.note);

  return `
    ${index === 2 ? '<div class="case-card__badge-popular">Yeni</div>' : draftBadge}
    <div class="case-card__image">
      <img src="${image}" alt="${safeTitle}" loading="lazy" onerror="this.onerror=null;this.src='../images/cases/vaka1.jpg';" />
    </div>
    <div class="case-card__content">
      <div class="case-card__header">
        <div class="case-card__header-inner">
          <div class="case-card__badge">${safeBadge}</div>
          <div class="case-card__access ${access.className}">${safeAccessLabel}</div>
        </div>
      </div>
      <div class="case-card__info">
        <h2 class="case-card__title">${safeTitle}</h2>
        <div class="case-card__meta">
          <span class="case-card__meta-line"></span>
          <span class="case-card__access-note">${safeAccessNote}</span>
        </div>
        <div class="case-card__text">${safeSummary}</div>
      </div>
      <div class="case-card__footer">
        <a href="${safeUrl}" class="case-card__btn" data-role="open-case-link">
          <span class="case-card__btn-text">Davaya Git</span>
          <span class="case-card__btn-icon"></span>
        </a>
      </div>
    </div>
  `;
}

function bindCaseCardInteractions(card, item) {
  const link = card.querySelector("[data-role='open-case-link']");
  if (!link) return;

  card.style.cursor = "pointer";
  card.addEventListener("click", (e) => {
    if (e.target.closest("[data-role='open-case-link']")) return;
    e.preventDefault();
    link.click();
  });

  link.addEventListener("click", async (e) => {
    e.preventDefault();
    try {
      renderStatus(`${item.title} için erişim kontrolü yapılıyor...`);
      const access = await runCaseAccessCheck(item.slug);
      if (!access.isAccessible) {
        renderStatus(`Bu vaka açılamadı: ${access.lockReason || "Erişim yok"}`, true);
        renderGatePanel(access, item);
        return;
      }
      window.location.href = buildCaseViewerUrl(item.slug);
    } catch (error) {
      renderStatus(error.message || "Erişim kontrolü sırasında hata oluştu", true);
    }
  });
}

function bindImageFallbacks() {
  const caseImages = document.querySelectorAll(".case-card__image img");
  caseImages.forEach((img) => {
    img.addEventListener("error", function onError() {
      this.style.display = "none";
      const placeholder = document.createElement("div");
      placeholder.className = "image-placeholder";
      placeholder.textContent = "🕵️";
      this.parentElement?.appendChild(placeholder);
    });
  });
}

function bindRevealAnimation() {
  const cards = document.querySelectorAll(".case-card");
  if (!cards.length) return;

  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.2 }
    );
    cards.forEach((card) => observer.observe(card));
    return;
  }

  cards.forEach((card) => card.classList.add("is-visible"));
}

function initMusicControl() {
  const musicToggle = document.getElementById("musicToggle");
  const backgroundMusic = document.getElementById("backgroundMusic");
  if (!musicToggle || !backgroundMusic) return;

  let isMusicPlaying = false;

  const setMusicState = (playing) => {
    isMusicPlaying = playing;
    musicToggle.classList.toggle("playing", playing);
    musicToggle.setAttribute("aria-pressed", playing ? "true" : "false");
    localStorage.setItem("musicPlaying", playing ? "true" : "false");
  };

  const disableMusicControl = () => {
    setMusicState(false);
    musicToggle.disabled = true;
    musicToggle.classList.add("is-disabled");
    musicToggle.setAttribute("aria-label", "Müzik kullanılamıyor");
    musicToggle.title = "Müzik şu anda kullanılamıyor";
  };

  // Avoid background requests on page load; only play after explicit interaction.
  setMusicState(false);

  backgroundMusic.addEventListener("error", disableMusicControl, { once: true });
  backgroundMusic.addEventListener("ended", () => setMusicState(false));

  musicToggle.addEventListener("click", () => {
    if (musicToggle.disabled) {
      return;
    }

    if (isMusicPlaying) {
      backgroundMusic.pause();
      setMusicState(false);
      return;
    }

    backgroundMusic
      .play()
      .then(() => {
        setMusicState(true);
      })
      .catch(() => {
        setMusicState(false);
      });
  });
}

function initLockSettingsModal() {
  const lockSettingsToggle = document.getElementById("lockSettingsToggle");
  const lockSettingsModal = document.getElementById("lockSettingsModal");
  const lockSettingsModalClose = document.getElementById("lockSettingsModalClose");
  const lockSettingsSaveBtn = document.getElementById("lockSettingsSaveBtn");
  const evidenceLockToggle = document.getElementById("evidenceLockToggle");
  const adliTipLockToggle = document.getElementById("adliTipLockToggle");
  const btkLockToggle = document.getElementById("btkLockToggle");

  if (
    !lockSettingsToggle ||
    !lockSettingsModal ||
    !lockSettingsModalClose ||
    !lockSettingsSaveBtn ||
    !evidenceLockToggle ||
    !adliTipLockToggle ||
    !btkLockToggle
  ) {
    return;
  }

  const loadLockSettings = () => {
    const evidenceLock = localStorage.getItem("evidenceLockEnabled");
    const adliTipLock = localStorage.getItem("adliTipLockEnabled");
    const btkLock = localStorage.getItem("btkLockEnabled");

    if (evidenceLock !== null) evidenceLockToggle.checked = evidenceLock === "true";
    if (adliTipLock !== null) adliTipLockToggle.checked = adliTipLock === "true";
    if (btkLock !== null) btkLockToggle.checked = btkLock === "true";
  };

  const saveLockSettings = () => {
    localStorage.setItem("evidenceLockEnabled", String(evidenceLockToggle.checked));
    localStorage.setItem("adliTipLockEnabled", String(adliTipLockToggle.checked));
    localStorage.setItem("btkLockEnabled", String(btkLockToggle.checked));
  };

  lockSettingsToggle.addEventListener("click", () => {
    loadLockSettings();
    lockSettingsModal.style.display = "flex";
  });

  lockSettingsModalClose.addEventListener("click", () => {
    lockSettingsModal.style.display = "none";
  });

  lockSettingsModal.addEventListener("click", (e) => {
    if (e.target === lockSettingsModal) {
      lockSettingsModal.style.display = "none";
    }
  });

  lockSettingsSaveBtn.addEventListener("click", () => {
    saveLockSettings();
    lockSettingsModal.style.display = "none";

    const originalText = lockSettingsSaveBtn.textContent;
    lockSettingsSaveBtn.textContent = "✓ Kaydedildi!";
    setTimeout(() => {
      lockSettingsSaveBtn.textContent = originalText;
    }, 1800);
  });

  loadLockSettings();
}

function initTutorialModal() {
  const showTutorialBtn = document.getElementById("showTutorialBtn");
  const tutorialModal = document.getElementById("tutorialModal");
  const tutorialModalClose = document.getElementById("tutorialModalClose");
  const tutorialCloseBtn = document.getElementById("tutorialCloseBtn");

  if (!showTutorialBtn || !tutorialModal || !tutorialModalClose || !tutorialCloseBtn) {
    return;
  }

  showTutorialBtn.addEventListener("click", () => {
    setTutorialModalOpen(true);
  });

  tutorialModalClose.addEventListener("click", () => {
    setTutorialModalOpen(false);
  });

  tutorialCloseBtn.addEventListener("click", () => {
    setTutorialModalOpen(false);
  });

  tutorialModal.addEventListener("click", (e) => {
    if (e.target === tutorialModal) {
      setTutorialModalOpen(false);
    }
  });
}

function setTutorialModalOpen(isOpen) {
  const tutorialModal = document.getElementById("tutorialModal");
  if (!tutorialModal) return;

  tutorialModal.style.display = isOpen ? "flex" : "none";
  tutorialModal.setAttribute("aria-hidden", isOpen ? "false" : "true");
}

function updateHomeOverview(partialState = {}) {
  Object.assign(homeOverviewState, partialState);

  const activeDetective = document.getElementById("home-active-detective");
  const accessMode = document.getElementById("home-access-mode");
  const caseCount = document.getElementById("home-case-count");
  const dataState = document.getElementById("home-data-state");
  const heroCaseCount = document.getElementById("hero-case-count");
  if (!activeDetective || !accessMode || !caseCount || !dataState) return;

  const token = getToken();
  const username = homeOverviewState.user?.username;
  activeDetective.textContent = token ? username || "Dedektif" : "Misafir";
  accessMode.textContent = token
    ? "Kimlik doğrulandı. Auth ve premium dosyalarda erişim kontrolü aktif."
    : "Kapalı dosyalar için önce kayıt masasından giriş yap.";

  caseCount.textContent = `${homeOverviewState.caseCount} dosya`;
  if (heroCaseCount) {
    heroCaseCount.textContent = String(homeOverviewState.caseCount);
  }
  if (homeOverviewState.isFallback) {
    dataState.textContent = "Sunucuya ulaşılamadı; yedek katalog gösteriliyor.";
    return;
  }

  if (homeOverviewState.healthOk === false) {
    dataState.textContent = "API yanıt vermiyor; liste son bilinen yapıyla açılıyor.";
    return;
  }

  dataState.textContent = "Canlı katalog bağlandı. Dosya özetleri ve erişim kuralları güncel.";
}

function initMissionControl() {
  const actions = document.querySelectorAll("[data-home-action]");
  actions.forEach((actionButton) => {
    actionButton.addEventListener("click", () => {
      const action = actionButton.getAttribute("data-home-action");
      if (action === "auth") {
        setAuthDeskOpen(true);
        return;
      }

      if (action === "tutorial") {
        setTutorialModalOpen(true);
        return;
      }

      if (action === "cases") {
        document.getElementById("cases")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });

  updateHomeOverview();
}

function renderAuthFeedback(message, type = "error") {
  const feedback = document.getElementById("auth-feedback");
  if (!feedback) return;
  feedback.textContent = message;
  feedback.classList.toggle("success", type === "success");
}

function setFormRequiredState(form, enabled) {
  if (!form) return;
  const fields = form.querySelectorAll("input, select, textarea");

  fields.forEach((field) => {
    if (enabled) {
      if (field.dataset.wasRequired === "true") {
        field.required = true;
      }
      return;
    }

    if (field.required) {
      field.dataset.wasRequired = "true";
      field.required = false;
    }
  });
}

function setAuthDeskOpen(isOpen) {
  const modal = document.getElementById("authDeskModal");
  const content = document.querySelector(".auth-desk-modal__content");
  if (!modal) return;

  modal.style.display = isOpen ? "flex" : "none";
  modal.setAttribute("aria-hidden", isOpen ? "false" : "true");

  if (!content) return;

  if (isOpen) {
    content.classList.remove("is-stamped");
    // Reflow is needed to replay the stamp animation on each open.
    void content.offsetWidth;
    content.classList.add("is-stamped");
    playDeskStampTone();
    return;
  }

  content.classList.remove("is-stamped");
}

function playDeskStampTone() {
  const AudioContextClass = window.AudioContext || window.webkitAudioContext;
  if (!AudioContextClass) return;

  try {
    const ctx = new AudioContextClass();
    const oscillator = ctx.createOscillator();
    const gain = ctx.createGain();

    oscillator.type = "triangle";
    oscillator.frequency.setValueAtTime(180, ctx.currentTime);
    oscillator.frequency.exponentialRampToValueAtTime(90, ctx.currentTime + 0.07);

    gain.gain.setValueAtTime(0.0001, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.07, ctx.currentTime + 0.01);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.1);

    oscillator.connect(gain);
    gain.connect(ctx.destination);

    oscillator.start(ctx.currentTime);
    oscillator.stop(ctx.currentTime + 0.11);
    oscillator.onended = () => {
      ctx.close().catch(() => {});
    };
  } catch {
    // Fail silently on browsers that block AudioContext.
  }
}

function syncAuthDeskButton(user = null) {
  const button = document.getElementById("authDeskToggle");
  if (!button) return;

  const text = button.querySelector(".auth-desk-toggle__text");
  if (!text) return;

  const token = getToken();
  if (!token) {
    text.textContent = "Kayıt Masası";
    return;
  }

  text.textContent = user?.username ? `Dedektif: ${user.username}` : "Dosya Erişimi";
}

function setAuthTab(mode) {
  const loginTab = document.getElementById("auth-tab-login");
  const registerTab = document.getElementById("auth-tab-register");
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  if (!loginTab || !registerTab || !loginForm || !registerForm) return;

  const isLogin = mode === "login";
  loginTab.classList.toggle("active", isLogin);
  registerTab.classList.toggle("active", !isLogin);
  loginTab.setAttribute("aria-selected", isLogin ? "true" : "false");
  registerTab.setAttribute("aria-selected", isLogin ? "false" : "true");
  loginForm.classList.toggle("hidden", !isLogin);
  registerForm.classList.toggle("hidden", isLogin);
  setFormRequiredState(loginForm, isLogin);
  setFormRequiredState(registerForm, !isLogin);
}

function syncAuthPanel(user = null) {
  const userPanel = document.getElementById("auth-user-panel");
  const authUserName = document.getElementById("auth-user-name");
  const authUserMeta = document.getElementById("auth-user-meta");
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const tabs = document.querySelector(".auth-tabs");

  if (!userPanel || !authUserName || !authUserMeta || !loginForm || !registerForm || !tabs) return;

  const token = getToken();
  const isLogged = Boolean(token);
  userPanel.classList.toggle("hidden", !isLogged);
  loginForm.classList.toggle("hidden", isLogged);
  registerForm.classList.add("hidden");
  tabs.style.display = isLogged ? "none" : "flex";

  if (isLogged) {
    const username = user?.username || "dedektif";
    authUserName.textContent = username;
    authUserMeta.textContent = "Kimlik doğrulandı. Auth dosyalar ve kayıtlı ilerleme artık bu profil üzerinden açılır.";
  } else {
    authUserMeta.textContent = "Kapalı dosyalar için erişim durumu burada görünür.";
  }

  syncAuthDeskButton(user);
  updateHomeOverview({ user: isLogged ? user || { username: authUserName.textContent } : null });
}

async function authRequest(path, body = null) {
  const token = getToken();
  const headers = {
    "Content-Type": "application/json"
  };

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers,
    body: body ? JSON.stringify(body) : null
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload?.ok) {
    throw new Error(payload?.error || "Kimlik doğrulama isteği başarısız");
  }

  return payload;
}

async function fetchCurrentUser() {
  const token = getToken();
  if (!token) return null;

  const response = await fetch(`${API_BASE}/auth/me`, {
    headers: {
      Authorization: `Bearer ${token}`
    }
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload?.ok) return null;
  return payload?.data?.user || null;
}

async function sendRegister({ username, email, password }) {
  const payload = await authRequest("/auth/register", { username, email, password });
  const token = payload?.data?.token;
  if (!token) {
    throw new Error("Kayıt sonrası token alınamadı");
  }
  setToken(token);
  return payload?.data?.user || null;
}

async function sendLogin({ username, password }) {
  const payload = await authRequest("/auth/login", { username, password });
  const token = payload?.data?.token;
  if (!token) {
    throw new Error("Giriş sonrası token alınamadı");
  }
  setToken(token);
  return payload?.data?.user || null;
}

async function sendLogout() {
  try {
    await authRequest("/auth/logout");
  } catch {
    // Even if backend logout fails, local token is still cleared.
  }
}

function initAuthPanel() {
  const authDeskToggle = document.getElementById("authDeskToggle");
  const authDeskModal = document.getElementById("authDeskModal");
  const authDeskModalClose = document.getElementById("authDeskModalClose");
  const loginTab = document.getElementById("auth-tab-login");
  const registerTab = document.getElementById("auth-tab-register");
  const loginForm = document.getElementById("login-form");
  const registerForm = document.getElementById("register-form");
  const logoutBtn = document.getElementById("auth-logout-btn");

  if (!loginTab || !registerTab || !loginForm || !registerForm || !logoutBtn) return;

  authDeskToggle?.addEventListener("click", () => {
    setAuthDeskOpen(true);
  });

  authDeskModalClose?.addEventListener("click", () => {
    setAuthDeskOpen(false);
  });

  authDeskModal?.addEventListener("click", (event) => {
    if (event.target === authDeskModal) {
      setAuthDeskOpen(false);
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && authDeskModal?.style.display === "flex") {
      setAuthDeskOpen(false);
    }
  });

  loginTab.addEventListener("click", () => {
    setAuthTab("login");
    renderAuthFeedback("");
  });

  registerTab.addEventListener("click", () => {
    setAuthTab("register");
    renderAuthFeedback("");
  });

  registerForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const formData = new FormData(registerForm);
    const username = String(formData.get("username") || "").trim().toLowerCase();
    const email = String(formData.get("email") || "").trim().toLowerCase();
    const password = String(formData.get("password") || "").trim();

    if (!username || !email || password.length < 8) {
      renderAuthFeedback("Geçerli kullanıcı adı, e-posta ve en az 8 karakter şifre gir.");
      return;
    }

    try {
      const user = await sendRegister({ username, email, password });
      renderAuthFeedback("Kayıt başarılı. Oturum açıldı.", "success");
      syncAuthPanel(user);
      registerForm.reset();
      initializeCases();
      setAuthDeskOpen(false);
    } catch (error) {
      renderAuthFeedback(error.message || "Kayıt sonrası giriş başarısız.");
    }
  });

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const formData = new FormData(loginForm);
    const username = String(formData.get("username") || "").trim().toLowerCase();
    const password = String(formData.get("password") || "").trim();

    if (!username || !password) {
      renderAuthFeedback("Kullanıcı adı ve şifre zorunlu.");
      return;
    }

    try {
      const user = await sendLogin({ username, password });
      renderAuthFeedback("Giriş başarılı.", "success");
      syncAuthPanel(user);
      loginForm.reset();
      initializeCases();
      setAuthDeskOpen(false);
    } catch (error) {
      renderAuthFeedback(error.message || "Giriş sırasında hata oluştu.");
    }
  });

  logoutBtn.addEventListener("click", async () => {
    await sendLogout();
    clearToken();
    renderAuthFeedback("Çıkış yapıldı.", "success");
    setAuthTab("login");
    syncAuthPanel();
    initializeCases();
    setAuthDeskOpen(false);
  });

  setAuthTab("login");
  syncAuthDeskButton();
  fetchCurrentUser()
    .then((user) => {
      if (!user) {
        clearToken();
        syncAuthPanel();
        return;
      }
      syncAuthPanel(user);
    })
    .catch(() => {
      clearToken();
      syncAuthPanel();
    });
}

function renderCaseList(items) {
  const caseList = document.getElementById("case-list");
  if (!caseList) return;

  caseList.innerHTML = "";

  items.forEach((item, index) => {
    const card = document.createElement("article");
    card.className = "case-card";
    card.dataset.caseSlug = item.slug;
    card.innerHTML = buildCardMarkup(item, index);
    bindCaseCardInteractions(card, item);
    caseList.appendChild(card);
  });

  bindImageFallbacks();
  bindRevealAnimation();
}

async function initializeCases() {
  const gatePanel = document.getElementById("gate-panel");
  if (gatePanel) {
    gatePanel.classList.add("hidden");
    gatePanel.innerHTML = "";
  }

  try {
    const health = await fetchHealth();
    if (!health?.ok) {
      throw new Error("Sağlık kontrolü başarısız");
    }

    const list = await loadCaseList();
    if (!Array.isArray(list) || list.length === 0) {
      throw new Error("Vaka listesi boş döndü");
    }

    const normalized = list.map((item) => normalizeCaseCardData(item));
    const publicCatalog = normalized
      .filter((item) => getCaseNumber(item.slug) <= 4)
      .sort((a, b) => getCaseNumber(a.slug) - getCaseNumber(b.slug));

    renderCaseList(publicCatalog.length ? publicCatalog : FALLBACK_CASES);
    updateHomeOverview({
      caseCount: (publicCatalog.length ? publicCatalog : FALLBACK_CASES).length,
      isFallback: false,
      healthOk: true
    });
    renderStatus("");
  } catch (error) {
    renderCaseList(FALLBACK_CASES);
    updateHomeOverview({
      caseCount: FALLBACK_CASES.length,
      isFallback: true,
      healthOk: false
    });
    renderStatus(`Sunucuya ulaşılamadı, yedek liste gösteriliyor: ${error.message}`, true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initMusicControl();
  initLockSettingsModal();
  initTutorialModal();
  initMissionControl();
  initAuthPanel();
  initializeCases();
});
