/* ==========================================================================
   OSINT Profiler — Dynamic Signature Frontend Controller
   Living Constellation Canvas · Web Auth · Live Scan · Inline Graph/Timeline
   Web Image Recon Lab · Live API Health · Smooth Animated Counters
   ========================================================================== */

let backend = null;

const STATE = {
  theme: localStorage.getItem("osint_theme_v2") || "obsidian",
  activePage: "scan",
  scanning: false,
  imgScanning: false,
  currentScan: null,
  history: [],
  apiHealth: [],
  settings: { toggles: {}, general: {} },
  filterCat: "all",
  filterSource: "all",
  filterQuery: "",
  vizCurrentPath: "",
  selectedPlatforms: new Set([
    "Sherlock", "GitHub", "Reddit", "Instagram", "LinkedIn",
    "Twitter", "Telegram", "Discord", "Twitch", "Pinterest", "Snapchat", "Dark Web"
  ]),
  moduleTiles: {},
  // Image Recon state
  imgPrimaryPath: "",
  imgRefPath: "",
  imgEngines: {
    ela: true, ocr: true, ai: true, stegano: true, geo: true, face: true, face_match: false
  },
  imgTiles: {},
  imgLastPayload: null,
  healthAutoChecked: false,
};

const ALL_MODULES = [
  "Sherlock", "GitHub", "Reddit", "Instagram", "LinkedIn", "Twitter",
  "Telegram", "Discord", "Twitch", "Pinterest", "Snapchat",
  "Keybase", "GitLab", "Hacker News", "Dev.to", "Bluesky", "Mastodon",
  "npm", "Docker Hub", "PyPI",
  "Breach Aggregator", "Pastebin Scanner", "Dark Web",
  "Email Profiler", "Phone Profiler", "IP Profiler", "Domain Profiler",
  "Identity Correlation"
];

const USERNAME_PLATFORMS = [
  "Sherlock", "GitHub", "Reddit", "Instagram", "LinkedIn", "Twitter",
  "Telegram", "Discord", "Twitch", "Pinterest", "Snapchat", "Dark Web"
];

const IMG_ENGINE_DEFS = [
  { key: "ela", label: "ELA Tamper", tile: "ELA" },
  { key: "ocr", label: "OCR Text", tile: "OCR" },
  { key: "ai", label: "AI-Gen Detector", tile: "AI Detection" },
  { key: "stegano", label: "Steganography", tile: "Steganography" },
  { key: "geo", label: "GeoCLIP Visual GPS", tile: "Geolocation" },
  { key: "face", label: "DeepFace Attributes", tile: "Face Analysis" },
];

const IMG_ALL_TILES = [
  "EXIF", "Google Vision", "Google Lens", "Yandex Images", "TinEye",
  "ELA", "OCR", "AI Detection", "Steganography", "Geolocation", "Face Analysis", "Face Match"
];

const TOGGLE_LABELS = {
  ENABLE_SHERLOCK: "Sherlock (400+ Sites)",
  ENABLE_GITHUB: "GitHub Scraper",
  ENABLE_REDDIT: "Reddit Scraper",
  ENABLE_INSTAGRAM: "Instagram Scraper",
  ENABLE_LINKEDIN: "LinkedIn Scraper",
  ENABLE_TWITTER: "X / Twitter Scraper",
  ENABLE_TELEGRAM: "Telegram Checker",
  ENABLE_DISCORD: "Discord Checker",
  ENABLE_TWITCH: "Twitch Scraper",
  ENABLE_PINTEREST: "Pinterest Scraper",
  ENABLE_SNAPCHAT: "Snapchat Scraper",
  ENABLE_DARK_WEB: "Dark Web (Ahmia)",
  ENABLE_PASTEBIN_SCAN: "Pastebin / Leaks",
  ENABLE_EMAIL_LOOKUP: "Email Profiler",
  ENABLE_PHONE_LOOKUP: "Phone Profiler",
  ENABLE_IP_PROFILER: "IP & Shodan Profiler",
  ENABLE_DOMAIN_PROFILER: "Domain & DNS Profiler",
};

const PAGE_TITLES = {
  scan: "Command & Live Scan",
  results: "Intelligence Results",
  brief: "Synthesized Intel Dossier",
  image_recon: "Image Reconnaissance & Forensics Lab",
  history: "Investigation Archive",
  reports: "Reports & Exports Vault",
  health: "API Keys & Session Health",
  settings: "System Settings & Audit Logs",
};

const STATUS_LABELS = {
  idle: "STANDBY",
  running: "SCANNING",
  done: "FOUND",
  not_found: "NO HIT",
  skipped: "SKIPPED",
  api_error: "AUTH / KEY",
  failed: "ERROR",
};

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(type, message) {
  const stack = document.getElementById("toastStack");
  const el = document.createElement("div");
  el.className = `toast ${type || "info"}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, 3600);
}

/* ── Smooth Animated Number Counter ─────────────────────────────────────── */

function animateNumber(elId, targetNum, suffix = "") {
  const el = document.getElementById(elId);
  if (!el) return;
  const end = Number(targetNum) || 0;
  const start = Number(String(el.textContent).replace(/[^\d]/g, "")) || 0;
  if (start === end) {
    el.textContent = `${end}${suffix}`;
    return;
  }
  const dur = 420;
  const t0 = performance.now();
  function step(now) {
    const p = Math.min(1, (now - t0) / dur);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = `${Math.round(start + (end - start) * eased)}${suffix}`;
    if (p < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

/* ── Interactive Background Constellation, Data Packets & Radar Pulse ──── */

function initConstellationCanvas() {
  const canvas = document.getElementById("bgConstellation");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  let w = (canvas.width = window.innerWidth);
  let h = (canvas.height = window.innerHeight);
  const mouse = { x: -9999, y: -9999 };
  let pulseRadius = 0;

  window.addEventListener("resize", () => {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
  });
  window.addEventListener("mousemove", (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
  });

  const nodes = Array.from({ length: 56 }, (_, i) => {
    const depth = i % 3 === 0 ? 1.2 : i % 3 === 1 ? 0.8 : 0.48;
    return {
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.48 * depth,
      vy: (Math.random() - 0.5) * 0.48 * depth,
      r: (1.4 + Math.random() * 1.9) * depth,
      depth,
      alt: i % 3 === 0,
    };
  });

  let lastFrame = 0;
  let cachedTheme = "";
  let c1 = "164,145,223";
  let c2 = "134,188,142";

  function frame(now) {
    requestAnimationFrame(frame);
    // Smooth 30fps cap prevents QtWebEngine GPU compositor thrashing on Windows
    if (now - lastFrame < 33) return;
    lastFrame = now;

    if (cachedTheme !== STATE.theme) {
      cachedTheme = STATE.theme;
      const cs = getComputedStyle(document.documentElement);
      c1 = (cs.getPropertyValue("--particle-rgb") || "164,145,223").trim();
      c2 = (cs.getPropertyValue("--particle-alt-rgb") || "134,188,142").trim();
    }

    ctx.clearRect(0, 0, w, h);
    const active = STATE.scanning || STATE.imgScanning;
    const speedMult = active ? 2.4 : 1.0;
    const pxOff = mouse.x > 0 ? ((mouse.x / Math.max(1, w)) - 0.5) * 18 : 0;
    const pyOff = mouse.y > 0 ? ((mouse.y / Math.max(1, h)) - 0.5) * 14 : 0;

    // Subtle mouse ambient halo
    if (mouse.x > 0 && mouse.y > 0) {
      const grad = ctx.createRadialGradient(mouse.x, mouse.y, 0, mouse.x, mouse.y, 185);
      grad.addColorStop(0, `rgba(${c1}, 0.09)`);
      grad.addColorStop(1, "transparent");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(mouse.x, mouse.y, 185, 0, Math.PI * 2);
      ctx.fill();
    }

    // Expanding radar wave during active scan
    if (active) {
      pulseRadius = (pulseRadius + 5.2) % Math.max(w, h);
      ctx.beginPath();
      ctx.arc(w * 0.55, h * 0.36, pulseRadius, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(${c1}, ${Math.max(0, 0.25 * (1 - pulseRadius / Math.max(w, h)))})`;
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    const nowT = now * 0.001;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      n.x += n.vx * speedMult * 1.6;
      n.y += n.vy * speedMult * 1.6;
      if (n.x < 0 || n.x > w) n.vx *= -1;
      if (n.y < 0 || n.y > h) n.vy *= -1;

      const nx = n.x - pxOff * n.depth;
      const ny = n.y - pyOff * n.depth;

      // Soft depth halo on foreground nodes
      if (n.depth > 1.0) {
        ctx.beginPath();
        ctx.arc(nx, ny, n.r * 2.6, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${n.alt ? c2 : c1}, 0.10)`;
        ctx.fill();
      }
      ctx.beginPath();
      ctx.arc(nx, ny, n.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${n.alt ? c2 : c1}, ${0.32 + n.depth * 0.24})`;
      ctx.fill();

      for (let j = i + 1; j < nodes.length; j++) {
        const m = nodes[j];
        const mx = m.x - pxOff * m.depth;
        const my = m.y - pyOff * m.depth;
        const dist = Math.hypot(nx - mx, ny - my);
        if (dist < 152) {
          ctx.beginPath();
          ctx.moveTo(nx, ny);
          ctx.lineTo(mx, my);
          ctx.strokeStyle = `rgba(${c1}, ${(1 - dist / 152) * 0.19})`;
          ctx.lineWidth = 1;
          ctx.stroke();

          // Traveling luminous data packet along selected links
          if ((i + j) % 9 === 0) {
            const p = (nowT * (active ? 0.9 : 0.35) + (i * 0.17)) % 1;
            const px = nx + (mx - nx) * p;
            const py = ny + (my - ny) * p;
            ctx.beginPath();
            ctx.arc(px, py, 2.1, 0, Math.PI * 2);
            ctx.fillStyle = `rgba(${c2}, 0.78)`;
            ctx.fill();
          }
        }
      }

      const md = Math.hypot(nx - mouse.x, ny - mouse.y);
      if (md < 175) {
        ctx.beginPath();
        ctx.moveTo(nx, ny);
        ctx.lineTo(mouse.x, mouse.y);
        ctx.strokeStyle = `rgba(${c2}, ${(1 - md / 175) * 0.30})`;
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }
    }
  }
  requestAnimationFrame(frame);
}

/* ── Global Cursor Spotlight & Tactile 3D Perspective Tilt ──────────────── */

function initSpotlightTracking() {
  let activeTiltEl = null;
  const resetTilt = () => {
    if (activeTiltEl) {
      activeTiltEl.style.transform = "";
      activeTiltEl = null;
    }
  };

  document.addEventListener("mousemove", (e) => {
    const sidebar = e.target.closest?.(".sidebar");
    if (sidebar) {
      const sr = sidebar.getBoundingClientRect();
      sidebar.style.setProperty("--smx", `${e.clientX - sr.left}px`);
      sidebar.style.setProperty("--smy", `${e.clientY - sr.top}px`);
    }

    const card = e.target.closest?.(".card, .kpi-card, .finding-card, .health-card, .mod-tile, .scan-hero");
    if (card) {
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    }

    // Subtle 3D perspective micro-tilt on tactile cards & brand crest
    const tiltTarget = e.target.closest?.(".kpi-card, .health-card, .mod-tile, .brand-mark");
    if (tiltTarget !== activeTiltEl) resetTilt();
    if (tiltTarget) {
      const r = tiltTarget.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) {
        const nx = (e.clientX - r.left) / r.width - 0.5;
        const ny = (e.clientY - r.top) / r.height - 0.5;
        const maxDeg = tiltTarget.classList.contains("brand-mark") ? 10 : 4.2;
        const rx = (-ny * maxDeg * 2).toFixed(2);
        const ry = (nx * maxDeg * 2).toFixed(2);
        tiltTarget.style.transform = `perspective(950px) rotateX(${rx}deg) rotateY(${ry}deg) translateY(-2px)`;
        activeTiltEl = tiltTarget;
      }
    }
  });

  document.addEventListener("mouseleave", resetTilt);
}

function initSidebarClock() {
  const el = document.getElementById("sidebarClock");
  if (!el) return;
  const tick = () => {
    const d = new Date();
    el.textContent = d.toTimeString().slice(0, 8);
  };
  tick();
  setInterval(tick, 1000);
}

/* ── Theme (Obsidian Default  <->  Soft Sage Silk) ──────────────────────── */

function applyTheme(theme) {
  STATE.theme = theme === "sage" ? "sage" : "obsidian";
  document.documentElement.setAttribute("data-theme", STATE.theme);
  localStorage.setItem("osint_theme_v2", STATE.theme);
  const btn = document.getElementById("themeToggleBtn");
  if (btn) btn.textContent = STATE.theme === "obsidian" ? "☀️ Sage Silk" : "🌙 Obsidian";
  if (backend) backend.setWindowTheme(STATE.theme);
}

/* ── Web Login / Setup / 2FA / Password Recovery ────────────────────────── */

function setAuthError(msg) {
  const box = document.getElementById("authErrorBox");
  if (!msg) {
    box.style.display = "none";
    box.textContent = "";
  } else {
    box.textContent = msg;
    box.style.display = "block";
  }
}

function showAuthMode(mode) {
  setAuthError("");
  document.getElementById("authSignInBox").style.display = mode === "signin" ? "block" : "none";
  document.getElementById("authTotpBox").style.display = mode === "totp" ? "block" : "none";
  document.getElementById("authSetupBox").style.display = mode === "setup" ? "block" : "none";
  document.getElementById("authRecoveryBox").style.display = mode === "recovery" ? "block" : "none";

  const titles = {
    signin: ["OSINT PROFILER", "Sign in to open the Criminal Profiling & Intelligence Suite"],
    totp: ["TWO-FACTOR VERIFICATION", "Enter the 6-digit code from your authenticator app"],
    setup: ["INITIALIZE ANALYST VAULT", "Create your administrator account for first-time launch"],
    recovery: ["ACCOUNT RECOVERY", "Verify your security answers to set a new password"],
  };
  const [t, s] = titles[mode] || titles.signin;
  document.getElementById("authTitle").textContent = t;
  document.getElementById("authSubtitle").textContent = s;
}

function completeLoginHydration(initState) {
  document.getElementById("authOverlay").classList.add("hidden");
  hydrateDashboard(initState);
}

/* ── Navigation ─────────────────────────────────────────────────────────── */

function switchPage(pageKey) {
  STATE.activePage = pageKey;
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.page === pageKey);
  });
  document.querySelectorAll(".page").forEach((p) => {
    p.classList.toggle("active", p.id === `page-${pageKey}`);
  });
  document.getElementById("pageTitle").textContent = PAGE_TITLES[pageKey] || "OSINT Profiler";

  if (pageKey === "reports" && backend) loadReportsVault();
  if (pageKey === "settings" && backend) loadLogsTail();
  if (pageKey === "health" && backend && !STATE.healthAutoChecked) {
    STATE.healthAutoChecked = true;
    const btn = document.getElementById("runLiveHealthBtn");
    if (btn && !btn.disabled) btn.click();
  }
}

/* ── Scope Chips & Live Module Matrices ─────────────────────────────────── */

function renderScopeChips() {
  const row = document.getElementById("platformScopeRow");
  const label = row.querySelector("span");
  row.innerHTML = "";
  row.appendChild(label);

  USERNAME_PLATFORMS.forEach((p) => {
    const chip = document.createElement("span");
    chip.className = `scope-chip ${STATE.selectedPlatforms.has(p) ? "selected" : ""}`;
    chip.textContent = p;
    chip.onclick = () => {
      if (STATE.selectedPlatforms.has(p)) {
        if (STATE.selectedPlatforms.size > 1) STATE.selectedPlatforms.delete(p);
      } else {
        STATE.selectedPlatforms.add(p);
      }
      renderScopeChips();
    };
    row.appendChild(chip);
  });
}

function resetModuleMatrix(modulesToShow = ALL_MODULES) {
  STATE.moduleTiles = {};
  modulesToShow.forEach((m) => {
    STATE.moduleTiles[m] = { status: "idle", detail: "Standby" };
  });
  renderModuleMatrix();
}

function renderModuleMatrix() {
  document.getElementById("moduleMatrixGrid").innerHTML = Object.entries(STATE.moduleTiles)
    .map(([name, info]) => {
      const st = info.status || "idle";
      return `
        <div class="mod-tile st-${esc(st)}" title="${esc(info.detail || "")}">
          <div class="mod-tile-head">
            <span class="mod-name">${esc(name)}</span>
            <span class="mod-badge">${esc(STATUS_LABELS[st] || st)}</span>
          </div>
          <div class="mod-detail">${esc(info.detail || "Standby")}</div>
        </div>
      `;
    })
    .join("");
}

/* ── Image Recon Lab UI ─────────────────────────────────────────────────── */

function renderImgEngineControls() {
  const row = document.getElementById("imgEngineScopeRow");
  row.innerHTML =
    `<span style="font-size:11px; font-weight:800; color:var(--text-muted); margin-right:4px;">LOCAL ENGINES:</span>` +
    IMG_ENGINE_DEFS.map(
      (e) =>
        `<span class="scope-chip ${STATE.imgEngines[e.key] ? "selected" : ""}" onclick="toggleImgEngine('${e.key}')">${esc(e.label)}</span>`
    ).join("");
}

window.toggleImgEngine = function (key) {
  STATE.imgEngines[key] = !STATE.imgEngines[key];
  renderImgEngineControls();
};

function resetImgMatrix() {
  STATE.imgTiles = {};
  IMG_ALL_TILES.forEach((t) => {
    STATE.imgTiles[t] = { status: "idle", detail: "Ready" };
  });
  renderImgMatrix();
}

function renderImgMatrix() {
  document.getElementById("imgEngineMatrixGrid").innerHTML = Object.entries(STATE.imgTiles)
    .map(([name, info]) => {
      const st = info.status || "idle";
      return `
        <div class="mod-tile st-${esc(st)}" title="${esc(info.detail || "")}">
          <div class="mod-tile-head">
            <span class="mod-name">${esc(name)}</span>
            <span class="mod-badge">${esc(STATUS_LABELS[st] || st)}</span>
          </div>
          <div class="mod-detail">${esc(info.detail || "Ready")}</div>
        </div>
      `;
    })
    .join("");
}

window.openImgBrowser = function (engine) {
  if (!backend) return;
  const urlVal = document.getElementById("imgUrlInput").value.trim() || STATE.imgPrimaryPath;
  backend.openReverseImageBrowser(engine, urlVal);
};

/* ── Stats & History ────────────────────────────────────────────────────── */

function updateStatsAndHistory(stats, history) {
  if (stats) {
    animateNumber("kpiSuspects", stats.suspects ?? 0);
    animateNumber("kpiFindings", stats.findings ?? 0);
    document.getElementById("dbStatsChip").textContent = `${stats.suspects ?? 0} targets · ${stats.findings ?? 0} findings`;
  }
  if (Array.isArray(history)) {
    STATE.history = history;
    document.getElementById("navBadgeHistory").textContent = history.length;
    renderHistoryTable();
  }
}

function renderHistoryTable() {
  const q = (document.getElementById("historySearchInput").value || "").trim().toLowerCase();
  const rows = STATE.history.filter(
    (h) => !q || h.input_value.toLowerCase().includes(q) || h.input_type.toLowerCase().includes(q)
  );
  const tbody = document.getElementById("historyTableBody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:28px;">No scan history matching filter.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map(
      (h) => `
      <tr>
        <td style="font-family:var(--font-mono); color:var(--text-muted);">#${h.id}</td>
        <td><span class="badge badge-neutral">${esc(h.input_type)}</span></td>
        <td style="font-family:var(--font-mono); font-weight:800;">${esc(h.input_value)}</td>
        <td style="font-family:var(--font-mono); font-weight:700;">${h.findings_count}</td>
        <td style="color:var(--text-secondary);">${esc(h.created_at)}</td>
        <td style="text-align:right; display:flex; justify-content:flex-end; gap:6px;">
          <button class="btn btn-sm btn-primary" onclick="openHistorySuspect(${h.id})">Inspect</button>
          <button class="btn btn-sm" onclick="rescanTarget('${esc(h.input_value).replace(/\\/g, "\\\\").replace(/'/g, "\\'")}')">↻ Re-scan</button>
          <button class="btn btn-sm btn-danger" onclick="removeHistorySuspect(${h.id})">✕</button>
        </td>
      </tr>
    `
    )
    .join("");
}

window.openHistorySuspect = function (id) {
  if (!backend) return;
  backend.loadSuspect(id, (raw) => {
    const data = JSON.parse(raw || "{}");
    if (data.error) {
      showToast("error", data.error);
      return;
    }
    loadScanPayload(data, true);
  });
};

window.rescanTarget = function (val) {
  const inp = document.getElementById("targetInput");
  inp.value = val;
  inp.dispatchEvent(new Event("input"));
  switchPage("scan");
  triggerStartScan();
};

window.removeHistorySuspect = function (id) {
  if (!backend) return;
  backend.deleteSuspect(id, (raw) => {
    const res = JSON.parse(raw || "{}");
    if (res.ok) updateStatsAndHistory(res.stats, res.history);
  });
};

/* ── Results & Findings Rendering ───────────────────────────────────────── */

function buildFindingCardHtml(f, idx = 0) {
  const copyVal = (f.source_url || f.value || "")
    .replace(/\\/g, "\\\\")
    .replace(/'/g, "\\'")
    .replace(/\r?\n/g, " ");
  const noteParts = [];
  if (f.status_note) noteParts.push(f.status_note);
  if (f.response_time_s != null) noteParts.push(`Response: ${f.response_time_s}s`);
  const isWarn = f.category === "needs_check";
  const delay = Math.min(idx * 22, 260);

  let verBadge = "";
  const code = f.http_status ? ` · HTTP ${f.http_status}` : "";
  if (f.verification_status === "rate_limited") verBadge = `<span class="badge badge-warn">⚠ RATE LIMITED${esc(code)}</span>`;
  else if (f.verification_status === "blocked_waf") verBadge = `<span class="badge badge-warn">⚠ BLOCKED / WAF${esc(code)}</span>`;
  else if (f.verification_status === "unverified_challenge") verBadge = `<span class="badge badge-warn">⚠ CHALLENGE${esc(code)}</span>`;
  else if (f.verification_status === "verified" && f.http_status) verBadge = `<span class="badge badge-ok">✓ VERIFIED${esc(code)}</span>`;

  const confBadge =
    f.confidence === "high"
      ? `<span class="badge badge-ok">HIGH</span>`
      : f.confidence === "medium"
      ? `<span class="badge badge-warn">MEDIUM</span>`
      : `<span class="badge badge-neutral">LOW</span>`;

  return `
    <div class="finding-card cat-${esc(f.category)}" style="animation-delay:${delay}ms;">
      <div class="fc-head">
        <span class="fc-source">${esc(f.source_name)}</span>
        <span class="fc-type">${esc(f.friendly_type)}</span>
        ${verBadge}
        <div style="margin-left:auto; display:flex; align-items:center; gap:7px;">
          ${confBadge}
          <button class="btn btn-sm" onclick="backend && backend.copyText('${copyVal}')">Copy</button>
        </div>
      </div>
      <div class="fc-body">${esc(f.value)}</div>
      ${noteParts.length ? `<div class="fc-note ${isWarn ? "" : "ok"}">${esc(noteParts.join(" · "))}</div>` : ""}
      ${f.snippet ? `<div class="fc-note ok">"${esc(f.snippet)}"</div>` : ""}
      ${f.source_url ? `<a class="fc-url" href="${esc(f.source_url)}">↗ ${esc(f.source_url)}</a>` : ""}
      ${f.web_url ? `<br/><a class="fc-url" href="${esc(f.web_url)}">↗ ${esc(f.web_url)}</a>` : ""}
    </div>
  `;
}

function loadScanPayload(payload, autoSwitchToResults = false) {
  if (!payload || !payload.suspect) return;
  STATE.currentScan = payload;
  STATE.filterCat = "all";
  STATE.filterSource = "all";
  STATE.filterQuery = "";
  document.getElementById("findingsSearchInput").value = "";

  const findings = payload.findings || [];
  document.getElementById("navBadgeResults").textContent = findings.length;
  animateNumber("kpiLastScore", payload.threat_score ?? 0, "%");
  document.getElementById("kpiLastTarget").textContent = `${payload.suspect.input_type}: ${payload.suspect.input_value}`;

  document.getElementById("resultsEmptyState").style.display = "none";
  document.getElementById("resultsContentWrap").style.display = "block";
  document.getElementById("jumpResultsBtn").style.display = "inline-flex";

  document.getElementById("resTargetType").textContent = (payload.suspect.input_type || "TARGET").toUpperCase();
  document.getElementById("resTargetValue").textContent = payload.suspect.input_value;
  const durTxt = payload.duration_s ? ` · ${payload.duration_s}s` : "";
  document.getElementById("resMetaStamp").textContent = `ID #${payload.suspect.id}${durTxt}`;

  // Circular SVG Ring Gauge (circumference = 2 * pi * 17 ≈ 106.8)
  const sc = Math.min(100, Math.max(0, payload.threat_score || 0));
  const ring = document.getElementById("resRingCircle");
  const lbl = document.getElementById("resThreatLabel");
  const dash = ((sc / 100) * 106.8).toFixed(1);
  const color = sc >= 70 ? "var(--rose)" : sc >= 45 ? "var(--ochre)" : sc >= 20 ? "var(--heather)" : "var(--sage)";
  ring.setAttribute("stroke-dasharray", `${Math.max(4, dash)} 107`);
  ring.style.stroke = color;
  lbl.style.color = color;
  const lvl = sc >= 70 ? "CRITICAL" : sc >= 45 ? "HIGH" : sc >= 20 ? "MEDIUM" : "LOW";
  lbl.textContent = `${lvl} (${sc}%)`;

  const c = payload.counts || {};
  document.getElementById("resCountsSummary").textContent =
    `${c.verified ?? 0} verified · ${c.needs_check ?? 0} needs manual check · ${c.sources ?? 0} source(s)`;

  document.getElementById("resConclusionList").innerHTML = (payload.conclusion || [])
    .map((item) => `<div class="conclusion-item tone-${esc(item.tone)}">${esc(item.text)}</div>`)
    .join("");

  const audit = payload.module_audit || {};
  const auditKeys = Object.keys(audit);
  const auditEl = document.getElementById("resModuleAuditStrip");
  if (auditKeys.length) {
    const byStatus = { done: [], not_found: [], skipped: [], failed: [] };
    auditKeys.forEach((m) => {
      const st = audit[m]?.status || audit[m];
      if (st === "done") byStatus.done.push(m);
      else if (st === "not_found") byStatus.not_found.push(m);
      else if (st === "skipped" || st === "api_error") byStatus.skipped.push(m);
      else if (st === "failed") byStatus.failed.push(m);
    });
    const parts = [];
    if (byStatus.done.length) parts.push(`<strong style="color:var(--sage);">✓ Found (${byStatus.done.length}):</strong> ${esc(byStatus.done.join(", "))}`);
    if (byStatus.not_found.length) parts.push(`<strong>○ Checked — No Hit (${byStatus.not_found.length}):</strong> ${esc(byStatus.not_found.join(", "))}`);
    if (byStatus.skipped.length) parts.push(`<strong style="color:var(--ochre);">⚠ Skipped / Auth Needed (${byStatus.skipped.length}):</strong> ${esc(byStatus.skipped.join(", "))}`);
    if (byStatus.failed.length) parts.push(`<strong style="color:var(--rose);">✕ Errors (${byStatus.failed.length}):</strong> ${esc(byStatus.failed.join(", "))}`);
    auditEl.innerHTML = parts.join(" &nbsp;|&nbsp; ");
    auditEl.style.display = "block";
  } else {
    auditEl.style.display = "none";
  }

  document.querySelectorAll(".pill-tab[data-cat]").forEach((b) => {
    b.classList.toggle("active", b.dataset.cat === "all");
  });

  renderSourceFilterStrip(findings);
  renderFindingsCards();
  renderIntelBrief(payload.brief, payload.suspect);

  if (autoSwitchToResults) switchPage("results");
}

function renderSourceFilterStrip(findings) {
  const counts = {};
  findings.forEach((f) => {
    counts[f.source_name] = (counts[f.source_name] || 0) + 1;
  });
  const strip = document.getElementById("sourceFilterStrip");
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (entries.length <= 1) {
    strip.innerHTML = "";
    return;
  }
  strip.innerHTML =
    `<button class="scope-chip ${STATE.filterSource === "all" ? "selected" : ""}" onclick="setSourceFilter('all')">All Sources (${findings.length})</button>` +
    entries
      .map(
        ([src, n]) =>
          `<button class="scope-chip ${STATE.filterSource === src ? "selected" : ""}" onclick="setSourceFilter('${esc(src).replace(/'/g, "\\'")}')">${esc(src)} (${n})</button>`
      )
      .join("");
}

window.setSourceFilter = function (src) {
  STATE.filterSource = src;
  if (STATE.currentScan) renderSourceFilterStrip(STATE.currentScan.findings || []);
  renderFindingsCards();
};

function renderFindingsCards() {
  if (!STATE.currentScan) return;
  const all = STATE.currentScan.findings || [];
  const q = STATE.filterQuery.toLowerCase();
  const cat = STATE.filterCat;
  const src = STATE.filterSource;

  const filtered = all.filter((f) => {
    if (src !== "all" && f.source_name !== src) return false;
    if (cat === "verified" && (f.category === "needs_check" || f.confidence === "low")) return false;
    if (cat === "needs_check" && f.category !== "needs_check") return false;
    if (cat === "profile" && f.category !== "profile") return false;
    if (cat === "breach" && f.category !== "breach") return false;
    if (cat === "network" && f.category !== "network") return false;
    if (q) {
      const hay = `${f.source_name} ${f.friendly_type} ${f.value} ${f.source_url} ${f.status_note} ${f.http_status || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById("filterMatchCount").textContent = `${filtered.length} / ${all.length}`;
  const box = document.getElementById("findingsCardsContainer");
  if (!filtered.length) {
    box.innerHTML = `<div class="card empty-state"><h4>No Matching Findings</h4><p>Clear the active filter or search term to view all cards.</p></div>`;
    return;
  }
  box.innerHTML = filtered.map((f, i) => buildFindingCardHtml(f, i)).join("");
}

/* ── Inline Interactive Graph & Timeline Modal ──────────────────────────── */

function openVizModal(title, url, localPath) {
  STATE.vizCurrentPath = localPath || "";
  document.getElementById("vizModalTitle").textContent = title || "Visualization";
  document.getElementById("vizModalFrame").src = url;
  document.getElementById("vizModal").classList.add("open");
}

/* ── Intel Dossier ──────────────────────────────────────────────────────── */

function renderIntelBrief(brief, suspect) {
  const el = document.getElementById("briefContainer");
  if (!brief || !Object.keys(brief).length) {
    el.className = "card empty-state";
    el.innerHTML = `<h4>No Dossier Available</h4><p>Run or select a target with findings to view its synthesized intelligence dossier.</p>`;
    return;
  }
  el.className = "";
  const riskScore = brief.risk_score ?? 0;
  const riskLevel = brief.risk_level || "LOW";
  const cluster = brief.identity_cluster || {};
  const risks = brief.top_risks || [];
  const patterns = brief.patterns || [];
  const corrs = brief.correlations || [];

  const kvList = (arr, label) =>
    Array.isArray(arr) && arr.length
      ? `<div style="margin-bottom:8px;"><strong style="color:var(--text-muted); font-size:11.5px;">${label}:</strong> <span style="font-family:var(--font-mono);">${esc(arr.join(", "))}</span></div>`
      : "";

  el.innerHTML = `
    <div class="card" style="margin-bottom:14px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <span class="type-pill">SYNTHESIZED DOSSIER</span>
        <h3 style="font-size:20px; font-weight:900; margin-top:6px; font-family:var(--font-mono);">${esc(suspect?.input_value || "")}</h3>
      </div>
      <div style="text-align:right;">
        <div style="font-size:11px; color:var(--text-muted); font-weight:800;">COMPOSITE RISK</div>
        <div style="font-size:25px; font-weight:900; font-family:var(--font-mono); color:var(--heather);">${esc(riskLevel)} · ${riskScore}/100</div>
      </div>
    </div>

    <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(320px, 1fr)); gap:14px;">
      <div class="card">
        <h4 style="font-size:12.5px; text-transform:uppercase; letter-spacing:0.9px; color:var(--heather); margin-bottom:10px;">Identity Cluster</h4>
        ${kvList(cluster.names, "KNOWN NAMES")}
        ${kvList(cluster.usernames, "HANDLES")}
        ${kvList(cluster.emails, "EMAILS")}
        ${kvList(cluster.phones, "PHONES")}
        ${kvList(cluster.locations, "LOCATIONS")}
        ${!Object.values(cluster).some((v) => Array.isArray(v) && v.length) ? `<p style="color:var(--text-muted); font-size:13px;">No cross-entity identity attributes extracted yet.</p>` : ""}
      </div>

      <div class="card">
        <h4 style="font-size:12.5px; text-transform:uppercase; letter-spacing:0.9px; color:var(--rose); margin-bottom:10px;">Top Risk Indicators</h4>
        ${
          risks.length
            ? risks
                .slice(0, 6)
                .map(
                  (r) => `<div style="padding:7px 0; border-bottom:1px solid var(--border); font-size:13px;">
                    <strong>${esc(r.title || r.type || "Indicator")}</strong>
                    <div style="color:var(--text-secondary); font-size:12px;">${esc(r.detail || r.value || "")}</div>
                  </div>`
                )
                .join("")
            : `<p style="color:var(--text-muted); font-size:13px;">No high-severity risk indicators triggered.</p>`
        }
      </div>
    </div>

    ${
      patterns.length || corrs.length
        ? `<div class="card" style="margin-top:14px;">
            <h4 style="font-size:12.5px; text-transform:uppercase; letter-spacing:0.9px; color:var(--sage); margin-bottom:10px;">Correlations &amp; Behavioral Patterns</h4>
            ${patterns.map((p) => `<div class="conclusion-item" style="margin-bottom:6px;">${esc(typeof p === "string" ? p : p.description || JSON.stringify(p))}</div>`).join("")}
            ${corrs.map((c) => `<div class="conclusion-item tone-amber" style="margin-bottom:6px;">${esc(c.summary || c.value || JSON.stringify(c))}</div>`).join("")}
          </div>`
        : ""
    }
  `;
}

/* ── API & Session Health Page ──────────────────────────────────────────── */

function renderApiHealth(items) {
  STATE.apiHealth = items || [];
  const okCount = STATE.apiHealth.filter((x) => x.status === "ok").length;
  const issueCount = STATE.apiHealth.filter((x) => x.status === "expired").length;
  const warnBadge = document.getElementById("navBadgeHealth");
  warnBadge.textContent = issueCount > 0 ? `${issueCount} fix` : `${okCount} ok`;
  warnBadge.className = `nav-badge ${issueCount > 0 ? "warn" : ""}`;

  document.getElementById("kpiEngines").textContent = `${okCount} / ${STATE.apiHealth.length}`;
  document.getElementById("kpiEnginesSub").textContent =
    issueCount > 0 ? `${issueCount} expired credential(s)` : "Core engines operational";

  const statusBadge = (st) => {
    if (st === "ok") return `<span class="badge badge-ok">✓ WORKING</span>`;
    if (st === "expired") return `<span class="badge badge-err">✕ NEEDS FIX</span>`;
    if (st === "warning") return `<span class="badge badge-warn">⚠ LIMITED</span>`;
    return `<span class="badge badge-neutral">○ OPTIONAL</span>`;
  };

  document.getElementById("healthCardsGrid").innerHTML = STATE.apiHealth
    .map(
      (item) => `
      <div class="health-card" id="hcard-${esc(item.id)}">
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
          <div>
            <div style="font-size:10.5px; text-transform:uppercase; color:var(--text-muted); font-weight:800;">${esc(item.category)}</div>
            <div style="font-size:14px; font-weight:850;">${esc(item.name)}</div>
          </div>
          ${statusBadge(item.status)}
        </div>
        <div style="font-size:12.5px; font-weight:600; color:var(--text-primary);">${esc(item.summary)}</div>
        <div style="font-size:11.5px; color:var(--text-muted); line-height:1.45;">${esc(item.fix_guide)}</div>
        ${
          !item.no_key
            ? item.id === "instagram"
              ? `<div style="margin-top:auto; padding-top:6px; display:flex; justify-content:space-between; align-items:center;">
                  <span style="font-family:var(--font-mono); font-size:11px; color:var(--text-muted);">${esc(item.masked || "")}</span>
                  <button class="btn btn-sm" onclick="toggleKeyEditor('instagram')">🔑 Sign In</button>
                </div>
                <div class="health-edit-box" id="hedit-instagram">
                  <input type="text" class="search-box" id="igLoginUser" placeholder="Spare Instagram username…" />
                  <input type="password" class="search-box" id="igLoginPass" placeholder="Password…" />
                  <input type="text" class="search-box" id="igLogin2fa" placeholder="2FA code (only if prompted)…" />
                  <div style="display:flex; gap:6px; justify-content:flex-end;">
                    <button class="btn btn-sm btn-primary" onclick="submitInstagramLogin()">Save Session</button>
                  </div>
                </div>`
              : `<div style="margin-top:auto; padding-top:6px; display:flex; justify-content:space-between; align-items:center;">
                  <span style="font-family:var(--font-mono); font-size:11px; color:var(--text-muted);">${esc(item.masked || "")}</span>
                  <button class="btn btn-sm" onclick="toggleKeyEditor('${esc(item.id)}')">✎ Update Key</button>
                </div>
                <div class="health-edit-box" id="hedit-${esc(item.id)}">
                  <input type="password" class="search-box" id="hinput-${esc(item.id)}" placeholder="Paste new ${esc(item.key)}…" />
                  <div style="display:flex; gap:6px; justify-content:flex-end;">
                    <button class="btn btn-sm" onclick="saveInlineKey('${esc(item.id)}', '${esc(item.section)}', '${esc(item.key)}', '')">Clear</button>
                    <button class="btn btn-sm btn-primary" onclick="saveInlineKey('${esc(item.id)}', '${esc(item.section)}', '${esc(item.key)}')">Save &amp; Reload</button>
                  </div>
                </div>`
            : ""
        }
      </div>
    `
    )
    .join("");
}

window.toggleKeyEditor = function (id) {
  const el = document.getElementById(`hedit-${id}`);
  if (el) el.classList.toggle("open");
};

window.saveInlineKey = function (id, section, key, forcedVal) {
  if (!backend) return;
  const val = forcedVal !== undefined ? forcedVal : document.getElementById(`hinput-${id}`).value;
  backend.saveConfigValue(section, key, val, (raw) => {
    const res = JSON.parse(raw || "{}");
    if (res.ok && res.api_health) {
      renderApiHealth(res.api_health);
      backend.runApiHealthCheck();
    }
  });
};

window.submitInstagramLogin = function () {
  if (!backend) return;
  const u = document.getElementById("igLoginUser").value.trim();
  const p = document.getElementById("igLoginPass").value;
  const c = document.getElementById("igLogin2fa").value.trim();
  backend.loginInstagram(u, p, c, (raw) => {
    const res = JSON.parse(raw || "{}");
    if (res.ok && res.api_health) {
      renderApiHealth(res.api_health);
      backend.runApiHealthCheck();
    }
  });
};

/* ── Reports Vault, Settings & Logs ─────────────────────────────────────── */

function loadReportsVault() {
  backend.getReportsList((raw) => {
    const list = JSON.parse(raw || "[]");
    const tbody = document.getElementById("reportsTableBody");
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:28px; color:var(--text-muted);">No exported reports yet. Generate a PDF or JSON report from Intelligence Results.</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((f) => {
        const safePath = f.path.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
        return `
          <tr>
            <td><span class="badge badge-neutral">${esc(f.ext)}</span></td>
            <td style="font-family:var(--font-mono); font-weight:750;">${esc(f.name)}</td>
            <td style="color:var(--text-muted);">${esc(f.folder)}</td>
            <td style="font-family:var(--font-mono);">${f.size_kb} KB</td>
            <td style="color:var(--text-secondary);">${esc(f.modified)}</td>
            <td style="text-align:right;">
              <button class="btn btn-sm btn-primary" onclick="backend.openLocalFile('${safePath}')">Open ↗</button>
            </td>
          </tr>
        `;
      })
      .join("");
  });
}

function renderSettings(settings) {
  if (!settings) return;
  STATE.settings = settings;
  const toggles = settings.toggles || {};
  document.getElementById("settingsTogglesGrid").innerHTML = Object.entries(TOGGLE_LABELS)
    .map(
      ([key, label]) => `
      <div class="toggle-item">
        <span style="font-size:13px; font-weight:700;">${esc(label)}</span>
        <label class="switch">
          <input type="checkbox" data-toggle-key="${esc(key)}" ${toggles[key] !== false ? "checked" : ""} />
          <span class="slider"></span>
        </label>
      </div>
    `
    )
    .join("");

  const g = settings.general || {};
  document.getElementById("cfgTimeout").value = g.REQUEST_TIMEOUT || "15";
  document.getElementById("cfgRetries").value = g.MAX_RETRIES || "3";
  document.getElementById("cfgDelay").value = g.SCAN_RATE_LIMIT_DELAY || "0.5";
  document.getElementById("cfgTorHost").value = g.TOR_PROXY_HOST || "127.0.0.1";
  document.getElementById("cfgTorPort").value = g.TOR_PROXY_PORT || "9150";
}

function loadLogsTail() {
  backend.getLogsTail((raw) => {
    const d = JSON.parse(raw || "{}");
    document.getElementById("logFileNameLbl").textContent = d.file ? `logs/${d.file}` : "No log file yet";
    const box = document.getElementById("appLogViewerBox");
    box.textContent = d.lines && d.lines.length ? d.lines.join("\n") : "Log is empty.";
    box.scrollTop = box.scrollHeight;
  });
}

/* ── Hydrate Dashboard Data ─────────────────────────────────────────────── */

function hydrateDashboard(init) {
  if (!init) return;
  if (init.user) {
    document.getElementById("userNameLbl").textContent = init.user.display_name;
    document.getElementById("userRoleLbl").textContent = (init.user.role || "analyst").toUpperCase();
    document.getElementById("userAvatar").textContent = (init.user.display_name || "A")[0].toUpperCase();
    document.getElementById("adminUsersBtn").style.display = init.user.is_admin ? "inline-flex" : "none";
  }
  if (init.version) {
    document.getElementById("appVersionLbl").textContent = `INTELLIGENCE SUITE v${init.version}`;
  }
  updateStatsAndHistory(init.stats, init.history);
  renderApiHealth(init.api_health || []);
  renderSettings(init.settings || {});
  if (init.latest_scan && init.latest_scan.suspect) {
    loadScanPayload(init.latest_scan, false);
  }
}

/* ── Scan Trigger ───────────────────────────────────────────────────────── */

function setGlobalScanVisuals(active, labelText = "Scanning…") {
  document.getElementById("liveScanBadge").classList.toggle("running", active);
  document.getElementById("topScanBeam").classList.toggle("active", active);
  document.getElementById("heroRadarBox").classList.toggle("fast", active);
  const sig = document.getElementById("sidebarSignalBars");
  if (sig) sig.classList.toggle("fast", active);
  const stLbl = document.getElementById("sidebarStateLbl");
  if (stLbl) stLbl.textContent = active ? "SCANNING" : "ONLINE";
  if (active) document.getElementById("liveScanText").textContent = labelText;
}

function triggerStartScan() {
  if (!backend || STATE.scanning) return;
  const raw = document.getElementById("targetInput").value.trim();
  if (!raw) {
    showToast("warn", "Enter a target identifier first.");
    document.getElementById("targetInput").focus();
    return;
  }
  const detected = document.getElementById("detectedTypePill").textContent.toLowerCase();
  let mods = ALL_MODULES;
  let platformsArg = [];
  if (detected === "username" || detected === "auto") {
    platformsArg = Array.from(STATE.selectedPlatforms);
    mods = [
      ...platformsArg,
      "Keybase", "GitLab", "Hacker News", "Dev.to", "Bluesky", "Mastodon",
      "npm", "Docker Hub", "PyPI",
      "Breach Aggregator", "Pastebin Scanner", "Identity Correlation"
    ];
  } else if (detected === "email") {
    mods = [
      "Email Profiler", "Gravatar", "Disposable Check", "Email Security", "Domain RDAP",
      "Breach Aggregator", "Pastebin Scanner", "Dark Web", "Identity Correlation"
    ];
  } else if (detected === "phone") {
    mods = ["Phone Profiler", "Breach Aggregator", "Pastebin Scanner", "Dark Web"];
  } else if (detected === "ip") {
    mods = [
      "IP Profiler", "Shodan InternetDB", "GreyNoise", "IP RDAP", "IP Connection",
      "Breach Aggregator", "Pastebin Scanner", "Dark Web"
    ];
  } else if (detected === "domain") {
    mods = [
      "Domain Profiler", "Domain RDAP", "Subdomains", "Security Posture", "Host Exposure",
      "Breach Aggregator", "Pastebin Scanner", "Dark Web"
    ];
  }

  resetModuleMatrix(mods);
  STATE.scanning = true;
  document.getElementById("startScanBtn").style.display = "none";
  document.getElementById("stopScanBtn").style.display = "inline-flex";
  setGlobalScanVisuals(true, `Scanning ${raw}…`);
  document.getElementById("scanConsoleBox").textContent = `[>] Initializing OSINT scan for '${raw}'…\n`;

  backend.startScan(raw, JSON.stringify(platformsArg));
}

/* ── Wire DOM & QWebChannel ─────────────────────────────────────────────── */

document.addEventListener("DOMContentLoaded", () => {
  initConstellationCanvas();
  initSpotlightTracking();
  initSidebarClock();
  applyTheme(STATE.theme);
  renderScopeChips();
  resetModuleMatrix();
  renderImgEngineControls();
  resetImgMatrix();

  // Sidebar nav
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchPage(btn.dataset.page));
  });

  // Theme & auth controls
  document.getElementById("themeToggleBtn").onclick = () =>
    applyTheme(STATE.theme === "sage" ? "obsidian" : "sage");

  document.getElementById("togglePassBtn").onclick = () => {
    const p = document.getElementById("loginPass");
    p.type = p.type === "password" ? "text" : "password";
  };

  const doSignIn = () => {
    if (!backend) return;
    setAuthError("");
    const u = document.getElementById("loginUser").value.trim();
    const p = document.getElementById("loginPass").value;
    const rem = document.getElementById("loginRemember").checked;
    backend.authLogin(u, p, rem, (raw) => {
      const res = JSON.parse(raw || "{}");
      if (!res.ok) {
        setAuthError(res.error || "Sign-in failed.");
        return;
      }
      if (res.needs_totp) {
        showAuthMode("totp");
        document.getElementById("totpInput").focus();
        return;
      }
      document.getElementById("loginPass").value = "";
      completeLoginHydration(res.state);
    });
  };
  document.getElementById("loginSubmitBtn").onclick = doSignIn;
  document.getElementById("loginPass").addEventListener("keydown", (e) => {
    if (e.key === "Enter") doSignIn();
  });

  document.getElementById("totpBackBtn").onclick = () => showAuthMode("signin");
  document.getElementById("totpVerifyBtn").onclick = () => {
    if (!backend) return;
    backend.authVerifyTotp(document.getElementById("totpInput").value, (raw) => {
      const res = JSON.parse(raw || "{}");
      if (!res.ok) {
        setAuthError(res.error || "Invalid 2FA code.");
        return;
      }
      document.getElementById("totpInput").value = "";
      completeLoginHydration(res.state);
    });
  };

  document.getElementById("setupSubmitBtn").onclick = () => {
    if (!backend) return;
    const payload = {
      username: document.getElementById("setupUser").value,
      display_name: document.getElementById("setupDisplay").value,
      password: document.getElementById("setupPass").value,
      a1: document.getElementById("setupA1").value || "osint",
      a2: document.getElementById("setupA2").value || "india",
    };
    backend.authSetupAdmin(JSON.stringify(payload), (raw) => {
      const res = JSON.parse(raw || "{}");
      if (!res.ok) {
        setAuthError(res.error || "Setup failed.");
        return;
      }
      completeLoginHydration(res.state);
    });
  };

  document.getElementById("openRecoveryLink").onclick = (e) => {
    e.preventDefault();
    document.getElementById("recStep1").style.display = "block";
    document.getElementById("recStep2").style.display = "none";
    showAuthMode("recovery");
  };
  document.getElementById("recCancelBtn").onclick = () => showAuthMode("signin");
  document.getElementById("recBack2Btn").onclick = () => {
    document.getElementById("recStep1").style.display = "block";
    document.getElementById("recStep2").style.display = "none";
    setAuthError("");
  };
  document.getElementById("recNextBtn").onclick = () => {
    if (!backend) return;
    backend.authBeginRecovery(document.getElementById("recUser").value, (raw) => {
      const res = JSON.parse(raw || "{}");
      if (!res.ok) {
        setAuthError(res.error);
        return;
      }
      setAuthError("");
      document.getElementById("recQ1Lbl").textContent = res.q1 || "Question 1";
      document.getElementById("recQ2Lbl").textContent = res.q2 || "Question 2";
      document.getElementById("recStep1").style.display = "none";
      document.getElementById("recStep2").style.display = "block";
    });
  };
  document.getElementById("recResetBtn").onclick = () => {
    if (!backend) return;
    backend.authCompleteRecovery(
      document.getElementById("recA1").value,
      document.getElementById("recA2").value,
      document.getElementById("recNewPass").value,
      (raw) => {
        const res = JSON.parse(raw || "{}");
        if (!res.ok) {
          setAuthError(res.error);
          return;
        }
        showToast("success", "Password updated! Sign in with your new password.");
        showAuthMode("signin");
      }
    );
  };

  document.getElementById("logoutBtn").onclick = () => {
    if (!backend) return;
    backend.requestLogout((raw) => {
      const d = JSON.parse(raw || "{}");
      document.getElementById("loginUser").value = d.last_username || "";
      document.getElementById("loginPass").value = "";
      showAuthMode("signin");
      document.getElementById("authOverlay").classList.remove("hidden");
    });
  };
  document.getElementById("accountBtn").onclick = () => backend && backend.openAccountDialog();

  // Topbar actions
  document.getElementById("quickBatchBtn").onclick = () => backend && backend.openBatchDialog();
  document.getElementById("quickCompareBtn").onclick = () => backend && backend.openCompareDialog();
  document.getElementById("quickDbBtn").onclick = () => backend && backend.openDbViewer();

  // Target input
  const targetInput = document.getElementById("targetInput");
  targetInput.addEventListener("input", () => {
    const v = targetInput.value.trim();
    const scopeRow = document.getElementById("platformScopeRow");
    if (!v || !backend) {
      document.getElementById("detectedTypePill").textContent = "AUTO";
      scopeRow.style.display = "flex";
      return;
    }
    backend.detectInputType(v, (t) => {
      const up = (t || "auto").toUpperCase();
      document.getElementById("detectedTypePill").textContent = up;
      scopeRow.style.display = up === "USERNAME" || up === "AUTO" ? "flex" : "none";
    });
  });
  targetInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") triggerStartScan();
  });

  document.getElementById("startScanBtn").onclick = triggerStartScan;
  document.getElementById("stopScanBtn").onclick = () => backend && backend.stopScan();
  document.getElementById("toggleConsoleBtn").onclick = () => {
    const box = document.getElementById("scanConsoleBox");
    box.style.display = box.style.display === "none" ? "block" : "none";
  };
  document.getElementById("jumpResultsBtn").onclick = () => switchPage("results");

  // Results filters & exports (Inline Graph & Timeline!)
  document.getElementById("findingsSearchInput").addEventListener("input", (e) => {
    STATE.filterQuery = e.target.value || "";
    renderFindingsCards();
  });
  document.querySelectorAll(".pill-tab[data-cat]").forEach((btn) => {
    btn.onclick = () => {
      STATE.filterCat = btn.dataset.cat;
      document.querySelectorAll(".pill-tab[data-cat]").forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      renderFindingsCards();
    };
  });

  document.getElementById("btnExportPdf").onclick = () =>
    backend && backend.exportPdf(STATE.currentScan?.suspect?.id || 0, () => {});

  document.getElementById("btnOpenGraph").onclick = () => {
    if (!backend) return;
    backend.buildGraphView(STATE.currentScan?.suspect?.id || 0, (raw) => {
      const d = JSON.parse(raw || "{}");
      if (d.ok) openVizModal(d.title, d.url, d.path);
    });
  };

  document.getElementById("btnOpenTimeline").onclick = () => {
    if (!backend) return;
    backend.buildTimelineView(STATE.currentScan?.suspect?.id || 0, (raw) => {
      const d = JSON.parse(raw || "{}");
      if (d.ok) openVizModal(d.title, d.url, d.path);
    });
  };

  document.getElementById("vizCloseBtn").onclick = () => {
    document.getElementById("vizModal").classList.remove("open");
    document.getElementById("vizModalFrame").src = "about:blank";
  };
  document.getElementById("vizOpenExternalBtn").onclick = () => {
    if (backend && STATE.vizCurrentPath) backend.openLocalFile(STATE.vizCurrentPath);
  };

  document.getElementById("btnExportJson").onclick = () => {
    if (!backend) return;
    backend.exportJson(STATE.currentScan?.suspect?.id || 0, (raw) => {
      const d = JSON.parse(raw || "{}");
      if (d.ok) {
        document.getElementById("jsonModalTitle").textContent = d.name || "Exported JSON";
        document.getElementById("jsonModalBody").textContent = d.content || "";
        document.getElementById("jsonModal").classList.add("open");
      }
    });
  };

  document.getElementById("jsonModalCloseBtn").onclick = () =>
    document.getElementById("jsonModal").classList.remove("open");
  document.getElementById("jsonModalCopyBtn").onclick = () =>
    backend && backend.copyText(document.getElementById("jsonModalBody").textContent);

  // Image Recon Lab controls
  document.getElementById("btnBrowsePrimaryImg").onclick = () =>
    backend && backend.browseImageFile("primary");
  document.getElementById("btnBrowseRefImg").onclick = () =>
    backend && backend.browseImageFile("reference");
  document.getElementById("btnClearRefImg").onclick = () => {
    STATE.imgRefPath = "";
    document.getElementById("refImgNameLbl").textContent = "None";
    document.getElementById("btnClearRefImg").style.display = "none";
  };
  document.getElementById("imgUrlInput").addEventListener("input", (e) => {
    const u = e.target.value.trim();
    if (u.startsWith("http://") || u.startsWith("https://")) {
      const thumb = document.getElementById("imgPreviewThumb");
      thumb.src = u;
      thumb.style.display = "block";
      document.getElementById("imgPlaceholderHint").style.display = "none";
      document.getElementById("imgFileMetaLbl").textContent = `Remote URL: ${u.slice(0, 64)}`;
    }
  });
  document.getElementById("btnStartImgRecon").onclick = () => {
    if (!backend || STATE.imgScanning) return;
    const urlVal = document.getElementById("imgUrlInput").value.trim();
    const isUrl = urlVal.startsWith("http://") || urlVal.startsWith("https://");
    const src = isUrl ? urlVal : STATE.imgPrimaryPath;
    if (!src) {
      showToast("warn", "Browse a local photo or enter a direct image URL first.");
      return;
    }
    resetImgMatrix();
    STATE.imgScanning = true;
    document.getElementById("btnStartImgRecon").style.display = "none";
    document.getElementById("btnStopImgRecon").style.display = "inline-flex";
    setGlobalScanVisuals(true, "Running 12-Engine Image Forensics…");
    document.getElementById("imgConsoleBox").textContent = `[>] Launching forensic pipeline on ${src}…\n`;
    backend.startImageRecon(
      JSON.stringify({
        source: src,
        is_url: isUrl,
        reference_path: STATE.imgRefPath,
        engines: { ...STATE.imgEngines, face_match: Boolean(STATE.imgRefPath) },
      })
    );
  };
  document.getElementById("btnStopImgRecon").onclick = () => backend && backend.stopImageRecon();
  document.getElementById("btnImgOpenFullResults").onclick = () => {
    if (STATE.imgLastPayload && STATE.imgLastPayload.suspect) {
      loadScanPayload(STATE.imgLastPayload, true);
    }
  };

  // History, Reports, Health, Settings
  document.getElementById("historySearchInput").addEventListener("input", renderHistoryTable);
  document.getElementById("openReportsFolderBtn").onclick = () =>
    backend && backend.openLocalFile("reports");
  document.getElementById("refreshReportsBtn").onclick = () => backend && loadReportsVault();

  document.getElementById("runLiveHealthBtn").onclick = () => {
    if (!backend) return;
    const btn = document.getElementById("runLiveHealthBtn");
    btn.textContent = "⏳ Probing Live Endpoints…";
    btn.disabled = true;
    backend.runApiHealthCheck();
  };

  document.getElementById("saveSettingsBtn").onclick = () => {
    if (!backend) return;
    const toggles = {};
    document.querySelectorAll("[data-toggle-key]").forEach((chk) => {
      toggles[chk.dataset.toggleKey] = chk.checked;
    });
    const general = {
      REQUEST_TIMEOUT: document.getElementById("cfgTimeout").value,
      MAX_RETRIES: document.getElementById("cfgRetries").value,
      SCAN_RATE_LIMIT_DELAY: document.getElementById("cfgDelay").value,
      TOR_PROXY_HOST: document.getElementById("cfgTorHost").value,
      TOR_PROXY_PORT: document.getElementById("cfgTorPort").value,
    };
    backend.saveSettingsBatch(JSON.stringify({ toggles, general }), (raw) => {
      const res = JSON.parse(raw || "{}");
      if (res.ok && res.settings) renderSettings(res.settings);
    });
  };
  document.getElementById("refreshLogsBtn").onclick = () => backend && loadLogsTail();
  document.getElementById("adminUsersBtn").onclick = () => backend && backend.openUserManagement();

  // Keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.getElementById("vizModal").classList.remove("open");
      document.getElementById("jsonModal").classList.remove("open");
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      switchPage("scan");
      targetInput.focus();
      targetInput.select();
    } else if (e.altKey) {
      const map = {
        "1": "scan", "2": "results", "3": "brief", "4": "image_recon",
        "5": "history", "6": "reports", "7": "health", "8": "settings"
      };
      if (map[e.key]) {
        e.preventDefault();
        switchPage(map[e.key]);
      }
    }
  });

  // Connect QWebChannel
  if (typeof QWebChannel !== "undefined" && typeof qt !== "undefined") {
    new QWebChannel(qt.webChannelTransport, (channel) => {
      backend = channel.objects.backend;
      backend.setWindowTheme(STATE.theme);

      backend.toast.connect((raw) => {
        const t = JSON.parse(raw || "{}");
        showToast(t.type, t.message);
      });

      backend.scanProgress.connect((line) => {
        const cbox = document.getElementById("scanConsoleBox");
        cbox.textContent += line + "\n";
        cbox.scrollTop = cbox.scrollHeight;
      });

      backend.moduleStatus.connect((raw) => {
        const d = JSON.parse(raw || "{}");
        if (d.name) {
          STATE.moduleTiles[d.name] = { status: d.status, detail: d.detail || d.status };
          renderModuleMatrix();
        }
      });

      backend.scanFinished.connect((raw) => {
        STATE.scanning = false;
        document.getElementById("startScanBtn").style.display = "inline-flex";
        document.getElementById("stopScanBtn").style.display = "none";
        setGlobalScanVisuals(false);

        const payload = JSON.parse(raw || "{}");
        updateStatsAndHistory(payload.stats, payload.history);
        if (payload.suspect) {
          showToast(
            "success",
            `Scan complete for ${payload.suspect.input_value}: ${payload.counts?.total ?? 0} findings.`
          );
          loadScanPayload(payload, true);
        }
      });

      // Image Recon signals
      backend.imageFilePicked.connect((raw) => {
        const m = JSON.parse(raw || "{}");
        if (!m.ok) {
          showToast("error", m.error || "Could not load image.");
          return;
        }
        if (m.role === "reference") {
          STATE.imgRefPath = m.path;
          document.getElementById("refImgNameLbl").textContent = m.name;
          document.getElementById("btnClearRefImg").style.display = "inline-flex";
          showToast("info", `Reference face loaded: ${m.name}`);
        } else {
          STATE.imgPrimaryPath = m.path;
          document.getElementById("imgUrlInput").value = "";
          const thumb = document.getElementById("imgPreviewThumb");
          thumb.src = m.preview;
          thumb.style.display = "block";
          document.getElementById("imgPlaceholderHint").style.display = "none";
          document.getElementById("imgFileMetaLbl").textContent = `${m.name} · ${m.dimensions} · ${m.size_kb} KB`;
        }
      });

      backend.imageEngineStatus.connect((raw) => {
        const d = JSON.parse(raw || "{}");
        if (d.name) {
          STATE.imgTiles[d.name] = { status: d.status, detail: d.detail || d.status };
          renderImgMatrix();
        }
      });

      backend.imageProgress.connect((line) => {
        const box = document.getElementById("imgConsoleBox");
        box.textContent += line + "\n";
        box.scrollTop = box.scrollHeight;
      });

      backend.imageReconFinished.connect((raw) => {
        STATE.imgScanning = false;
        document.getElementById("btnStartImgRecon").style.display = "inline-flex";
        document.getElementById("btnStopImgRecon").style.display = "none";
        setGlobalScanVisuals(false);

        const payload = JSON.parse(raw || "{}");
        STATE.imgLastPayload = payload;
        updateStatsAndHistory(payload.stats, payload.history);
        const findings = payload.findings || [];
        document.getElementById("imgResultsWrap").style.display = "block";
        document.getElementById("imgFindingsCount").textContent = findings.length;
        document.getElementById("imgFindingsList").innerHTML = findings.length
          ? findings.map((f, i) => buildFindingCardHtml(f, i)).join("")
          : `<div class="card empty-state"><h4>No Forensic Hits</h4><p>Engines finished without extracting external matches or hidden payloads.</p></div>`;
        if (payload.suspect) loadScanPayload(payload, false);
        showToast("success", payload.message || `Image forensics complete (${findings.length} findings).`);
      });

      backend.apiHealthItem.connect((raw) => {
        const item = JSON.parse(raw || "{}");
        const idx = STATE.apiHealth.findIndex((x) => x.id === item.id);
        if (idx >= 0) STATE.apiHealth[idx] = item;
        renderApiHealth(STATE.apiHealth);
      });

      backend.apiHealthDone.connect((raw) => {
        const btn = document.getElementById("runLiveHealthBtn");
        btn.textContent = "⚡ Run Live Health Check";
        btn.disabled = false;
        renderApiHealth(JSON.parse(raw || "[]"));
      });

      backend.stateUpdated.connect((raw) => {
        const d = JSON.parse(raw || "{}");
        updateStatsAndHistory(d.stats, d.history);
      });

      // Check auth gate first!
      backend.getAuthStatus((raw) => {
        const auth = JSON.parse(raw || "{}");
        if (auth.logged_in) {
          backend.getInitialState((sraw) => completeLoginHydration(JSON.parse(sraw || "{}")));
        } else if (!auth.has_users) {
          showAuthMode("setup");
          document.getElementById("authOverlay").classList.remove("hidden");
        } else {
          document.getElementById("loginUser").value = auth.last_username || "";
          showAuthMode("signin");
          document.getElementById("authOverlay").classList.remove("hidden");
          setTimeout(() => {
            const target = auth.last_username ? "loginPass" : "loginUser";
            document.getElementById(target).focus();
          }, 120);
        }
      });
    });
  }
});
