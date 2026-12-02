/* SecureVault Workbench — Frontend Controller */
const ICONS = {
  eye: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
  eyeOff: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.53 13.53 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/></svg>`,
  usb: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="7" r="1"/><circle cx="4" cy="20" r="1"/><path d="M4.7 19.3 19 5"/><path d="m21 3-3 1 2 2Z"/><path d="M9.26 7.68 5 12l2 5"/><path d="m10 14 5 2 3.5-3.5"/><path d="m18 12 1-1 1 1-1 1Z"/></svg>`,
  scan: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><path d="M9 9h.01"/><path d="M15 9h.01"/></svg>`,
  type: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 7 4 4 20 4 20 7"/><line x1="9" y1="20" x2="15" y2="20"/><line x1="12" y1="4" x2="12" y2="20"/></svg>`,
  file: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></svg>`,
  database: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg>`,
  image: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>`,
  blocks: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect width="7" height="7" x="14" y="3" rx="1"/><path d="M10 21V8a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-5a1 1 0 0 0-1-1H3"/></svg>`,
  shield: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>`,
  monitor: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`,
  logout: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
  upload: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`,
  refresh: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>`,
  close: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`
};

const MODULE_META = {
  text: { title: "Super enkripsi teks", algo: "Vigenère + Transposisi + AES-256-GCM" },
  file: { title: "Enkripsi file", algo: "ChaCha20-Poly1305" },
  notes: { title: "Catatan terenkripsi", algo: "SQLite BLOB + AES-256-GCM" },
  stego: { title: "Steganografi gambar", algo: "LSB-PNG + Super enkripsi" },
  chain: { title: "Buku besar aset", algo: "SHA-256 Proof of Work" },
  security: { title: "Perangkat dan biometrik", algo: "HKDF-SHA256 + LBPH" },
};

const state = {
  session: null,
  dongle: null,
  selectedDongleUserId: null,
  limits: {
    max_plaintext_chars: 1000,
    max_token_chars: 6000,
    max_note_title_chars: 200,
    max_note_body_chars: 4000,
  },
  activeTab: "text",
  noteMode: "plain",
  notes: [],
  sampleFile: null,
  droppedFile: null,
  droppedStegoFile: null,
  droppedChainFile: null,
  stegoUseSample: false,
  stegoCapacity: 0,
  chainSampleText: "",
  camStream: null,
  camPurpose: "login", // "login" | "enroll"
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function hydrateIcons() {
  $$("[data-icon]").forEach((el) => {
    const key = el.getAttribute("data-icon");
    if (ICONS[key]) el.innerHTML = ICONS[key];
  });
  $$(".eye-toggle").forEach((btn) => {
    btn.innerHTML = ICONS.eye;
    btn.addEventListener("click", () => {
      const inp = document.getElementById(btn.dataset.target);
      if (!inp) return;
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      btn.innerHTML = show ? ICONS.eyeOff : ICONS.eye;
    });
  });
}

function setStatus(el, msg, kind = "neutral") {
  if (!el) return;
  if (!msg) {
    el.className = "inline-status hidden";
    el.textContent = "";
    return;
  }
  el.textContent = msg;
  el.className = `inline-status ${kind === "ok" ? "ok" : kind === "err" ? "err" : ""}`;
}

async function apiJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Permintaan gagal (${res.status})`);
  }
  return data;
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

/* ---------------- STATUS & POLLING ---------------- */
async function syncStatus() {
  try {
    const data = await apiJson("/api/status");
    const wasAuthed = Boolean(state.session);
    state.session = data.session;
    state.dongle = data.dongle;
    if (data.limits) state.limits = { ...state.limits, ...data.limits };
    renderChrome();
    if (!wasAuthed && state.session) {
      onEnterApp();
    } else if (wasAuthed && !state.session) {
      onExitApp();
    }
  } catch {
    // ignore transient network ticks
  }
}

function renderChrome() {
  const d = state.dongle;
  if (d) {
    const dot = $("#login-dongle-dot");
    const st = $("#login-dongle-state");
    const det = $("#login-dongle-detail");
    const own = $("#login-dongle-owner");
    const mnt = $("#login-dongle-mount");
    const vbtn = $("#btn-login-vdongle-label");
    const bioBtn = $("#btn-login-bio");
    const pickerRow = $("#login-dongle-picker-row");
    const pickerSel = $("#login-dongle-select");

    vbtn.textContent = d.virtual_plugged ? "Cabut dongle virtual" : "Colok dongle virtual";

    const validList = Array.isArray(d.valid_dongles) && d.valid_dongles.length
      ? d.valid_dongles
      : (d.valid_dongle ? [d.valid_dongle] : []);

    let activeDongle = null;
    if (validList.length) {
      activeDongle = validList.find((item) => item.user_id === state.selectedDongleUserId) || validList[0];
      state.selectedDongleUserId = activeDongle.user_id;
    } else {
      state.selectedDongleUserId = null;
    }

    if (pickerRow && pickerSel) {
      if (validList.length > 1) {
        pickerRow.classList.remove("hidden");
        const sig = validList.map((x) => `${x.user_id}:${x.username}:${x.has_face ? 1 : 0}`).join("|");
        if (pickerSel.dataset.sig !== sig) {
          pickerSel.innerHTML = "";
          validList.forEach((item) => {
            const opt = document.createElement("option");
            opt.value = String(item.user_id);
            opt.textContent = item.has_face === false
              ? `${item.username} (${item.kind} · wajah belum ada)`
              : `${item.username} (${item.kind})`;
            pickerSel.appendChild(opt);
          });
          pickerSel.dataset.sig = sig;
        }
        pickerSel.value = String(activeDongle.user_id);
      } else {
        pickerRow.classList.add("hidden");
        pickerSel.dataset.sig = "";
      }
    }

    if (activeDongle) {
      dot.className = "status-dot online";
      st.textContent = "Terverifikasi";
      det.textContent = activeDongle.has_face === false
        ? `Valid (${activeDongle.kind} · belum ada wajah)`
        : `Valid (${activeDongle.kind})`;
      own.textContent = activeDongle.username;
      mnt.textContent = activeDongle.media_label || (activeDongle.kind === "Virtual" ? "Dongle Virtual" : "USB Removable");
      bioBtn.disabled = activeDongle.has_face === false;
    } else if (d.virtual_plugged) {
      dot.className = "status-dot warn";
      st.textContent = "Belum terdaftar";
      det.textContent = "Dongle virtual kosong";
      own.textContent = "Belum di-enroll";
      mnt.textContent = "Dongle Virtual";
      bioBtn.disabled = true;
    } else {
      dot.className = "status-dot";
      st.textContent = "Terputus";
      det.textContent = "Tidak terdeteksi";
      own.textContent = "-";
      mnt.textContent = "-";
      bioBtn.disabled = true;
    }

    const topDot = $("#top-dongle-dot");
    const topText = $("#top-dongle-text");
    if (d.valid_dongle) {
      topDot.className = "status-dot online";
      topText.textContent = `Dongle ${d.valid_dongle.kind}: ${d.valid_dongle.username}`;
    } else if (d.virtual_plugged) {
      topDot.className = "status-dot warn";
      topText.textContent = "Dongle virtual belum terdaftar";
    } else {
      topDot.className = "status-dot";
      topText.textContent = "Dongle tidak tercolok";
    }

    const secVBtn = $("#btn-sec-vdongle");
    if (secVBtn) {
      secVBtn.textContent = d.virtual_plugged ? "Cabut dongle virtual" : "Colok dongle virtual";
    }
    const secLive = $("#sec-live-kind");
    if (secLive) {
      secLive.textContent = d.valid_dongle ? `${d.valid_dongle.kind} (${d.valid_dongle.username})` : (d.virtual_plugged ? "Virtual (kosong)" : "Terputus");
    }
    renderDriveSelect(d.mounts);
  }

  if (state.session) {
    $("#login-view").classList.add("hidden");
    $("#app-view").classList.remove("hidden");
    $("#side-username").textContent = state.session.username;
    $("#top-key-fp").textContent = state.session.key_fingerprint;
    $("#sec-has-dongle").textContent = state.session.has_dongle ? "Terdaftar" : "Belum ada";
    $("#sec-has-face").textContent = state.session.has_face ? "Terdaftar" : "Belum ada";
  } else {
    $("#app-view").classList.add("hidden");
    $("#login-view").classList.remove("hidden");
  }
}

function renderDriveSelect(mounts) {
  const sel = $("#sec-mount");
  if (!sel) return;
  const prev = sel.value;
  sel.innerHTML = "";
  if (!mounts || mounts.length === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "Tidak ada drive atau dongle virtual";
    sel.appendChild(opt);
    return;
  }
  mounts.forEach((m) => {
    const opt = document.createElement("option");
    opt.value = m.path;
    opt.textContent = m.label;
    sel.appendChild(opt);
  });
  if (mounts.some((m) => m.path === prev)) sel.value = prev;
}

function onEnterApp() {
  switchTab("text");
  loadNotes();
  loadChain();
  loadUsers();
}

function onExitApp() {
  setStatus($("#auth-status"), "");
}

/* ---------------- AUTH HANDLERS ---------------- */
$("#auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = $("#auth-status");
  setStatus(statusEl, "Memverifikasi kredensial Argon2id dan Scrypt");
  try {
    await apiJson("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("#auth-user").value, password: $("#auth-pass").value }),
    });
    setStatus(statusEl, "");
    await syncStatus();
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-register").addEventListener("click", async () => {
  const statusEl = $("#auth-status");
  try {
    const res = await apiJson("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("#auth-user").value, password: $("#auth-pass").value }),
    });
    setStatus(statusEl, res.message, "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-login-vdongle").addEventListener("click", async () => {
  const next = !(state.dongle && state.dongle.virtual_plugged);
  await apiJson("/api/dongle/virtual", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ plugged: next }),
  });
  await syncStatus();
});

$("#login-dongle-select").addEventListener("change", () => {
  const val = parseInt($("#login-dongle-select").value, 10);
  if (!Number.isNaN(val)) {
    state.selectedDongleUserId = val;
    renderChrome();
  }
});

$("#btn-logout").addEventListener("click", async () => {
  await apiJson("/api/auth/logout", { method: "POST" });
  await syncStatus();
});

/* ---------------- NAVIGATION & PROJECTOR ---------------- */
function switchTab(tab) {
  state.activeTab = tab;
  $$(".nav-item[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  Object.keys(MODULE_META).forEach((k) => {
    const sec = document.getElementById(`tab-${k}`);
    if (sec) sec.classList.toggle("hidden", k !== tab);
  });
  $("#module-title").textContent = MODULE_META[tab].title;
  $("#module-algo").textContent = MODULE_META[tab].algo;
  if (tab === "notes") loadNotes();
  if (tab === "chain") {
    loadChain();
    loadUsers();
  }
}

$$(".nav-item[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function applyProjector(on) {
  document.documentElement.toggleAttribute("data-projector", on);
  $("#btn-projector").setAttribute("aria-pressed", String(on));
  $("#projector-state").textContent = on ? "On" : "Off";
  localStorage.setItem("sv_projector", on ? "1" : "0");
}

$("#btn-projector").addEventListener("click", () => {
  const cur = document.documentElement.hasAttribute("data-projector");
  applyProjector(!cur);
});

/* ---------------- TAB 1: TEKS ---------------- */
function updateTextCharCount() {
  const el = $("#text-char-count");
  if (!el) return;
  const len = $("#text-input").value.length;
  const maxPlain = state.limits.max_plaintext_chars || 1000;
  el.textContent = `${len} / ${maxPlain} karakter`;
  el.classList.toggle("over-limit", len > maxPlain);
}

$("#text-input").addEventListener("input", updateTextCharCount);

$("#btn-text-sample").addEventListener("click", () => {
  $("#text-pass").value = "kunci-demo-2026";
  $("#text-input").value = "Koordinat ruang server: -6.914744, 107.609810 | Otorisasi tingkat 3";
  updateTextCharCount();
  setStatus($("#text-status"), "");
});

async function runTextCrypto(endpoint) {
  const statusEl = $("#text-status");
  setStatus(statusEl, "");
  const textVal = $("#text-input").value;
  const isEnc = endpoint.endsWith("/encrypt");
  const maxPlain = state.limits.max_plaintext_chars || 1000;
  const maxToken = state.limits.max_token_chars || 6000;
  if (isEnc && textVal.length > maxPlain) {
    return setStatus(
      statusEl,
      `Teks terlalu panjang (${textVal.length} karakter). Maksimal ${maxPlain} karakter untuk enkripsi.`,
      "err"
    );
  }
  if (!isEnc && textVal.trim().length > maxToken) {
    return setStatus(
      statusEl,
      `Token terlalu panjang (${textVal.trim().length} karakter). Maksimal ${maxToken} karakter.`,
      "err"
    );
  }
  try {
    const data = await apiJson(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: textVal, passphrase: $("#text-pass").value }),
    });
    $("#text-output").value = data.result;
    const x = data.xray;
    $("#text-xray-empty").classList.add("hidden");
    $("#text-xray-body").classList.remove("hidden");
    $("#text-xray-mode").textContent = x.mode === "encrypt" ? "Enkripsi 3 tahap" : "Dekripsi terverifikasi";
    $("#xray-salt").textContent = x.salt_hex;
    $("#xray-nonce").textContent = x.nonce_hex;
    $("#xray-order").textContent = `[${x.tkey_order.join(", ")}]`;
    $("#xray-s1-meta").textContent = `key: ${x.vkey_hex}`;
    $("#xray-s1-hex").textContent = x.stage1_hex;
    $("#xray-s2-meta").textContent = `${x.plaintext_bytes} B`;
    $("#xray-s2-hex").textContent = x.stage2_hex;
    $("#xray-s3-meta").textContent = `${x.ciphertext_bytes} B (termasuk 16 B tag)`;
    $("#xray-s3-hex").textContent = x.stage3_hex;
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
}

$("#btn-text-enc").addEventListener("click", () => runTextCrypto("/api/text/encrypt"));
$("#btn-text-dec").addEventListener("click", () => runTextCrypto("/api/text/decrypt"));
$("#btn-text-swap").addEventListener("click", () => {
  const out = $("#text-output").value;
  if (!out) return;
  $("#text-input").value = out;
  $("#text-output").value = "";
  updateTextCharCount();
});
$("#btn-text-copy").addEventListener("click", async () => {
  const out = $("#text-output").value;
  if (!out) return;
  await navigator.clipboard.writeText(out);
  setStatus($("#text-status"), "Hasil disalin ke clipboard", "ok");
});

/* ---------------- DRAG & DROP HELPER ---------------- */
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => e.preventDefault());

function bindDropzone(inputId, onFile) {
  const zone = document.querySelector(`[data-dropzone="${inputId}"]`);
  const input = document.getElementById(inputId);
  if (!zone || !input) return;

  let depth = 0;
  zone.addEventListener("dragenter", (e) => {
    e.preventDefault();
    depth += 1;
    zone.classList.add("drag-over");
  });
  zone.addEventListener("dragover", (e) => {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    zone.classList.add("drag-over");
  });
  zone.addEventListener("dragleave", (e) => {
    e.preventDefault();
    depth = Math.max(0, depth - 1);
    if (depth === 0) zone.classList.remove("drag-over");
  });
  zone.addEventListener("drop", (e) => {
    e.preventDefault();
    depth = 0;
    zone.classList.remove("drag-over");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (!file) return;
    try {
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
    } catch {
      // fallback ditangani oleh callback onFile
    }
    onFile(file);
  });
  zone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      input.click();
    }
  });
}

/* ---------------- TAB 2: FILE ---------------- */
function setPickedFile(f) {
  state.sampleFile = null;
  state.droppedFile = f || null;
  $("#file-picked-name").textContent = f
    ? `${f.name} (${fmtBytes(f.size)})`
    : "Tarik & lepas file ke sini, atau klik untuk memilih";
}

$("#file-input").addEventListener("change", () => {
  setPickedFile($("#file-input").files[0]);
});
bindDropzone("file-input", setPickedFile);

$("#btn-file-sample").addEventListener("click", () => {
  const content = "Laporan Audit Kriptografi SecureVault\nAlgoritma File: ChaCha20-Poly1305\nKDF: Scrypt N=32768\nStatus: Siap dienkripsi";
  state.sampleFile = new File([content], "audit_sample.txt", { type: "text/plain" });
  state.droppedFile = null;
  $("#file-input").value = "";
  $("#file-pass").value = "rahasia-file-2026";
  $("#file-picked-name").textContent = `audit_sample.txt (${fmtBytes(state.sampleFile.size)})`;
  setStatus($("#file-status"), "File sampel dibuat di memori", "ok");
});

async function runFileCrypto(endpoint) {
  const statusEl = $("#file-status");
  setStatus(statusEl, "");
  const file = $("#file-input").files[0] || state.droppedFile || state.sampleFile;
  const pass = $("#file-pass").value;
  if (!file) return setStatus(statusEl, "Pilih atau tarik file ke dropzone terlebih dahulu", "err");
  if (!pass) return setStatus(statusEl, "Passphrase tidak boleh kosong", "err");

  const fd = new FormData();
  fd.append("passphrase", pass);
  fd.append("file", file);

  try {
    const data = await apiJson(endpoint, { method: "POST", body: fd });
    const a = data.anatomy;
    $("#file-xray-empty").classList.add("hidden");
    $("#file-xray-body").classList.remove("hidden");
    $("#file-ct-size").textContent = `${a.ct_size} B`;
    $("#file-orig-size").textContent = fmtBytes(a.orig_size);
    $("#file-enc-size").textContent = fmtBytes(a.enc_size);
    $("#file-magic").textContent = a.magic;
    const magicSeg = $("#file-magic-seg");
    if (magicSeg) magicSeg.textContent = a.magic;
    $("#file-salt-nonce").textContent = `Salt : ${a.salt_hex}\nNonce: ${a.nonce_hex}`;
    $("#file-orig-hex").textContent = a.orig_hex || "-";
    $("#file-enc-hex").textContent = a.enc_hex || "-";

    $("#file-out-name").textContent = data.out_name;
    $("#file-download-link").href = data.download_url;
    $("#file-download-link").download = data.out_name;
    $("#file-download-box").classList.remove("hidden");
    setStatus(statusEl, `Selesai diproses menjadi ${data.out_name}`, "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
}

$("#btn-file-enc").addEventListener("click", () => runFileCrypto("/api/file/encrypt"));
$("#btn-file-dec").addEventListener("click", () => runFileCrypto("/api/file/decrypt"));

/* ---------------- TAB 3: CATATAN DB ---------------- */
function updateNoteCharCount() {
  const el = $("#note-char-count");
  if (!el) return;
  const len = $("#note-body").value.length;
  const maxBody = state.limits.max_note_body_chars || 4000;
  el.textContent = `${len} / ${maxBody}`;
  el.classList.toggle("over-limit", len > maxBody);
}
$("#note-body").addEventListener("input", updateNoteCharCount);

$("#btn-note-sample").addEventListener("click", () => {
  $("#note-title").value = "Kunci pemulihan node cadangan";
  $("#note-body").value = "Token otorisasi disimpan sebagai BLOB AES-256-GCM dengan nonce unik 12 byte per kolom.";
  updateNoteCharCount();
});

$("#btn-note-save").addEventListener("click", async () => {
  const statusEl = $("#note-status");
  setStatus(statusEl, "");
  try {
    await apiJson("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: $("#note-title").value, body: $("#note-body").value }),
    });
    $("#note-title").value = "";
    $("#note-body").value = "";
    setStatus(statusEl, "Catatan terenkripsi disimpan ke vault.db", "ok");
    await loadNotes();
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$$("[data-note-mode]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.noteMode = btn.dataset.noteMode;
    $$("[data-note-mode]").forEach((b) => b.classList.toggle("active", b === btn));
    renderNotes();
  });
});

async function loadNotes() {
  if (!state.session) return;
  try {
    const data = await apiJson("/api/notes");
    state.notes = data.notes || [];
    renderNotes();
  } catch {
    // ignore
  }
}

function renderNotes() {
  const list = $("#notes-list");
  if (!state.notes.length) {
    list.innerHTML = `<div class="empty-stage"><p>Belum ada catatan tersimpan untuk akun ini</p></div>`;
    return;
  }
  list.innerHTML = state.notes
    .map((n) => {
      if (state.noteMode === "raw") {
        return `
          <article class="note-card">
            <div class="note-card-head">
              <span class="mono-val">row #${n.id} · ${n.raw.total_blob_bytes} B BLOB</span>
              <span class="mono-muted">${esc(n.created)}</span>
            </div>
            <pre class="hex-box">title_nonce : ${esc(n.raw.title_nonce)}\ntitle_blob  : ${esc(n.raw.title_ct)}\nbody_nonce  : ${esc(n.raw.body_nonce)}\nbody_blob   : ${esc(n.raw.body_ct)}</pre>
          </article>
        `;
      }
      return `
        <article class="note-card">
          <div class="note-card-head">
            <span class="note-title">${esc(n.title)}</span>
            <span class="mono-muted">${esc(n.created)}</span>
          </div>
          <p class="note-body">${esc(n.body)}</p>
        </article>
      `;
    })
    .join("");
}

/* ---------------- TAB 4: STEGO ---------------- */
function updateStegoCapacityLabel() {
  const val = $("#stego-msg").value;
  const chars = val.length;
  const maxPlain = state.limits.max_plaintext_chars || 1000;
  const used = new Blob([val]).size;
  const lbl = $("#stego-cap-label");
  lbl.textContent = state.stegoCapacity
    ? `${chars}/${maxPlain} kar · ${used}/${state.stegoCapacity} B`
    : `${chars} / ${maxPlain} karakter`;
  lbl.classList.toggle("over-limit", chars > maxPlain);
}

$("#stego-msg").addEventListener("input", updateStegoCapacityLabel);

async function handleStegoFile(f) {
  if (!f) return;
  const validExt = /\.(png|jpe?g|bmp)$/i.test(f.name);
  const validMime = ["image/png", "image/jpeg", "image/bmp"].includes(f.type);
  if (!validExt && !validMime) {
    return setStatus($("#stego-status"), "Format gambar harus PNG, JPG, atau BMP", "err");
  }
  state.stegoUseSample = false;
  state.droppedStegoFile = f;
  $("#stego-picked-name").textContent = `${f.name} (${fmtBytes(f.size)})`;
  const fd = new FormData();
  fd.append("file", f);
  try {
    const info = await apiJson("/api/stego/inspect", { method: "POST", body: fd });
    state.stegoCapacity = info.capacity_bytes;
    $("#stego-orig-img").src = info.data_url;
    $("#stego-orig-img").classList.remove("hidden");
    $("#stego-orig-empty").classList.add("hidden");
    updateStegoCapacityLabel();
    setStatus($("#stego-status"), "");
  } catch (err) {
    setStatus($("#stego-status"), err.message, "err");
  }
}

$("#stego-file").addEventListener("change", () => handleStegoFile($("#stego-file").files[0]));
bindDropzone("stego-file", handleStegoFile);

$("#btn-stego-sample").addEventListener("click", async () => {
  try {
    const info = await apiJson("/api/stego/sample", { method: "POST" });
    state.stegoUseSample = true;
    state.droppedStegoFile = null;
    $("#stego-file").value = "";
    $("#stego-pass").value = "stego-demo-2026";
    if (!$("#stego-msg").value.trim()) {
      $("#stego-msg").value = "Pesan rahasia terenkripsi di dalam piksel PNG lossless";
    }
    $("#stego-picked-name").textContent = `${info.filename} (${info.width}×${info.height})`;
    state.stegoCapacity = info.capacity_bytes;
    $("#stego-orig-img").src = info.data_url;
    $("#stego-orig-img").classList.remove("hidden");
    $("#stego-orig-empty").classList.add("hidden");
    updateStegoCapacityLabel();
    setStatus($("#stego-status"), "Gambar kalibrasi PNG siap digunakan", "ok");
  } catch (err) {
    setStatus($("#stego-status"), err.message, "err");
  }
});

$("#btn-stego-embed").addEventListener("click", async () => {
  const statusEl = $("#stego-status");
  setStatus(statusEl, "");
  const file = $("#stego-file").files[0] || state.droppedStegoFile;
  if (!file && !state.stegoUseSample) {
    return setStatus(statusEl, "Pilih atau tarik gambar ke dropzone terlebih dahulu", "err");
  }
  const fd = new FormData();
  fd.append("message", $("#stego-msg").value);
  fd.append("passphrase", $("#stego-pass").value);
  fd.append("use_sample", String(state.stegoUseSample && !file));
  if (file) fd.append("file", file);

  try {
    const data = await apiJson("/api/stego/embed", { method: "POST", body: fd });
    $("#stego-orig-img").src = data.orig_data_url;
    $("#stego-orig-img").classList.remove("hidden");
    $("#stego-orig-empty").classList.add("hidden");
    $("#stego-out-img").src = data.stego_data_url;
    $("#stego-out-img").classList.remove("hidden");
    $("#stego-out-empty").classList.add("hidden");

    const x = data.xray;
    $("#stego-xray-body").classList.remove("hidden");
    $("#stego-dim").textContent = `${x.width}×${x.height} px`;
    $("#stego-payload-len").textContent = `${x.payload_bytes} B (${x.bits_written} bit)`;
    $("#stego-changed").textContent = `${x.changed_channels} channel`;
    $("#stego-lsb-diff").textContent = `Sebelum: ${x.lsb_sample_before}\nSesudah: ${x.lsb_sample_after}`;

    $("#stego-download-link").href = data.download_url;
    $("#stego-download-box").classList.remove("hidden");
    setStatus(statusEl, "Pesan disisipkan ke output PNG lossless", "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-stego-extract").addEventListener("click", async () => {
  const statusEl = $("#stego-status");
  setStatus(statusEl, "");
  const file = $("#stego-file").files[0] || state.droppedStegoFile;
  if (!file) return setStatus(statusEl, "Pilih atau tarik file stego.png untuk diekstrak", "err");

  const fd = new FormData();
  fd.append("passphrase", $("#stego-pass").value);
  fd.append("file", file);
  try {
    const data = await apiJson("/api/stego/extract", { method: "POST", body: fd });
    $("#stego-msg").value = data.message;
    updateStegoCapacityLabel();
    setStatus(statusEl, `Ekstraksi berhasil (${data.xray.payload_bytes} B payload)`, "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

/* ---------------- TAB 5: BLOCKCHAIN ---------------- */
function setPickedChainFile(f) {
  state.chainSampleText = "";
  state.droppedChainFile = f || null;
  $("#chain-picked-name").textContent = f
    ? `${f.name} (${fmtBytes(f.size)})`
    : "Tarik & lepas file aset ke sini, atau klik untuk memilih";
}

$("#chain-file").addEventListener("change", () => {
  setPickedChainFile($("#chain-file").files[0]);
});
bindDropzone("chain-file", setPickedChainFile);

$("#btn-chain-sample").addEventListener("click", () => {
  const stamp = new Date().toISOString();
  state.chainSampleText = `Sertifikat Aset Digital SecureVault | Dibuat: ${stamp}`;
  state.droppedChainFile = null;
  $("#chain-file").value = "";
  if (!$("#chain-asset-name").value.trim()) {
    $("#chain-asset-name").value = `Akta_Digital_${Math.floor(Math.random() * 900 + 100)}`;
  }
  $("#chain-picked-name").textContent = `${$("#chain-asset-name").value}.txt (sampel memori)`;
  setStatus($("#chain-status"), "Dokumen sampel siap didaftarkan", "ok");
});

async function loadUsers() {
  if (!state.session) return;
  try {
    const data = await apiJson("/api/users");
    const sel = $("#chain-to-user");
    sel.innerHTML = `<option value="">Pilih username tujuan</option>`;
    data.users
      .filter((u) => u !== state.session.username)
      .forEach((u) => {
        const opt = document.createElement("option");
        opt.value = u;
        opt.textContent = u;
        sel.appendChild(opt);
      });
  } catch {
    // ignore
  }
}

async function loadChain({ throwOnError = false } = {}) {
  if (!state.session) {
    if (throwOnError) throw new Error("Sesi login tidak aktif, silakan login ulang");
    return;
  }
  try {
    const data = await apiJson("/api/chain", { cache: "no-store" });
    renderChain(data);
  } catch (err) {
    if (throwOnError) throw err;
  }
}

function renderChain(data) {
  const dot = $("#chain-valid-dot");
  const txt = $("#chain-valid-text");
  dot.className = `status-dot ${data.valid ? "online" : "error"}`;
  txt.textContent = data.message;

  const assetSel = $("#chain-transfer-asset");
  const seen = new Map();
  data.chain.forEach((b) => {
    if (b.action === "REGISTER" || b.action === "TRANSFER") {
      seen.set(b.asset_hash, b);
    }
  });
  assetSel.innerHTML = `<option value="">Gunakan file di atas atau pilih aset</option>`;
  seen.forEach((b, h) => {
    const opt = document.createElement("option");
    opt.value = h;
    opt.textContent = `${b.asset_name} (owner: ${b.owner})`;
    assetSel.appendChild(opt);
  });

  $("#chain-blocks").innerHTML = data.chain
    .map((b) => {
      const ok = b.checks && b.checks.valid;
      const errFlags = [];
      if (b.checks && !b.checks.hash_ok) errFlags.push("Hash isi tidak cocok");
      if (b.checks && !b.checks.pow_ok) errFlags.push("PoW tidak valid");
      if (b.checks && !b.checks.prev_ok) errFlags.push("Rantai prev_hash putus");
      if (b.checks && b.checks.sig_ok === false) {
        const msg = b.checks.sig_msg || "Tanda tangan Ed25519 tidak valid";
        errFlags.push(msg.charAt(0).toUpperCase() + msg.slice(1));
      }
      const sigBadge = b.checks && b.checks.signed ? `<span class="keycap">Ed25519</span>` : "";
      const ts = new Date(b.timestamp * 1000).toLocaleTimeString("id-ID", { hour12: false });

      return `
        <article class="block-card ${ok ? "" : "invalid"}">
          <div class="block-head">
            <div class="block-title-row">
              <span class="keycap">#${b.index} ${esc(b.action)}</span>
              ${sigBadge}
              <span class="mono-val">${esc(b.asset_name)}</span>
            </div>
            <span class="mono-muted">${ok ? `nonce ${b.nonce} · ${ts}` : esc(errFlags.join(" · "))}</span>
          </div>
          <div class="block-grid">
            <div class="block-kv">
              <span class="muted-label">Pemilik</span>
              <span class="mono-val">${esc(b.owner)}</span>
            </div>
            <div class="block-kv">
              <span class="muted-label">Hash aset</span>
              <span class="mono-val">${esc(b.asset_hash)}</span>
            </div>
            <div class="block-kv">
              <span class="muted-label">Block hash</span>
              <span class="mono-val">${esc(b.hash)}</span>
            </div>
            <div class="block-kv">
              <span class="muted-label">Prev hash</span>
              <span class="mono-val">${esc(b.prev_hash)}</span>
            </div>
          </div>
        </article>
      `;
    })
    .join("");
}

$("#btn-chain-reg").addEventListener("click", async () => {
  const statusEl = $("#chain-status");
  setStatus(statusEl, "");
  const fd = new FormData();
  fd.append("name", $("#chain-asset-name").value);
  const f = $("#chain-file").files[0] || state.droppedChainFile;
  if (f) fd.append("file", f);
  else if (state.chainSampleText) fd.append("sample_text", state.chainSampleText);

  try {
    setStatus(statusEl, "Menambang block Proof of Work (0000...)");
    const data = await apiJson("/api/chain/register", { method: "POST", body: fd });
    renderChain(data);
    setStatus(statusEl, `Aset terdaftar dengan hash ${data.asset_hash.slice(0, 16)}…`, "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-chain-check").addEventListener("click", async () => {
  const statusEl = $("#chain-status");
  const f = $("#chain-file").files[0] || state.droppedChainFile;
  if (!f) return setStatus(statusEl, "Pilih atau tarik file untuk dicek hash SHA-256-nya", "err");
  const fd = new FormData();
  fd.append("file", f);
  try {
    const data = await apiJson("/api/chain/check", { method: "POST", body: fd });
    if (data.found) {
      setStatus(statusEl, `Terdaftar: ${data.record.asset_name} · pemilik saat ini: ${data.record.owner}`, "ok");
    } else {
      setStatus(statusEl, "File tidak ditemukan di buku besar (atau isi telah berubah)", "err");
    }
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-chain-transfer").addEventListener("click", async () => {
  const statusEl = $("#chain-status");
  const fd = new FormData();
  fd.append("to_owner", $("#chain-to-user").value);
  const f = $("#chain-file").files[0] || state.droppedChainFile;
  if (f) fd.append("file", f);
  fd.append("asset_hash_input", $("#chain-transfer-asset").value);
  try {
    const data = await apiJson("/api/chain/transfer", { method: "POST", body: fd });
    renderChain(data);
    setStatus(statusEl, "Kepemilikan aset berhasil ditransfer", "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-chain-tamper").addEventListener("click", async () => {
  const statusEl = $("#chain-status");
  try {
    const data = await apiJson("/api/chain/tamper-sim", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ block_index: 1, fake_owner: "hacker" }),
    });
    renderChain(data);
    setStatus(statusEl, `Simulasi tampering: ${data.message} (chain.json asli tidak diubah)`, "err");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-chain-reset").addEventListener("click", async () => {
  const statusEl = $("#chain-status");
  try {
    await loadChain({ throwOnError: true });
    setStatus(statusEl, "Menampilkan chain asli dari data/chain.json", "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

/* ---------------- TAB 6: KEAMANAN & KAMERA MODAL ---------------- */
$("#btn-sec-refresh").addEventListener("click", syncStatus);

$("#btn-sec-vdongle").addEventListener("click", async () => {
  const next = !(state.dongle && state.dongle.virtual_plugged);
  await apiJson("/api/dongle/virtual", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ plugged: next }),
  });
  await syncStatus();
  setStatus($("#sec-status"), next ? "Dongle virtual tercolok" : "Dongle virtual dicabut", next ? "ok" : "neutral");
});

$("#btn-sec-enroll-dongle").addEventListener("click", async () => {
  const statusEl = $("#sec-status");
  const mount = $("#sec-mount").value;
  if (!mount) return setStatus(statusEl, "Colok dongle USB atau aktifkan dongle virtual", "err");
  try {
    await apiJson("/api/security/enroll-dongle", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mount }),
    });
    await syncStatus();
    setStatus(statusEl, "Dongle terdaftar. Lanjutkan langkah 2 untuk mendaftarkan wajah", "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

$("#btn-sec-enroll-face-cv").addEventListener("click", async () => {
  const statusEl = $("#sec-status");
  setStatus(statusEl, "Membuka jendela kamera OpenCV lokal (ESC untuk batal)");
  try {
    const res = await apiJson("/api/security/enroll-face", { method: "POST" });
    await syncStatus();
    setStatus(statusEl, `Wajah terdaftar (${res.samples} sampel)`, "ok");
  } catch (err) {
    setStatus(statusEl, err.message, "err");
  }
});

async function openCameraModal(purpose) {
  state.camPurpose = purpose;
  $("#cam-title").textContent = purpose === "login" ? "Verifikasi wajah biometrik" : "Rekam template wajah";
  $("#cam-hint").textContent = "Hadapkan wajah ke tengah kamera lalu klik Ambil dan proses";
  $("#camera-modal").classList.remove("hidden");
  try {
    state.camStream = await navigator.mediaDevices.getUserMedia({ video: { width: 640, height: 480 } });
    $("#cam-video").srcObject = state.camStream;
  } catch {
    $("#cam-hint").textContent = "Kamera browser tidak tersedia, gunakan tombol Pakai OpenCV lokal";
  }
}

function closeCameraModal() {
  if (state.camStream) {
    state.camStream.getTracks().forEach((t) => t.stop());
    state.camStream = null;
  }
  $("#cam-video").srcObject = null;
  $("#camera-modal").classList.add("hidden");
}

$("#btn-login-bio").addEventListener("click", () => openCameraModal("login"));
$("#btn-sec-enroll-face-web").addEventListener("click", () => openCameraModal("enroll"));
$("#btn-cam-close").addEventListener("click", closeCameraModal);

$("#btn-cam-opencv").addEventListener("click", async () => {
  const purpose = state.camPurpose;
  closeCameraModal();
  // Beri jeda singkat agar driver webcam Windows sempat dilepas penuh oleh browser
  await new Promise((r) => setTimeout(r, 350));
  if (purpose === "login") {
    const statusEl = $("#auth-status");
    setStatus(statusEl, "Membuka kamera OpenCV lokal");
    try {
      await apiJson("/api/auth/biometric", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_id: state.selectedDongleUserId }),
      });
      await syncStatus();
    } catch (err) {
      setStatus(statusEl, err.message, "err");
    }
  } else {
    $("#btn-sec-enroll-face-cv").click();
  }
});

$("#btn-cam-capture").addEventListener("click", async () => {
  const video = $("#cam-video");
  if (!video.srcObject) return;
  const count = state.camPurpose === "login" ? 10 : 18;
  const canvas = $("#cam-canvas");
  const ctx = canvas.getContext("2d");
  const frames = [];
  $("#btn-cam-capture").disabled = true;

  for (let i = 0; i < count; i++) {
    $("#cam-hint").textContent = `Mengambil frame ${i + 1} / ${count}`;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    frames.push(canvas.toDataURL("image/jpeg", 0.85));
    await new Promise((r) => setTimeout(r, 90));
  }

  try {
    $("#cam-hint").textContent = "Memproses deteksi dan LBPH di server";
    if (state.camPurpose === "login") {
      await apiJson("/api/auth/biometric-frames", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ frames, user_id: state.selectedDongleUserId }),
      });
      closeCameraModal();
      await syncStatus();
    } else {
      const res = await apiJson("/api/security/enroll-face-frames", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ frames }),
      });
      closeCameraModal();
      await syncStatus();
      setStatus($("#sec-status"), `Wajah terdaftar (${res.samples} sampel terbaca)`, "ok");
    }
  } catch (err) {
    $("#cam-hint").textContent = err.message;
  } finally {
    $("#btn-cam-capture").disabled = false;
  }
});

/* ---------------- BOOT ---------------- */
hydrateIcons();
if (localStorage.getItem("sv_projector") === "1") applyProjector(true);
syncStatus();
setInterval(() => {
  if (!document.hidden) syncStatus();
}, 2500);
