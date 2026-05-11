import { firebaseConfig, NTFY_TOPIC as NTFY_TOPIC_IMPORT } from "./config.js";
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import {
  getFirestore,
  doc,
  collection,
  onSnapshot,
  setDoc,
  getDoc,
  getDocs,
  updateDoc,
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";
import {
  getAuth,
  signInWithEmailAndPassword,
  onAuthStateChanged,
  signOut,
  setPersistence,
  browserLocalPersistence,
} from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";

const appId = "kanban-ruml-industry";

// USER_PROFILES se načte z Firebase při startu (pouze veřejná data: jméno, role, oprávnění)
let USER_PROFILES = null;
// PIN_HASHES se načtou z Firebase (soukromé, nikdy do localStorage)
let PIN_HASHES = {};

let currentUser = null;
let tasks = {};

// Debug funkce pro konzoli
window.debugTasks = () => {
  console.log("=== DEBUG TASKS ===");
  console.log("Aktivní úkoly:", tasks);
  console.log("Počet klíčů:", Object.keys(tasks).length);
  console.log("Klíče:", Object.keys(tasks));
  const valid = Object.values(tasks).filter((t) => t && t.id && t.title);
  console.log("Platné úkoly:", valid);
  console.log("Počet platných:", valid.length);
  return { tasks, valid, count: valid.length };
};
console.log("💡 Pro debug úkolů zadej: debugTasks()");

// Aktivní filtry
let activeFilters = { assignee: "", priority: "", hideOthers: false };
// ID úkolu aktuálně otevřeného v detailu (pro komentáře)
let activeDetailTaskId = null;
// Mobilní stav – aktivní sloupec
let activeMobileColumn = "preparing";

const columns = {
  preparing: { title: "Informace", color: "#f59e0b" }, // žlutá
  "in-progress": { title: "Výroba", color: "#3b82f6" }, // modrá
  review: { title: "Doprava", color: "#ef4444" }, // červená
  expedice: { title: "Expedice", color: "#10b981" }, // zelená
};

// ─── SPINNER ──────────────────────────────────────────────────────────────────
function showSpinner() {
  document.getElementById("loadingSpinner")?.classList.remove("hidden");
}
function hideSpinner() {
  document.getElementById("loadingSpinner")?.classList.add("hidden");
}

// ─── HASHOVÁNÍ PINů (PBKDF2 + sůl) ──────────────────────────────────────────

function generateSalt() {
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPin(pin, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(pin)),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(String(salt)),
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    128,
  );
  return Array.from(new Uint8Array(bits))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// PIN je PBKDF2 hashovaný pokud má pinSalt a pin délky 32
function isPbkdf2(pinData) {
  return (
    pinData?.pinSalt &&
    typeof pinData.pinSalt === "string" &&
    typeof pinData.pin === "string" &&
    pinData.pin.length === 32
  );
}

// Migruje plaintext PIN → PBKDF2 a uloží do Firebase (private/auth/pins)
async function migratePin(role, plainPin) {
  const salt = generateSalt();
  PIN_HASHES[role] = { pin: await hashPin(plainPin, salt), pinSalt: salt };
  try {
    if (pinRef) await setDoc(pinRef, { PIN_HASHES });
  } catch (e) {
    console.error("Chyba při migraci PINu:", e);
  }
}

// Spustí migraci při startu:
// 1) Přesune piny zabudované v USER_PROFILES (starý formát) do PIN_HASHES
// 2) Zhashuje případné plaintext PINy v PIN_HASHES
async function migratePinsIfNeeded() {
  if (!USER_PROFILES) return;
  let changed = false;

  for (const [role, profile] of Object.entries(USER_PROFILES)) {
    // Starý formát: pin/pinSalt bylo uloženo přímo v profilu – přesuneme do PIN_HASHES
    if (profile.pin || profile.pinSalt) {
      PIN_HASHES[role] = PIN_HASHES[role] || {};
      if (profile.pin)     PIN_HASHES[role].pin     = profile.pin;
      if (profile.pinSalt) PIN_HASHES[role].pinSalt = profile.pinSalt;
      delete profile.pin;
      delete profile.pinSalt;
      changed = true;
    }
    // Plaintext PIN v PIN_HASHES → zahashovat
    const pd = PIN_HASHES[role];
    if (pd?.pin && !isPbkdf2(pd) && /^\d{1,8}$/.test(pd.pin)) {
      const salt = generateSalt();
      PIN_HASHES[role] = { pin: await hashPin(pd.pin, salt), pinSalt: salt };
      changed = true;
    }
  }

  if (changed) {
    try {
      if (pinRef)  await setDoc(pinRef,  { PIN_HASHES });
      if (userRef) await setDoc(userRef, { USER_PROFILES }); // bez pinů
      localStorage.setItem(
        "user-profiles-" + appId,
        JSON.stringify(USER_PROFILES),
      );
    } catch (e) {
      console.error("Chyba při migraci PINů:", e);
    }
  }
}

// ─── BRUTE-FORCE OCHRANA (PIN) ────────────────────────────────────────────────
const PIN_MAX_ATTEMPTS = 5;
const PIN_LOCKOUT_MS = 5 * 60 * 1000; // 5 minut

function getPinAttempts() {
  try {
    const data = JSON.parse(sessionStorage.getItem("pin_attempts") || "{}");
    return data;
  } catch {
    return {};
  }
}

function recordFailedAttempt(role) {
  const data = getPinAttempts();
  if (!data[role]) data[role] = { count: 0, lockedUntil: 0 };
  data[role].count += 1;
  if (data[role].count >= PIN_MAX_ATTEMPTS) {
    data[role].lockedUntil = Date.now() + PIN_LOCKOUT_MS;
    data[role].count = 0; // reset counter, lockout timer běží
  }
  sessionStorage.setItem("pin_attempts", JSON.stringify(data));
  return data[role];
}

function clearPinAttempts(role) {
  const data = getPinAttempts();
  delete data[role];
  sessionStorage.setItem("pin_attempts", JSON.stringify(data));
}

function isLockedOut(role) {
  const data = getPinAttempts();
  if (!data[role]) return false;
  if (data[role].lockedUntil && Date.now() < data[role].lockedUntil)
    return true;
  // Lockout vypršel – vymaž
  if (data[role].lockedUntil && Date.now() >= data[role].lockedUntil) {
    clearPinAttempts(role);
  }
  return false;
}

function remainingLockoutSecs(role) {
  const data = getPinAttempts();
  if (!data[role]?.lockedUntil) return 0;
  return Math.ceil((data[role].lockedUntil - Date.now()) / 1000);
}
function esc(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ─── OPRÁVNĚNÍ ─────────────────────────────────────────────────────────────────
// Tři úrovně: passive (náhled+přesun+andon+dokončení+komentáře)
//             active  (+ vytváření/editace/mazání úkolů)
//             admin   (+ správa profilů)
// Zpětná kompatibilita: "full" → "admin", "limited" → "passive"
function normalizePermissions(perm) {
  if (perm === "full") return "admin";
  if (perm === "limited") return "passive";
  return perm || "passive";
}
function canEditTasks() {
  const p = normalizePermissions(currentUser?.permissions);
  return p === "active" || p === "admin";
}
function isAdminUser() {
  return normalizePermissions(currentUser?.permissions) === "admin";
}

// Archivované (dokončené) úkoly – aktuálně zobrazený rok
let archivedTasks = {};
let archiveViewYear = new Date().getFullYear();

let db, auth, dbRef, userRef, pinRef, unsubscribeUsers;

// Cross-device Andon notifikace
let prevAndonState = null;          // taskId → hasProblem (poslední potvrzený stav ze serveru)
const localAndonIds = new Set();    // ID úkolů kde jsme Andon aktivovali MY (abychom nezobrazili notifikaci dvakrát)

let _syncStarted = false;

// ─── ARCHIVE CACHE (localStorage) ────────────────────────────────────────────
const ARCHIVE_CACHE_PFX = "ruml_arch_";

function saveArchiveCache(year, data) {
  try {
    localStorage.setItem(ARCHIVE_CACHE_PFX + year, JSON.stringify(data));
  } catch (e) {}
}

function loadArchiveCache(year) {
  try {
    const raw = localStorage.getItem(ARCHIVE_CACHE_PFX + year);
    return raw ? JSON.parse(raw) : null;
  } catch (e) {
    return null;
  }
}

function saveYearsCache(years) {
  try {
    localStorage.setItem(ARCHIVE_CACHE_PFX + "years", JSON.stringify(years));
    localStorage.setItem(ARCHIVE_CACHE_PFX + "years_ts", Date.now().toString());
  } catch (e) {}
}

function loadYearsCache() {
  try {
    const raw = localStorage.getItem(ARCHIVE_CACHE_PFX + "years");
    const ts = parseInt(localStorage.getItem(ARCHIVE_CACHE_PFX + "years_ts") || "0");
    if (!raw || Date.now() - ts > 3_600_000) return null; // 1 hod TTL
    return JSON.parse(raw);
  } catch (e) {
    return null;
  }
}

// ─── ROČNÍ ARCHIV ─────────────────────────────────────────────────────────────

function getArchiveYearRef(year) {
  return doc(
    db,
    "artifacts",
    appId,
    "public",
    "data",
    "kanban_boards",
    "archivedTasks_" + year,
  );
}

async function loadArchiveYear(year) {
  const snap = await getDoc(getArchiveYearRef(year));
  const data = snap.exists() ? snap.data()?.tasks || {} : {};
  saveArchiveCache(year, data);
  return data;
}

// Vrátí seznam let s existujícím archivem (sestupně), vždy včetně aktuálního roku
async function getAvailableArchiveYears() {
  const cached = loadYearsCache();
  if (cached) return cached;

  const currentYear = new Date().getFullYear();
  const years = [];
  for (let y = currentYear; y >= currentYear - 9; y--) {
    const snap = await getDoc(getArchiveYearRef(y));
    if (snap.exists() && Object.keys(snap.data()?.tasks || {}).length > 0) {
      years.push(y);
    }
  }
  if (!years.includes(currentYear)) years.unshift(currentYear);
  saveYearsCache(years);
  return years;
}

// Uloží úkol do ročního archivního dokumentu
async function syncArchivedTask(taskId, taskData) {
  const year = taskData.completedAt
    ? new Date(taskData.completedAt).getFullYear()
    : new Date().getFullYear();
  const ref = getArchiveYearRef(year);
  const snap = await getDoc(ref);
  const existing = snap.exists() ? snap.data()?.tasks || {} : {};
  existing[taskId] = taskData;
  await setDoc(ref, { tasks: existing, year });
  // Okamžitě aktualizuj cache – příští otevření bude bez čekání
  saveArchiveCache(year, existing);
  // Smaž cache let, aby se přidal nový rok pokud dosud nebyl
  localStorage.removeItem(ARCHIVE_CACHE_PFX + "years");
  localStorage.removeItem(ARCHIVE_CACHE_PFX + "years_ts");
}

// Smaže archivovaný úkol ze správného ročního dokumentu
async function deleteArchivedTaskFromChunk(taskId) {
  const years = await getAvailableArchiveYears();
  for (const year of years) {
    const ref = getArchiveYearRef(year);
    const snap = await getDoc(ref);
    const t = snap.data()?.tasks || {};
    if (taskId in t) {
      delete t[taskId];
      await setDoc(ref, { tasks: t, year });
      return;
    }
  }
}

// Aktualizuje archivovaný úkol v ročním dokumentu
async function updateArchivedTaskInChunk(taskId, taskData) {
  const years = await getAvailableArchiveYears();
  for (const year of years) {
    const ref = getArchiveYearRef(year);
    const snap = await getDoc(ref);
    const t = snap.data()?.tasks || {};
    if (taskId in t) {
      t[taskId] = taskData;
      await setDoc(ref, { tasks: t, year });
      return;
    }
  }
}

// Jednorázová migrace starých chunk_N dokumentů na roční formát (pro jistotu)
async function migrateChunksToYears() {
  let i = 0,
    found = false;
  while (true) {
    const ref = doc(
      db,
      "artifacts",
      appId,
      "public",
      "data",
      "kanban_boards",
      "chunk_" + i,
    );
    const snap = await getDoc(ref);
    if (!snap.exists() || snap.data()?.migrated) break;
    found = true;
    for (const [id, task] of Object.entries(snap.data()?.tasks || {})) {
      await syncArchivedTask(id, task);
    }
    await setDoc(ref, { migrated: true, tasks: {} });
    i++;
  }
  if (found) console.log("Migrace chunk-archiv na rocni archiv dokoncena.");
}

// ─── START ────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  // Načti profily z localStorage pro rychlejší start
  const storedProfiles = localStorage.getItem("user-profiles-" + appId);
  if (storedProfiles) USER_PROFILES = JSON.parse(storedProfiles);

  // Pokud už má user session (vybral profil), IHNED zobraz board
  if (checkSession()) {
    // Uživatel je přihlášen - zobraz board okamžitě
    renderBoard(); // Zobrazí prázdný board nebo data z cache
    updateCompletedCount();
    // Firebase se inicializuje na pozadí a sync data
  }

  // Inicializuj Firebase - onAuthStateChanged se postará o sync
  initializeAppLogic();
});

function checkSession() {
  const saved = localStorage.getItem("ruml_session");
  if (saved) {
    currentUser = JSON.parse(saved);
    applyLoginUI();
    return true;
  }
  return false;
}

function applyLoginUI() {
  const perm = normalizePermissions(currentUser.permissions);
  document.body.className = `bg-gray-900 perm-${perm}`;
  document.getElementById("userName").innerText = currentUser.name;
  ["loginModal", "companyLoginOverlay"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.classList.add("hidden");
      el.style.display = "none";
    }
  });
}

// Po načtení USER_PROFILES z Firebase přepíše případně zmanipulované
// oprávnění v localStorage hodnotou ze serveru
function revalidateSession() {
  if (!currentUser || !USER_PROFILES) return;
  const profile = USER_PROFILES[currentUser.role];
  if (!profile) {
    // Profil byl smazán – odhlásit
    localStorage.removeItem("ruml_session");
    currentUser = null;
    document.body.className = "bg-gray-900";
    return;
  }
  // Přepsat permissions a name z Firebase (nelze zmanipulovat přes localStorage)
  currentUser.permissions = profile.permissions;
  currentUser.name = profile.name;
  localStorage.setItem("ruml_session", JSON.stringify(currentUser));
  applyLoginUI();
  renderBoard();
}

// ─── LOGIN ────────────────────────────────────────────────────────────────────
let tempRole = null;

// Populate profile selector when modal opens
function populateProfileSelector() {
  const selector = document.getElementById("profileSelector");
  if (!selector) return;
  if (!USER_PROFILES) {
    selector.innerHTML = '<option value="">— Načítání profilů… —</option>';
    return;
  }
  selector.innerHTML = '<option value="">— Vyberte profil —</option>';
  Object.entries(USER_PROFILES).forEach(([key, profile]) => {
    const opt = document.createElement("option");
    opt.value = key;
    opt.textContent = profile.name;
    selector.appendChild(opt);
  });
}

document
  .getElementById("companyLoginBtn")
  ?.addEventListener("click", submitCompanyLogin);
document.getElementById("companyPassword")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") submitCompanyLogin();
});
document.getElementById("companyUsername")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("companyPassword")?.focus();
});

document.getElementById("continueToPin")?.addEventListener("click", () => {
  const selector = document.getElementById("profileSelector");
  const selectedValue = selector.value;
  const errorEl = document.getElementById("pinError");

  const showLoginError = (msg) => {
    errorEl.textContent = msg;
    errorEl.classList.remove("hidden");
    setTimeout(() => errorEl.classList.add("hidden"), 3000);
  };

  if (!selectedValue) {
    showLoginError("Prosím vyberte profil.");
    return;
  }

  tempRole = selectedValue;

  if (!USER_PROFILES[tempRole]) {
    showLoginError("Profil nenalezen.");
    return;
  }

  document.getElementById("selectedRoleName").innerText =
    USER_PROFILES[tempRole].name;
  document.getElementById("userSelection").classList.add("hidden");
  document.getElementById("pinSection").classList.remove("hidden");
  document.getElementById("pinInput").focus();
});

document.getElementById("backToUsers").onclick = () => {
  document.getElementById("userSelection").classList.remove("hidden");
  document.getElementById("pinSection").classList.add("hidden");
  document.getElementById("pinInput").value = "";
  document.getElementById("pinError").classList.add("hidden");
  document.getElementById("profileSelector").value = "";
};

document.getElementById("confirmPin").onclick = async () => {
  const pin = document.getElementById("pinInput").value;
  const pinError = document.getElementById("pinError");

  // Kontrola lockoutu před pokusem
  if (isLockedOut(tempRole)) {
    const mins = Math.ceil(remainingLockoutSecs(tempRole) / 60);
    pinError.textContent = `Příliš mnoho pokusů. Zkuste za ${mins} min.`;
    pinError.classList.remove("hidden");
    return;
  }

  // Načti aktuální PIN hashe z Firebase (private/auth/pins)
  if (pinRef) {
    try {
      const snap = await getDoc(pinRef);
      if (snap.exists()) PIN_HASHES = snap.data()?.PIN_HASHES || PIN_HASHES;
    } catch (e) {
      console.error("Chyba při načítání PINů:", e);
    }
  }

  if (!USER_PROFILES?.[tempRole]) {
    pinError.classList.remove("hidden");
    return;
  }

  const profile = USER_PROFILES[tempRole];
  const pinData  = PIN_HASHES[tempRole];
  let pinMatch = false;

  if (isPbkdf2(pinData)) {
    const entered = await hashPin(pin, pinData.pinSalt);
    pinMatch = entered === pinData.pin;
  } else {
    pinMatch = pin === pinData?.pin;
    if (pinMatch) await migratePin(tempRole, pin);
  }

  if (pinMatch) {
    clearPinAttempts(tempRole);
    // Ukládat do localStorage (přežije refresh)
    currentUser = {
      name: profile.name,
      role: profile.role,
      permissions: profile.permissions,
    };
    localStorage.setItem("ruml_session", JSON.stringify(currentUser));
    applyLoginUI();
    renderBoard();
    updateCompletedCount();
  } else {
    const state = recordFailedAttempt(tempRole);
    if (isLockedOut(tempRole)) {
      pinError.textContent = "Příliš mnoho pokusů. Účet zamčen na 5 minut.";
    } else {
      const left = PIN_MAX_ATTEMPTS - state.count;
      pinError.textContent =
        left > 0
          ? `Nesprávný PIN. Zbývají ${left} pokus${left === 1 ? "" : left < 5 ? "y" : "ů"}.`
          : "Nesprávný PIN.";
    }
    pinError.classList.remove("hidden");
    document.getElementById("pinInput").value = "";
  }
};

// Enter potvrdí PIN
document.getElementById("pinInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("confirmPin").click();
});

// switchUserBtn - přepne na jiný profil BEZ odhlášení z Firebase
document
  .getElementById("switchUserBtn")
  ?.addEventListener("click", async () => {
    // Odhlásí pouze profil, ne Firebase session
    localStorage.removeItem("ruml_session");
    currentUser = null;
    document.body.className = "bg-gray-900";

    // Zobraz výběr profilu (loginModal)
    const loginModal = document.getElementById("loginModal");
    if (loginModal) {
      loginModal.classList.remove("hidden");
      loginModal.style.display = "flex";
    }
    populateProfileSelector();
  });

// ─── CUSTOM DIALOG (nahrazuje prompt / alert / confirm) ──────────────────────

function _showDialog({
  message,
  hasInput = false,
  inputType = "text",
  defaultValue = "",
  hasCancel = false,
  confirmLabel = "OK",
  cancelLabel = "Zrušit",
  validator = null,
}) {
  return new Promise((resolve) => {
    const modal = document.getElementById("customDialogModal");
    const msgEl = document.getElementById("dialogMessage");
    const wrapper = document.getElementById("dialogInputWrapper");
    const input = document.getElementById("dialogInput");
    const okBtn = document.getElementById("dialogConfirmBtn");
    const cancelBtn = document.getElementById("dialogCancelBtn");

    msgEl.textContent = message;
    okBtn.textContent = confirmLabel;
    cancelBtn.textContent = cancelLabel;

    wrapper.classList.toggle("hidden", !hasInput);
    cancelBtn.classList.toggle("hidden", !hasCancel);

    if (hasInput) {
      input.type = inputType;
      input.value = defaultValue;
      input.maxLength = inputType === "password" ? 200 : 100;
      input.placeholder = inputType === "password" ? "••••" : "";
      setTimeout(() => input.focus(), 60);
    }

    modal.style.display = "block";

    const cleanup = () => {
      modal.style.display = "none";
      okBtn.onclick = null;
      cancelBtn.onclick = null;
      input.onkeydown = null;
    };

    const confirm = () => {
      const val = hasInput ? input.value : true;
      if (validator) {
        const err = validator(val);
        if (err) {
          msgEl.textContent = `⚠️ ${err}\n\n${message}`;
          input.value = "";
          input.focus();
          return;
        }
      }
      cleanup();
      resolve(hasInput ? val : true);
    };

    const cancel = () => {
      cleanup();
      resolve(hasInput ? null : false);
    };

    okBtn.onclick = confirm;
    cancelBtn.onclick = cancel;
    input.onkeydown = (e) => {
      if (e.key === "Enter") confirm();
      if (e.key === "Escape") cancel();
    };
  });
}

function showAlert(message) {
  return _showDialog({ message });
}

function showConfirm(message) {
  return _showDialog({
    message,
    hasCancel: true,
    confirmLabel: "Potvrdit",
    cancelLabel: "Zrušit",
  });
}

function showPrompt(message, defaultValue = "") {
  return _showDialog({
    message,
    hasInput: true,
    defaultValue,
    hasCancel: true,
  });
}

function showPinPrompt(message) {
  return _showDialog({
    message,
    hasInput: true,
    inputType: "password",
    hasCancel: true,
    confirmLabel: "Uložit",
    validator: (v) =>
      !/^\d{4}$/.test(v) ? "PIN musí být přesně 4 číslice." : null,
  });
}

// ─── FIREBASE SYNC ────────────────────────────────────────────────────────────
let _firebaseInitialized = false;
async function initializeAppLogic() {
  if (_firebaseInitialized) return;
  _firebaseInitialized = true;
  const app = initializeApp(firebaseConfig);
  db = getFirestore(app);
  auth = getAuth(app);

  // Nastav persistence aby user zůstal přihlášený
  try {
    await setPersistence(auth, browserLocalPersistence);
    console.log("Firebase persistence nastavena");
  } catch (error) {
    console.error("Chyba při nastavení persistence:", error);
  }

  // Timeout pro případ že Firebase auth trvá moc dlouho
  const authTimeout = setTimeout(() => {
    console.log("Firebase auth timeout - zobrazuji login");
    showCompanyLogin();
  }, 3000); // 3 sekundy

  onAuthStateChanged(auth, (user) => {
    clearTimeout(authTimeout); // Zruš timeout

    if (user) {
      console.log("Firebase autentizován:", user.email);
      // Firebase session – nastav refs a spusť sync
      dbRef = doc(
        db,
        "artifacts",
        appId,
        "public",
        "data",
        "kanban_boards",
        "shared",
      );
      userRef = doc(db, "artifacts", appId, "public",  "data", "users",   "profiles");
      pinRef  = doc(db, "artifacts", appId, "private", "auth", "pins",    "hashes");
      startSync();

      // Po úspěšné Firebase autentizaci - kontrola uloženého profilu
      hideCompanyLogin();
      hideSpinner();

      const hasSession = checkSession();
      if (!hasSession) {
        // Není uložený profil - zobraz výběr profilu
        const loginModal = document.getElementById("loginModal");
        if (loginModal) {
          loginModal.classList.remove("hidden");
          loginModal.style.display = "flex";
        }
        populateProfileSelector();
      }
      // Pokud hasSession == true, board už je zobrazen z DOMContentLoaded
    } else {
      console.log("Firebase není přihlášen - zobraz company login");
      // Není Firebase session – zobraz company login
      showCompanyLogin();
    }
  });
}

// ─── FIREMNÍ LOGIN (viditelný uživateli) ──────────────────────────────────────

function showCompanyLogin() {
  hideSpinner(); // Skryj loading spinner
  const overlay = document.getElementById("companyLoginOverlay");
  if (overlay) {
    overlay.classList.remove("hidden");
    overlay.style.display = "flex";
    setTimeout(() => document.getElementById("companyUsername")?.focus(), 100);
  }
}

function hideCompanyLogin() {
  const overlay = document.getElementById("companyLoginOverlay");
  if (overlay) {
    overlay.classList.add("hidden");
    overlay.style.display = "none";
  }
}

async function submitCompanyLogin() {
  const usernameEl = document.getElementById("companyUsername");
  const passwordEl = document.getElementById("companyPassword");
  const errorEl = document.getElementById("companyLoginError");
  const btnEl = document.getElementById("companyLoginBtn");

  const email = usernameEl?.value?.trim();
  const password = passwordEl?.value;

  console.log("Pokus o přihlášení s emailem:", email);

  if (!email || !password) {
    errorEl.textContent = "Zadejte email a heslo.";
    errorEl.classList.remove("hidden");
    return;
  }

  btnEl.disabled = true;
  btnEl.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Ověřování…';
  errorEl.classList.add("hidden");

  try {
    // Přihlášení přes Firebase email/password
    console.log("Volám signInWithEmailAndPassword...");
    const userCredential = await signInWithEmailAndPassword(
      auth,
      email,
      password,
    );
    console.log("Firebase přihlášení úspěšné:", userCredential.user.email);
    // onAuthStateChanged se postará o zbytek
  } catch (error) {
    console.error("Firebase auth error:", error.code, error.message);
    btnEl.disabled = false;
    btnEl.innerHTML = 'Přihlásit se <i class="fas fa-arrow-right ml-2"></i>';

    let errorMsg = "Nesprávný email nebo heslo.";

    switch (error.code) {
      case "auth/invalid-email":
        errorMsg = "Neplatný formát emailu.";
        break;
      case "auth/user-not-found":
        errorMsg = "Uživatel nenalezen. Zkontrolujte email.";
        break;
      case "auth/wrong-password":
        errorMsg = "Nesprávné heslo.";
        break;
      case "auth/too-many-requests":
        errorMsg = "Příliš mnoho pokusů. Zkuste to později.";
        break;
      case "auth/user-disabled":
        errorMsg = "Tento účet byl deaktivován.";
        break;
      case "auth/network-request-failed":
        errorMsg = "Chyba sítě. Zkontrolujte připojení k internetu.";
        break;
      default:
        errorMsg = `Chyba přihlášení: ${error.message}`;
    }

    errorEl.textContent = errorMsg;
    errorEl.classList.remove("hidden");
  }
}

// Company credentials functions removed - now using Firebase email/password auth

async function startSync() {
  if (_syncStarted) return;
  _syncStarted = true;

  const spinnerTimeout = setTimeout(() => hideSpinner(), 10000);

  try {
    const [uSnap, pSnap] = await Promise.all([getDoc(userRef), getDoc(pinRef)]);

    if (!uSnap.exists()) {
      // První spuštění – vytvoř výchozí profily
      const adminSalt = generateSalt();
      const staffSalt = generateSalt();
      USER_PROFILES = {
        admin: { name: "Vedoucí / Ředitel", permissions: "admin",   role: "admin" },
        staff: { name: "Zaměstnanec",        permissions: "passive", role: "staff" },
      };
      PIN_HASHES = {
        admin: { pin: await hashPin("1234", adminSalt), pinSalt: adminSalt },
        staff: { pin: await hashPin("0000", staffSalt), pinSalt: staffSalt },
      };
      await Promise.all([
        setDoc(userRef, { USER_PROFILES }),
        setDoc(pinRef,  { PIN_HASHES }),
      ]);
      localStorage.setItem(
        "user-profiles-" + appId,
        JSON.stringify(USER_PROFILES),
      );
    } else {
      USER_PROFILES = uSnap.data()?.USER_PROFILES || USER_PROFILES;
      PIN_HASHES    = pSnap.exists() ? (pSnap.data()?.PIN_HASHES || {}) : {};
      localStorage.setItem(
        "user-profiles-" + appId,
        JSON.stringify(USER_PROFILES),
      );
      await migratePinsIfNeeded(); // přesune zastaralé piny z USER_PROFILES → PIN_HASHES
      revalidateSession();
    }

    if (!document.getElementById("loginModal").classList.contains("hidden")) {
      populateProfileSelector();
    }

    unsubscribeUsers = onSnapshot(userRef, (d) => {
      USER_PROFILES = d.data()?.USER_PROFILES || USER_PROFILES;
      localStorage.setItem(
        "user-profiles-" + appId,
        JSON.stringify(USER_PROFILES),
      );
      if (!document.getElementById("loginModal").classList.contains("hidden")) {
        populateProfileSelector();
      }
    });

    const tSnap = await getDoc(dbRef);
    if (!tSnap.exists()) {
      await setDoc(dbRef, { tasks: {} });
    } else if (tSnap.data()?.archivedTasks) {
      const oldArchived = tSnap.data().archivedTasks || {};
      if (Object.keys(oldArchived).length > 0) {
        console.log(
          `Migrace ${Object.keys(oldArchived).length} archivovaných úkolů...`,
        );
        for (const [id, task] of Object.entries(oldArchived)) {
          await syncArchivedTask(id, task);
        }
        await setDoc(dbRef, { tasks: tSnap.data().tasks || {} });
      }
    }

    // Jednorázová migrace starých chunk dokumentů (bezpečné opakované volání)
    try {
      await migrateChunksToYears();
    } catch (e) {
      console.warn("Migrace chunků selhala:", e.message);
    }

    // Archiv – nejdřív z cache, pak refresh na pozadí
    archiveViewYear = new Date().getFullYear();
    const _cachedArchive = loadArchiveCache(archiveViewYear);
    if (_cachedArchive) {
      archivedTasks = _cachedArchive;
      updateCompletedCount();
      loadArchiveYear(archiveViewYear)
        .then((d) => { archivedTasks = d; updateCompletedCount(); })
        .catch(() => {});
    } else {
      try {
        archivedTasks = await loadArchiveYear(archiveViewYear);
      } catch (e) {
        console.warn("Archiv nelze načíst:", e.message);
        archivedTasks = {};
      }
    }

    showSpinner();
    onSnapshot(
      dbRef,
      (d) => {
        clearTimeout(spinnerTimeout);
        const newTasks = d.data()?.tasks || {};

        // Detekce Andonu aktivovaného na jiném zařízení
        if (!d.metadata.hasPendingWrites) {
          if (prevAndonState !== null) {
            for (const [id, task] of Object.entries(newTasks)) {
              if (task.hasProblem && !prevAndonState[id]) {
                if (!localAndonIds.has(id)) {
                  triggerAndonNotification(task.title);
                }
                localAndonIds.delete(id);
              }
            }
          }
          prevAndonState = Object.fromEntries(
            Object.entries(newTasks).map(([id, t]) => [id, !!t.hasProblem])
          );
        }

        tasks = newTasks;
        renderBoard();
        updateFilterAssigneeOptions();
        updateCompletedCount();
        hideSpinner();
        // Aktualizuj otevřený detail pokud se úkol změnil (např. jiný uživatel)
        if (
          activeDetailTaskId &&
          tasks[activeDetailTaskId] &&
          document.getElementById("detailModal").style.display !== "none"
        ) {
          openDetail(activeDetailTaskId);
        }
      },
      (error) => {
        clearTimeout(spinnerTimeout);
        console.error("Chyba při naslouchání změnám:", error);
        hideSpinner();
      },
    );
  } catch (error) {
    clearTimeout(spinnerTimeout);
    hideSpinner();
    console.error("Chyba při inicializaci Firebase:", error);
    showAlert(
      "Nepodařilo se připojit k databázi. Zkontrolujte nastavení Firebase.",
    );
  }
}

async function syncTasks() {
  if (!dbRef) return;
  try {
    await setDoc(dbRef, { tasks });
  } catch (error) {
    console.error("Chyba při ukládání dat:", error);
    showAlert(
      "Nepodařilo se uložit změny. Zkontrolujte připojení k internetu.",
    );
  }
}

// ─── FILTRY ───────────────────────────────────────────────────────────────────

/**
 * Naplní select filtru pracovníků unikátními hodnotami z úkolů.
 */
function updateFilterAssigneeOptions() {
  const sel = document.getElementById("filterAssignee");
  const current = sel.value;
  const assignees = [
    ...new Set(
      Object.values(tasks)
        .map((t) => t.assignee)
        .filter(Boolean),
    ),
  ].sort();

  sel.innerHTML = '<option value="">Všichni pracovníci</option>';
  assignees.forEach((a) => {
    const opt = document.createElement("option");
    opt.value = a;
    opt.textContent = a;
    if (a === current) opt.selected = true;
    sel.appendChild(opt);
  });
}

document.getElementById("filterAssignee").addEventListener("change", (e) => {
  activeFilters.assignee = e.target.value;
  updateClearBtn();
  renderBoard();
});

document.getElementById("filterPriority").addEventListener("change", (e) => {
  activeFilters.priority = e.target.value;
  updateClearBtn();
  renderBoard();
});

document.getElementById("clearFiltersBtn").onclick = () => {
  activeFilters = { assignee: "", priority: "", hideOthers: false };
  document.getElementById("filterAssignee").value = "";
  document.getElementById("filterPriority").value = "";
  const hideToggle = document.getElementById("hideOthersToggle");
  if (hideToggle) hideToggle.checked = false;
  updateClearBtn();
  renderBoard();
};

// Hide Others Toggle
document.getElementById("hideOthersToggle")?.addEventListener("change", (e) => {
  activeFilters.hideOthers = e.target.checked;
  renderBoard();
});

function updateClearBtn() {
  const active =
    activeFilters.assignee ||
    activeFilters.priority ||
    activeFilters.hideOthers;
  // Použít style.display aby nedocházelo ke konfliktu s admin-only třídami
  const clearBtn = document.getElementById("clearFiltersBtn");
  if (clearBtn) clearBtn.style.display = active ? "inline-flex" : "none";

  // Zvýrazni filtr tlačítko pokud aktivní
  const filterBtn = document.getElementById("mobileFilterBtn");
  if (filterBtn) {
    filterBtn.style.borderColor = active ? "#f59e0b" : "";
    filterBtn.style.color = active ? "#f59e0b" : "";
  }
}

// ─── MOBILNÍ FILTR (modal – platí pro mobil i desktop) ───────────────────────

document.getElementById("userNameBtn")?.addEventListener("click", (e) => {
  e.stopPropagation();
  document.getElementById("userPopup").classList.toggle("hidden");
});

document.addEventListener("click", (e) => {
  const wrap = document.getElementById("userNameWrap");
  if (wrap && !wrap.contains(e.target)) {
    document.getElementById("userPopup")?.classList.add("hidden");
  }
});

// ─── MOBILNÍ FILTR ────────────────────────────────────────────────────────────

document.getElementById("mobileFilterBtn")?.addEventListener("click", () => {
  // Sync roletky s aktuálním stavem filtrů
  document.getElementById("filterAssigneeSelect").value =
    activeFilters.assignee;
  updateMobilePriorityBtns(activeFilters.priority);
  // Sync hideOthers checkbox
  const hideToggle = document.getElementById("hideOthersToggle");
  if (hideToggle) hideToggle.checked = activeFilters.hideOthers;
  // Naplň pracovníky
  const mSel = document.getElementById("filterAssigneeSelect");
  const current = mSel.value;
  const assignees = [
    ...new Set(
      Object.values(tasks)
        .map((t) => t.assignee)
        .filter(Boolean),
    ),
  ].sort();
  mSel.innerHTML = '<option value="">Všichni pracovníci</option>';
  assignees.forEach((a) => {
    const opt = document.createElement("option");
    opt.value = a;
    opt.textContent = a;
    if (a === current) opt.selected = true;
    mSel.appendChild(opt);
  });
  mSel.value = activeFilters.assignee;
  document.getElementById("filterModal").style.display = "block";
});

document.getElementById("closeFilter")?.addEventListener("click", () => {
  document.getElementById("filterModal").style.display = "none";
});

// Tlačítka priority v mobile filtru
document.querySelectorAll(".mobile-filter-priority-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    updateMobilePriorityBtns(btn.dataset.priority);
  });
});

function updateMobilePriorityBtns(selected) {
  document.querySelectorAll(".mobile-filter-priority-btn").forEach((b) => {
    b.classList.toggle("opacity-40", b.dataset.priority !== selected);
    b.classList.toggle("scale-95", b.dataset.priority !== selected);
    if (b.dataset.priority === selected) {
      b.style.boxShadow = "0 0 0 2px rgba(255,255,255,0.3)";
    } else {
      b.style.boxShadow = "";
    }
  });
  // Uložíme do dočasné hodnoty na tlačítko (přečteme při Apply)
  document.getElementById("filterModal").dataset.tempPriority = selected;
}

document.getElementById("filterApplyBtn")?.addEventListener("click", () => {
  activeFilters.assignee = document.getElementById(
    "filterAssigneeSelect",
  ).value;
  activeFilters.priority =
    document.getElementById("filterModal").dataset.tempPriority ?? "";
  activeFilters.hideOthers =
    document.getElementById("hideOthersToggle")?.checked || false;
  // Sync desktop selectů
  document.getElementById("filterAssignee").value = activeFilters.assignee;
  document.getElementById("filterPriority").value = activeFilters.priority;
  updateClearBtn();
  renderBoard();
  document.getElementById("filterModal").style.display = "none";
});

document.getElementById("filterClearBtn")?.addEventListener("click", () => {
  activeFilters = { assignee: "", priority: "", hideOthers: false };
  document.getElementById("filterAssigneeSelect").value = "";
  document.getElementById("filterAssignee").value = "";
  document.getElementById("filterPriority").value = "";
  const hideToggle = document.getElementById("hideOthersToggle");
  if (hideToggle) hideToggle.checked = false;
  updateMobilePriorityBtns("");
  updateClearBtn();
  renderBoard();
  document.getElementById("filterModal").style.display = "none";
});

// Mobilní tlačítko Nový úkol
document
  .getElementById("mobileAddTaskBtn")
  ?.addEventListener("click", () => openEdit());

function taskMatchesFilters(t) {
  // Pokud je zapnutý "Skrýt ostatní" a je vybrán pracovník
  if (activeFilters.hideOthers && activeFilters.assignee) {
    // Zobraz POUZE úkoly tohoto pracovníka
    if (t.assignee !== activeFilters.assignee) return false;
  } else {
    // Normální filter mód (opacity 0.2)
    if (activeFilters.assignee && t.assignee !== activeFilters.assignee)
      return false;
  }

  if (activeFilters.priority && t.priority !== activeFilters.priority)
    return false;
  return true;
}

// ─── DEADLINE VIZUALIZACE ─────────────────────────────────────────────────────

/**
 * Vrátí CSS třídu a tooltip podle vzdálenosti od termínu.
 * @param {string} dueDate – ISO date string (YYYY-MM-DD)
 * @returns {{ cls: string, label: string }}
 */
function getDeadlineStatus(dueDate) {
  if (!dueDate) return { cls: "", label: "" };
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const due = new Date(dueDate);
  const diffDays = Math.round((due - today) / (1000 * 60 * 60 * 24));

  if (diffDays < 0)
    return {
      cls: "deadline-overdue",
      label: `Po termínu (${Math.abs(diffDays)} d)`,
    };
  if (diffDays <= 3)
    return { cls: "deadline-soon", label: `Zbývá ${diffDays} d` };
  return { cls: "deadline-ok", label: `Zbývá ${diffDays} d` };
}

// ─── BOARD RENDERING ──────────────────────────────────────────────────────────

function renderBoard() {
  const board = document.getElementById("kanban-board");
  const summary = document.getElementById("header-summary");
  if (!board || !summary) return;

  board.innerHTML = "";
  summary.innerHTML = "";

  const colBuckets = {};
  Object.keys(columns).forEach((id) => (colBuckets[id] = []));

  // Rozdělení do sloupců s respektováním uloženého pořadí
  Object.values(tasks).forEach((t) => {
    if (colBuckets[t.status]) colBuckets[t.status].push(t);
  });

  // Seřazení dle uloženého pole `order` (pokud existuje)
  Object.keys(colBuckets).forEach((colId) => {
    colBuckets[colId].sort((a, b) => (a.order ?? 0) - (b.order ?? 0));
  });

  // Shrnutí v headeru (desktop)
  Object.entries(columns).forEach(([id, col]) => {
    const count = colBuckets[id].length;
    summary.innerHTML += `
            <div class="summary-card" style="--card-color: ${col.color}">
                <div class="count">${count}</div>
                <div class="title">${col.title}</div>
                <button class="summary-card-add editor-only" ondblclick="openEdit(null, '${id}')" title="Nový úkol – ${col.title}"></button>
            </div>`;
  });

  // Update mobile tab bar counts
  Object.entries(columns).forEach(([id, col]) => {
    const tab = document.querySelector(`.tab-item[data-status="${id}"]`);
    if (tab) {
      tab.querySelector(".tab-count").textContent = colBuckets[id].length;
    }
  });

  // Kanban sloupce
  Object.entries(columns).forEach(([id]) => {
    const colEl = document.createElement("div");
    colEl.className = `kanban-column ${id === activeMobileColumn ? "active-mobile" : ""}`;
    colEl.dataset.status = id;
    colEl.innerHTML = `<div class="task-list" data-status="${id}"></div>`;

    const list = colEl.querySelector(".task-list");

    // Drag & Drop – přijímání
    list.addEventListener("dragover", (e) => {
      e.preventDefault();
      const dragging = document.querySelector(".dragging");
      if (!dragging) return;
      const afterEl = getDragAfterElement(list, e.clientY);
      if (afterEl) list.insertBefore(dragging, afterEl);
      else list.appendChild(dragging);
    });

    // Fallback: dragover na celý sloupec (prázdná plocha pod kartami)
    colEl.addEventListener("dragover", (e) => {
      e.preventDefault();
      const dragging = document.querySelector(".dragging");
      if (!dragging) return;
      // Pokud je target mimo task-list, přesuň na konec listu
      if (!list.contains(e.target)) {
        list.appendChild(dragging);
      }
    });

    // Renderování karet (s aplikací filtrů)
    colBuckets[id].forEach((t) => {
      const visible = taskMatchesFilters(t);

      // Pokud je "Skrýt ostatní" a karta není viditelná, přeskoč ji úplně
      if (activeFilters.hideOthers && !visible) {
        return; // Nepřidávej do DOMu
      }

      const dl = getDeadlineStatus(t.dueDate);
      const priorityLabels = {
        low: "Nízká",
        medium: "Střední",
        high: "Vysoká",
      };

      const tEl = document.createElement("div");
      tEl.className = `task-card ${t.hasProblem ? "problem-active" : ""} ${!visible ? "task-filtered" : ""}`;
      tEl.draggable = true; // Všichni mohou přesouvat karty
      tEl.dataset.id = t.id;
      tEl.innerHTML = `
                <div class="flex justify-between items-start mb-2">
                    <span class="font-bold text-gray-100 leading-snug pr-2 line-clamp-2 flex-grow">${esc(t.title)}</span>
                    <button class="andon-card-btn ${t.hasProblem ? "active" : ""}" title="${t.hasProblem ? "Zrušit hlášení problému" : "Nahlásit problém"}" style="flex-shrink: 0;">
                        <i class="fas fa-exclamation-triangle"></i>
                    </button>
                </div>
                ${t.description ? `<p class="text-xs text-gray-500 mb-2 line-clamp-1">${esc(t.description)}</p>` : ""}
                <div class="flex justify-between items-center text-xs mt-1">
                    <span class="priority-tag ${t.priority}">${priorityLabels[t.priority] || t.priority}</span>
                    <span class="text-gray-500 font-medium truncate ml-2">${esc(t.assignee)}</span>
                </div>
                ${
                  t.dueDate
                    ? `
                <div class="flex items-center gap-1 mt-2 text-xs deadline-badge ${dl.cls}">
                    <i class="fas fa-clock text-xs"></i>
                    <span>${formatDate(t.dueDate)}</span>
                    ${dl.label ? `<span class="ml-1 opacity-75">(${dl.label})</span>` : ""}
                </div>`
                    : ""
                }
                ${t.comments?.length ? `<div class="mt-2 text-xs text-gray-600"><i class="fas fa-comment mr-1"></i>${t.comments.length} poznámk${t.comments.length === 1 ? "a" : t.comments.length < 5 ? "y" : ""}</div>` : ""}
                ${t.hasProblem ? `<div class="mt-2 flex items-center gap-1 text-xs text-red-400 font-bold"><i class="fas fa-exclamation-triangle"></i><span>Aktivní problém</span></div>` : ""}
                
                <!-- Mobilní šipky pro přesouvání (zobrazeny pod 900px přes CSS) -->
                <div class="mobile-move-arrows">
                    <button class="mobile-arrow-btn mobile-arrow-left" title="Předchozí fáze">
                        <i class="fas fa-chevron-left"></i>
                    </button>
                    <button class="mobile-arrow-btn mobile-arrow-right" title="Další fáze">
                        <i class="fas fa-chevron-right"></i>
                    </button>
                </div>
            `;

      // Andon tlačítko na kartě
      tEl
        .querySelector(".andon-card-btn")
        .addEventListener("click", async (e) => {
          e.stopPropagation();
          const task = tasks[t.id];
          if (!task) return;
          task.hasProblem = !task.hasProblem;
          if (task.hasProblem) {
            localAndonIds.add(t.id);
            triggerAndonNotification(task.title, task.description);
          }
          addAuditEntry(
            t.id,
            task.hasProblem ? "Problém nahlášen" : "Problém vyřešen",
          );
          await syncTasks();
        });

      // Mobilní šipky pro přesouvání mezi sloupci
      const columnOrder = ["preparing", "in-progress", "review", "expedice"];
      const currentIndex = columnOrder.indexOf(t.status);

      const leftBtn = tEl.querySelector(".mobile-arrow-left");
      const rightBtn = tEl.querySelector(".mobile-arrow-right");

      // Disable šipky na krajích
      if (currentIndex <= 0) leftBtn.disabled = true;
      if (currentIndex >= columnOrder.length - 1) rightBtn.disabled = true;

      // Šipka doleva - předchozí fáze
      leftBtn?.addEventListener("click", async (e) => {
        e.stopPropagation();
        if (currentIndex <= 0) return;

        const prevStatus = columnOrder[currentIndex - 1];
        const fromStatus = tasks[t.id].status;
        tasks[t.id].status = prevStatus;
        addAuditEntry(t.id, `Stav změněn: ${columns[fromStatus]?.title || fromStatus} → ${columns[prevStatus].title}`);
        await syncTasks();
      });

      // Šipka doprava - další fáze
      rightBtn?.addEventListener("click", async (e) => {
        e.stopPropagation();
        if (currentIndex >= columnOrder.length - 1) return;

        const nextStatus = columnOrder[currentIndex + 1];
        const fromStatus = tasks[t.id].status;
        tasks[t.id].status = nextStatus;
        addAuditEntry(t.id, `Stav změněn: ${columns[fromStatus]?.title || fromStatus} → ${columns[nextStatus].title}`);
        await syncTasks();
      });

      // Klik – otevři detail
      tEl.onclick = () => openDetail(t.id);

      // Drag & Drop
      tEl.ondragstart = (e) => {
        tEl.classList.add("dragging");
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData("taskId", t.id);
      };

      tEl.ondragend = async () => {
        tEl.classList.remove("dragging");

        const newStatus = tEl.closest(".task-list")?.dataset.status;
        if (!newStatus) return;

        // Ulož nový stav (sloupec)
        const oldStatus = tasks[t.id].status;
        if (oldStatus !== newStatus) {
          tasks[t.id].status = newStatus;
          addAuditEntry(
            t.id,
            `Stav změněn: ${columns[oldStatus]?.title || oldStatus} → ${columns[newStatus]?.title || newStatus}`,
          );
        }

        // Ulož nové pořadí v rámci sloupce
        const siblings = [
          ...tEl.closest(".task-list").querySelectorAll(".task-card"),
        ];
        siblings.forEach((el, idx) => {
          const sid = el.dataset.id;
          if (tasks[sid]) tasks[sid].order = idx;
        });

        await syncTasks();
      };

      list.appendChild(tEl);
    });

    board.appendChild(colEl);
  });

  // Po renderu aplikuj mobilní zobrazení
  applyMobileView();

  // Nastav výchozí barvu mobile tab bar proužku
  const tabBar = document.querySelector(".mobile-tab-bar");
  const defaultColor = columns[activeMobileColumn]?.color || "#3b82f6";
  if (tabBar) {
    tabBar.style.setProperty("--active-tab-color", defaultColor);
  }
}

/**
 * Pomocná funkce pro D&D – najde element, za který má být vložena karta.
 */
function getDragAfterElement(container, y) {
  const draggable = [
    ...container.querySelectorAll(".task-card:not(.dragging)"),
  ];
  return draggable.reduce(
    (closest, child) => {
      const box = child.getBoundingClientRect();
      const offset = y - box.top - box.height / 2;
      if (offset < 0 && offset > closest.offset)
        return { offset, element: child };
      return closest;
    },
    { offset: Number.NEGATIVE_INFINITY },
  ).element;
}

// ─── AUDIT LOG ────────────────────────────────────────────────────────────────

/**
 * Přidá záznam do historie změn úkolu.
 */
function addAuditEntry(taskId, action) {
  if (!tasks[taskId]) return;
  if (!tasks[taskId].history) tasks[taskId].history = [];
  tasks[taskId].history.push({
    ts: new Date().toLocaleString("cs-CZ"),
    tsISO: new Date().toISOString(), // pro spolehlivé výpočty v statistikách
    user: currentUser?.name || "?",
    action,
  });
  // Limit: max 50 záznamů v historii (odstraň nejstarší)
  if (tasks[taskId].history.length > 50) {
    tasks[taskId].history = tasks[taskId].history.slice(-50);
  }
  tasks[taskId].lastUpdated =
    `${new Date().toLocaleString("cs-CZ")} (${currentUser?.name})`;
}

// ─── ANDON NOTIFIKACE ─────────────────────────────────────────────────────────

// Téma ntfy.sh – načteno z config.js (gitignorováno)
const NTFY_TOPIC = NTFY_TOPIC_IMPORT;

function triggerAndonNotification(taskTitle, taskDescription) {
  // Lokální browserová notifikace (nezávislá na ntfy)
  if ("Notification" in window) {
    if (Notification.permission === "granted") {
      new Notification("⚠️ RUML Industry – Andon aktivován", {
        body: `Problém nahlášen na úkolu: ${taskTitle}`,
        icon: "img/logo2.png",
      });
    } else if (Notification.permission !== "denied") {
      Notification.requestPermission().then((perm) => {
        if (perm === "granted") {
          new Notification("⚠️ RUML Industry – Andon aktivován", {
            body: `Problém nahlášen na úkolu: ${taskTitle}`,
            icon: "img/logo2.png",
          });
        }
      });
    }
  }

  // Push notifikace přes ntfy.sh – vždy, nezávisle na Notification API
  fetch("https://ntfy.sh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      topic:    NTFY_TOPIC,
      title:    `${taskTitle || "Andon aktivován"}`,
      message:  taskDescription || "Problém nahlášen v aplikaci RUML Industry",
      priority: 5,
      tags:     ["warning"],
    }),
  }).catch(() => {});
}

// ─── DETAIL MODAL ─────────────────────────────────────────────────────────────

function openDetail(id) {
  const t = tasks[id];
  if (!t) return;
  activeDetailTaskId = id;

  document.getElementById("detailTitle").innerText = t.title;
  document.getElementById("detailDesc").innerText = t.description || "—";
  document.getElementById("detailAssignee").innerText =
    t.assignee || "Nepřiřazeno";
  document.getElementById("detailDueDate").innerText = t.dueDate
    ? formatDate(t.dueDate)
    : "Neuvedeno";
  document.getElementById("detailStatus").innerText =
    columns[t.status]?.title || t.status;
  document.getElementById("detailLastUpdate").innerText = t.lastUpdated || "—";

  const p = document.getElementById("detailPriority");
  const priorityLabels = { low: "Nízká", medium: "Střední", high: "Vysoká" };
  p.innerText = priorityLabels[t.priority] || t.priority;
  p.className = `priority-tag ${t.priority}`;

  // Deadline barva v detailu
  const dl = getDeadlineStatus(t.dueDate);
  const dueDateEl = document.getElementById("detailDueDate");
  dueDateEl.className = `font-semibold ${dl.cls === "deadline-overdue" ? "text-red-400" : dl.cls === "deadline-soon" ? "text-yellow-400" : "text-white"}`;

  // Zobraz tlačítko "Dokončit" pro všechny aktivní úkoly
  document.getElementById("completeTaskSection").classList.remove("hidden");

  // Pro aktivní úkoly zobrazit edit a delete, skrýt restore
  document.getElementById("openEditFromDetail").style.display =
    canEditTasks() ? "inline" : "none";
  document.getElementById("deleteFromDetail").style.display =
    canEditTasks() ? "inline" : "none";
  document.getElementById("restoreFromArchive").classList.add("hidden");

  // Komentáře
  renderComments(t);

  // Audit log
  renderAuditLog(t);

  // Výchozí stav auditu – skrytý
  document.getElementById("auditLogContainer").classList.add("hidden");
  document.getElementById("auditChevron").style.transform = "";

  document.getElementById("detailModal").style.display = "block";
  document.getElementById("openEditFromDetail").onclick = () => {
    _editOpenedFromDetailId = id;
    document.getElementById("detailModal").style.display = "none";
    openEdit(id);
  };
  const deletePopup = document.getElementById("deleteConfirmPopup");

  document.getElementById("deleteFromDetail").onclick = (e) => {
    e.stopPropagation();
    deletePopup.classList.toggle("hidden");
  };
  document.getElementById("deleteConfirmNo").onclick = () => {
    deletePopup.classList.add("hidden");
  };
  document.getElementById("deleteConfirmYes").onclick = async () => {
    deletePopup.classList.add("hidden");
    delete tasks[id];
    await syncTasks();
    document.getElementById("detailModal").style.display = "none";
  };
}

function renderComments(t) {
  const container = document.getElementById("detailComments");
  container.innerHTML = "";
  (t.comments || []).forEach((c) => {
    const div = document.createElement("div");
    div.className = "comment-entry";
    div.innerHTML = `
            <div class="flex justify-between text-xs text-gray-500 mb-1">
                <span class="font-bold text-gray-400">${esc(c.user)}</span>
                <span>${esc(c.ts)}</span>
            </div>
            <p class="text-sm text-gray-300">${esc(c.text)}</p>
        `;
    container.appendChild(div);
  });
  if (!t.comments?.length) {
    container.innerHTML =
      '<p class="text-xs text-gray-600 italic">Zatím žádné poznámky.</p>';
  }
}

function renderAuditLog(t) {
  const container = document.getElementById("detailAuditLog");
  container.innerHTML = "";
  const history = [...(t.history || [])].reverse();
  if (!history.length) {
    container.innerHTML =
      '<p class="text-xs text-gray-600 italic">Žádné záznamy.</p>';
    return;
  }
  history.forEach((entry) => {
    const div = document.createElement("div");
    div.className = "audit-entry";
    div.innerHTML = `
            <span class="text-gray-500 text-xs">${esc(entry.ts)}</span>
            <span class="text-gray-400 text-xs font-medium ml-2">${esc(entry.user)}:</span>
            <span class="text-gray-300 text-xs ml-1">${esc(entry.action)}</span>
        `;
    container.appendChild(div);
  });
}

// Toggle audit logu
document.getElementById("toggleAuditLog").onclick = () => {
  const cont = document.getElementById("auditLogContainer");
  const chev = document.getElementById("auditChevron");
  const hidden = cont.classList.toggle("hidden");
  chev.style.transform = hidden ? "" : "rotate(180deg)";
};

// Přidání komentáře
document.getElementById("addCommentBtn").onclick = async () => {
  const input = document.getElementById("newCommentInput");
  const text = input.value.trim();
  if (!text || !activeDetailTaskId) return;

  const isArchived = !!archivedTasks[activeDetailTaskId];
  const task = tasks[activeDetailTaskId] || archivedTasks[activeDetailTaskId];
  if (!task) return;

  if (!task.comments) task.comments = [];
  task.comments.push({
    ts: new Date().toLocaleString("cs-CZ"),
    user: currentUser?.name || "?",
    text,
  });

  if (isArchived) {
    // addAuditEntry pracuje jen s tasks[] – pro archivované zapisujeme přímo
    if (!task.history) task.history = [];
    task.history.push({
      ts: new Date().toLocaleString("cs-CZ"),
      tsISO: new Date().toISOString(),
      user: currentUser?.name || "?",
      action: "Přidána poznámka",
    });
    if (task.history.length > 50) task.history = task.history.slice(-50);
    task.lastUpdated = `${new Date().toLocaleString("cs-CZ")} (${currentUser?.name})`;
    await updateArchivedTaskInChunk(activeDetailTaskId, task);
  } else {
    addAuditEntry(activeDetailTaskId, "Přidána poznámka");
    await syncTasks();
  }

  input.value = "";
  // Obnov detail bez zavření modálu
  renderComments(task);
  renderAuditLog(task);
};

document.getElementById("newCommentInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("addCommentBtn").click();
});

// ─── EDIT / CREATE MODAL ──────────────────────────────────────────────────────

let _editingArchivedId = null;
// Pokud bylo editační okno otevřeno z detailu, toto ID uchovává, kam se vrátit
let _editOpenedFromDetailId = null;

function openEdit(id = null, defaultStatus = null) {
  if (!canEditTasks()) return;
  const f = document.getElementById("taskForm");
  f.reset();
  _editingArchivedId = null;

  // Populate status dropdown
  document.getElementById("taskStatus").innerHTML = Object.entries(columns)
    .map(([k, v]) => `<option value="${k}">${v.title}</option>`)
    .join("");

  // Populate assignee dropdown from USER_PROFILES
  const assigneeSelect = document.getElementById("taskAssignee");
  assigneeSelect.innerHTML =
    '<option value="">-- Vyberte pracovníka --</option>';
  if (USER_PROFILES) {
    Object.values(USER_PROFILES).forEach((profile) => {
      const opt = document.createElement("option");
      opt.value = profile.name;
      opt.textContent = profile.name;
      assigneeSelect.appendChild(opt);
    });
  }

  const isArchived = id && !!archivedTasks[id];

  if (id) {
    const t = tasks[id] || archivedTasks[id];
    if (!t) return;

    document.getElementById("modalTitle").innerText = isArchived
      ? "Upravit dokončený úkol"
      : "Upravit úkol";
    document.getElementById("taskId").value = id;
    document.getElementById("taskTitle").value = t.title;
    document.getElementById("taskDesc").value = t.description || "";
    document.getElementById("taskAssignee").value = t.assignee || "";
    document.getElementById("taskDueDate").value = t.dueDate || "";
    document.getElementById("taskPriority").value = t.priority;
    document.getElementById("taskStatus").value = t.status;

    // Pro archivovaný úkol: skryj Delete, zobraz Vrátit
    document
      .getElementById("deleteTaskBtn")
      .classList.toggle("hidden", isArchived);
    document
      .getElementById("restoreFromEditBtn")
      .classList.toggle("hidden", !isArchived);

    if (isArchived) {
      _editingArchivedId = id;
    }
  } else {
    document.getElementById("modalTitle").innerText = "Nový úkol";
    document.getElementById("taskId").value = "";
    document.getElementById("deleteTaskBtn").classList.add("hidden");
    document.getElementById("restoreFromEditBtn").classList.add("hidden");
    if (defaultStatus) {
      document.getElementById("taskStatus").value = defaultStatus;
    }
  }
  document.getElementById("taskModal").style.display = "block";
}
window.openEdit = openEdit;

// Vrátit do aktivních z edit modálu
document
  .getElementById("restoreFromEditBtn")
  ?.addEventListener("click", async () => {
    if (!_editingArchivedId) return;
    await restoreTask(_editingArchivedId);
    document.getElementById("taskModal").style.display = "none";
  });

document.getElementById("taskForm").onsubmit = async (e) => {
  e.preventDefault();
  const submitBtn = e.target.querySelector("[type='submit']");
  if (submitBtn.disabled) return;
  submitBtn.disabled = true;
  const origLabel = submitBtn.innerHTML;
  submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin mr-1"></i>Ukládám…';

  try {
    const id = document.getElementById("taskId").value || `t-${Date.now()}`;
    const isNew = !tasks[id] && !archivedTasks[id];
    const wasArchived = !!archivedTasks[id];
    const oldStatus = tasks[id]?.status || archivedTasks[id]?.status;
    const newStatus = document.getElementById("taskStatus").value;

    const title = document.getElementById("taskTitle").value.trim();
    if (!title) {
      await showAlert("Název úkolu nesmí být prázdný.");
      return;
    }

    const taskData = {
      id,
      title,
      description: document.getElementById("taskDesc").value.trim(),
      assignee: document.getElementById("taskAssignee").value,
      dueDate: document.getElementById("taskDueDate").value,
      priority: document.getElementById("taskPriority").value,
      status: newStatus,
      hasProblem: tasks[id]?.hasProblem || archivedTasks[id]?.hasProblem || false,
      order: tasks[id]?.order || archivedTasks[id]?.order || Date.now(),
      comments: tasks[id]?.comments || archivedTasks[id]?.comments || [],
      history: tasks[id]?.history || archivedTasks[id]?.history || [],
      lastUpdated: `${new Date().toLocaleString("cs-CZ")} (${currentUser.name})`,
    };

    if (wasArchived) {
      // Editace archivovaného → zůstává v archivu (jen update dat)
      const updated = { ...archivedTasks[id], ...taskData };
      if (!updated.history) updated.history = [];
      updated.history.push({
        ts: new Date().toLocaleString("cs-CZ"),
        tsISO: new Date().toISOString(),
        user: currentUser?.name || "?",
        action: "Archivovaný úkol upraven",
      });
      if (updated.history.length > 50)
        updated.history = updated.history.slice(-50);
      archivedTasks[id] = updated;
      await updateArchivedTaskInChunk(id, updated);
    } else {
      tasks[id] = taskData;
      if (isNew) {
        addAuditEntry(id, "Úkol vytvořen");
      } else {
        if (oldStatus !== newStatus)
          addAuditEntry(
            id,
            `Stav změněn: ${columns[oldStatus]?.title} → ${columns[newStatus]?.title}`,
          );
        else addAuditEntry(id, "Úkol upraven");
      }
      await syncTasks();
    }

    document.getElementById("taskModal").style.display = "none";
    _editingArchivedId = null;
    _editOpenedFromDetailId = null; // po uložení se nevracíme do detailu
  } finally {
    submitBtn.innerHTML = origLabel;
    submitBtn.disabled = false;
  }
};

document.getElementById("deleteTaskBtn").onclick = async () => {
  const taskId = document.getElementById("taskId").value;
  _editOpenedFromDetailId = null; // úkol smazán, detail neexistuje
  delete tasks[taskId];
  await syncTasks();
  document.getElementById("taskModal").style.display = "none";
};

// deleteFromDetail handler je definován uvnitř openDetail()

// ─── DASHBOARD ────────────────────────────────────────────────────────────────

function updateDashboard() {
  // Filtruj jen platné úkoly (mají id a title)
  const list = Object.values(tasks).filter((t) => t && t.id && t.title);
  const overdue = list.filter((t) => {
    if (!t.dueDate || t.status === "expedice") return false;
    return new Date(t.dueDate) < new Date(new Date().setHours(0, 0, 0, 0));
  }).length;

  // Nové úkoly za posledních 24 hodin
  const now = Date.now();
  const oneDayAgo = now - 24 * 60 * 60 * 1000;
  const newLast24h = list.filter((t) => {
    if (!t.history || t.history.length === 0) return false;
    const created = new Date(t.history[0].ts).getTime();
    return created >= oneDayAgo;
  }).length;

  // Dokončeno dnes
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const completedToday = Object.values(archivedTasks).filter((t) => {
    if (!t.completedAt) return false;
    const completed = new Date(t.completedAt);
    completed.setHours(0, 0, 0, 0);
    return completed.getTime() === today.getTime();
  }).length;

  // Deadline do 7 dnů
  const sevenDaysFromNow = new Date();
  sevenDaysFromNow.setDate(sevenDaysFromNow.getDate() + 7);
  sevenDaysFromNow.setHours(23, 59, 59, 999);
  const upcomingDeadline = list.filter((t) => {
    if (!t.dueDate) return false;
    const deadline = new Date(t.dueDate);
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    return deadline >= today && deadline <= sevenDaysFromNow;
  }).length;

  document.getElementById("dashboardStats").innerHTML = `
        <div class="stat-card"><span class="stat-value text-blue-400">${list.length}</span><span class="stat-label">Aktivní celkem</span></div>
        <div class="stat-card"><span class="stat-value text-red-500">${list.filter((t) => t.hasProblem).length}</span><span class="stat-label">Aktivní problémy</span></div>
        <div class="stat-card"><span class="stat-value text-green-500">${Object.keys(archivedTasks).length}</span><span class="stat-label">Dokončené celkem</span></div>
        <div class="stat-card"><span class="stat-value text-orange-400">${overdue}</span><span class="stat-label">Po termínu</span></div>
        <div class="stat-card"><span class="stat-value text-cyan-400">${newLast24h}</span><span class="stat-label">Nové (24h)</span></div>
        <div class="stat-card"><span class="stat-value text-emerald-400">${completedToday}</span><span class="stat-label">Dokončeno dnes</span></div>
    `;
}

// Spolehlivé parsování timestamps – preferuje tsISO (ISO string), fallback na ts
function parseTs(entry) {
  if (entry?.tsISO) return new Date(entry.tsISO).getTime();
  const t = new Date(entry?.ts).getTime();
  return isNaN(t) ? null : t;
}

// Datum začátku sledování statistik – historická data před tímto datem se ignorují
const STATS_SINCE = new Date("2026-03-18T00:00:00").getTime();

// Opraví všechny archivované úkoly tak, aby žádná fáze nepřekročila maxHours.
// Volat z DevTools konzole: await capOutlierTasks()
window.capOutlierTasks = async function (maxHours = 70) {
  const MAX_MS = maxHours * 3_600_000;

  function isMoveEntry(action) {
    return action?.includes("Stav změněn:") || action?.includes("Přesunuto do:");
  }

  function setTs(entry, tsMs) {
    entry.tsISO = new Date(tsMs).toISOString();
    entry.ts    = new Date(tsMs).toLocaleString("cs-CZ");
  }

  let fixedCount = 0;

  for (const [taskId, task] of Object.entries(archivedTasks)) {
    if (!task.history?.length || !task.completedAt) continue;

    const moves = task.history.filter(
      (e) => isMoveEntry(e.action) && parseTs(e) >= STATS_SINCE
    );
    if (moves.length === 0) continue;

    const completedMs = new Date(task.completedAt).getTime();
    let changed = false;

    // 1) Mezilehlé intervaly: moves[i] → moves[i+1]
    for (let i = 0; i < moves.length - 1; i++) {
      const t1 = parseTs(moves[i]);
      const t2 = parseTs(moves[i + 1]);
      if (!t1 || !t2) continue;
      const diff = t2 - t1;
      if (diff > MAX_MS) {
        const prevTs = i > 0 ? parseTs(moves[i - 1]) : 0;
        const newT1 = Math.max(prevTs + 1, t2 - MAX_MS);
        setTs(moves[i], newT1);
        changed = true;
        console.log(`[CAP] "${task.title}" – interval ${i}: ${(diff / 3_600_000).toFixed(1)}h → ${((t2 - newT1) / 3_600_000).toFixed(1)}h`);
      }
    }

    // 2) Poslední přesun → completedAt
    const lastMove = moves[moves.length - 1];
    const t1last   = parseTs(lastMove);
    if (t1last && !isNaN(completedMs)) {
      const diff = completedMs - t1last;
      if (diff > MAX_MS) {
        const prevTs = moves.length > 1 ? parseTs(moves[moves.length - 2]) : 0;
        const newT1 = Math.max(prevTs + 1, completedMs - MAX_MS);
        setTs(lastMove, newT1);
        changed = true;
        console.log(`[CAP] "${task.title}" – last phase: ${(diff / 3_600_000).toFixed(1)}h → ${((completedMs - newT1) / 3_600_000).toFixed(1)}h`);
      }
    }

    if (changed) {
      await syncArchivedTask(taskId, task);
      fixedCount++;
    }
  }

  console.log(`\nHotovo. Opraveno ${fixedCount} zakázek.`);
  updateStats();
};

function updateStats() {
  const activeTasks = Object.values(tasks);
  const archived = Object.values(archivedTasks);
  const allTasks = [...activeTasks, ...archived];

  // Základní počty (bez omezení datem – vždy celkový přehled)
  const totalCreated = allTasks.length;
  const totalCompleted = archived.length;
  const totalActive = activeTasks.length;

  const columnNames = {
    preparing: "Informace",
    "in-progress": "Výroba",
    review: "Doprava",
    expedice: "Expedice",
  };

  // Mapování názvů → klíče; zahrnuje i staré názvy pro zpětnou kompatibilitu historických dat
  const statusNameToKey = {
    Informace: "preparing",
    Výroba: "in-progress",
    Doprava: "review",
    Expedice: "expedice",
    // Staré názvy sloupců (historická data před rebrandingem)
    Příprava: "preparing",
    "V procesu": "in-progress",
    Kontrola: "review",
  };

  // Helper: extrahuje cílový sloupec z audit záznamu (oba formáty)
  function getMoveDestination(action) {
    // Formát: "Stav změněn: X → Y"
    let m = action.match(/Stav změněn:.*→\s*(.+)/);
    if (m) return m[1].trim();
    // Starý formát: "Přesunuto do: Y"
    m = action.match(/Přesunuto do:\s*(.+)/);
    if (m) return m[1].trim();
    return null;
  }


  // Helper: je záznam přesunem?
  function isMoveEntry(action) {
    return action?.includes("Stav změněn:") || action?.includes("Přesunuto do:");
  }

  // Vrátí seřazené pole timestampů obnovení úkolu z archivu
  function getRestorationTimestamps(task) {
    if (!task.history?.length) return [];
    return task.history
      .filter((e) => e.action?.includes("Úkol obnoven z archivu"))
      .map((e) => parseTs(e))
      .filter(Boolean)
      .sort((a, b) => a - b);
  }

  // Pokud interval [t1, t2] přeskakuje přes obnovení, posuň t1 na poslední obnovení v tomto intervalu
  function clipStart(t1, t2, restorationTs) {
    let result = t1;
    for (const tr of restorationTs) {
      if (tr > t1 && tr <= t2 && tr > result) result = tr;
    }
    return result;
  }

  // Vrátí timestamp PRVNÍHO dokončení — první výskyt "Úkol dokončen a archivován" v history.
  // Fallback na completedAt pro úkoly bez tohoto záznamu (edge case: history ořezán na 50 položek).
  function getFirstCompletionTs(task) {
    if (task.history?.length) {
      for (const e of task.history) {
        if (e.action?.includes("Úkol dokončen a archivován")) {
          const t = parseTs(e);
          if (t) return t;
        }
      }
    }
    return task.completedAt ? new Date(task.completedAt).getTime() : null;
  }

  // Průměrná celková doba realizace (archived, Varianta B: vytvořen I dokončen od STATS_SINCE)
  let totalBoardTime = 0;
  let boardTimeCount = 0;

  archived.forEach((task) => {
    if (!task.history?.length) return;
    const created = parseTs(task.history[0]);
    const completed = getFirstCompletionTs(task);
    if (created && completed && created >= STATS_SINCE && completed >= STATS_SINCE && completed - created > 0) {
      totalBoardTime += completed - created;
      boardTimeCount++;
    }
  });

  const avgBoardHours =
    boardTimeCount > 0
      ? Math.round(totalBoardTime / boardTimeCount / (1000 * 60 * 60))
      : 0;

  // ── Průměrné doby v jednotlivých sloupcích ──────────────────────────────
  // Počítá se pouze první výrobní cyklus (vytvoření → první dokončení).
  // Sdílený jmenovatel zajišťuje: součet průměrů fází = celková průměrná doba realizace.
  const columnTimes = {
    preparing:     { total: 0, count: 0, passCount: 0 },
    "in-progress": { total: 0, count: 0, passCount: 0 },
    review:        { total: 0, count: 0, passCount: 0 },
    expedice:      { total: 0, count: 0, passCount: 0 },
  };

  archived.forEach((task) => {
    if (!task.history?.length) return;
    const createdTs = parseTs(task.history[0]);
    const firstCompletedTs = getFirstCompletionTs(task);
    if (!createdTs || !firstCompletedTs || createdTs < STATS_SINCE || firstCompletedTs < STATS_SINCE) return;
    if (firstCompletedTs <= createdTs) return;

    const MAX_VALID_MS = Date.now() - STATS_SINCE + 24 * 60 * 60 * 1000;

    // Přesuny v okně [STATS_SINCE, firstCompletedTs] — post-restaurační přesuny tím vypadnou
    const moves = task.history.filter((e) => {
      if (!isMoveEntry(e.action)) return false;
      const t = parseTs(e);
      return t !== null && t >= STATS_SINCE && t <= firstCompletedTs;
    });

    const taskColMs = {};

    // Úkol nikdy neopustil Informace — veškerý čas připadá na preparing
    if (moves.length === 0) {
      const diff = firstCompletedTs - createdTs;
      if (diff > 0 && diff <= MAX_VALID_MS)
        taskColMs["preparing"] = diff;
    }

    // Mezilehlé intervaly
    for (let i = 0; i < moves.length - 1; i++) {
      const dest = getMoveDestination(moves[i].action);
      if (!dest) continue;
      const col = statusNameToKey[dest];
      if (!col || !columnTimes[col]) continue;
      const t1 = parseTs(moves[i]);
      const t2 = parseTs(moves[i + 1]);
      if (!t1 || !t2 || t1 < STATS_SINCE) continue;
      const diff = t2 - t1;
      if (diff > 0 && diff <= MAX_VALID_MS)
        taskColMs[col] = (taskColMs[col] || 0) + diff;
    }

    // Poslední přesun → firstCompletedTs
    if (moves.length > 0) {
      const lastMove = moves[moves.length - 1];
      const dest = getMoveDestination(lastMove.action);
      if (dest) {
        const col = statusNameToKey[dest];
        if (col && columnTimes[col]) {
          const t1 = parseTs(lastMove);
          if (t1 && t1 >= STATS_SINCE) {
            const diff = firstCompletedTs - t1;
            if (diff > 0 && diff <= MAX_VALID_MS)
              taskColMs[col] = (taskColMs[col] || 0) + diff;
          }
        }
      }
    }

    // DEBUG: sum vs board ověření matematické identity
    if (Object.keys(taskColMs).length > 0) {
      const debugNames = { preparing: "information", "in-progress": "manufacturing", review: "transport", expedice: "expedition" };
      const label = task.title || task.id || "(bez názvu)";
      const hoursPerCol = Object.fromEntries(
        Object.entries(taskColMs).map(([col, ms]) => [debugNames[col] || col, +(ms / 3600000).toFixed(1)])
      );
      const sumH = +(Object.values(taskColMs).reduce((a, b) => a + b, 0) / 3600000).toFixed(1);
      const boardH = +((firstCompletedTs - createdTs) / 3600000).toFixed(1);
      console.log("[STATS]", label, hoursPerCol, `sum=${sumH}h board=${boardH}h`);
    }

    Object.entries(taskColMs).forEach(([col, ms]) => {
      columnTimes[col].total += ms;
      columnTimes[col].passCount++;
      columnTimes[col].count++;
    });
  });

  // Sloupec s největším průměrným časem
  let maxColumn = null;
  let maxAvgMs = 0;
  Object.entries(columnTimes).forEach(([col, data]) => {
    if (data.count > 0) {
      const avg = data.total / data.count;
      if (avg > maxAvgMs) {
        maxAvgMs = avg;
        maxColumn = col;
      }
    }
  });

  // Týdenní propustnost — průměr dokončených úkolů za týden od STATS_SINCE
  const weeksElapsed = (Date.now() - STATS_SINCE) / (7 * 24 * 60 * 60 * 1000);
  const weeklyThroughput = weeksElapsed > 0 ? (totalCompleted / weeksElapsed).toFixed(1) : "—";

  // Průměrné stáří aktivních úkolů
  const activeAges = activeTasks
    .map((t) => (t.history?.length ? parseTs(t.history[0]) : null))
    .filter(Boolean)
    .map((ts) => Date.now() - ts);
  const avgActiveAgeHours = activeAges.length > 0
    ? Math.round(activeAges.reduce((a, b) => a + b, 0) / activeAges.length / (1000 * 60 * 60))
    : null;

  // ── Top 3 nejdéle čekající aktivní úkoly ──────────────────────────────
  const waitingTasks = activeTasks
    .map((task) => {
      const createdTs = task.history?.length ? parseTs(task.history[0]) : null;
      return { task, createdTs };
    })
    .filter(({ createdTs }) => createdTs !== null)
    .sort((a, b) => a.createdTs - b.createdTs)
    .slice(0, 3);

  // ── Týdenní srovnání (pondělí–neděle) ───────────────────────────────────
  function getMondayOf(ts) {
    const d = new Date(ts);
    const day = d.getDay(); // 0=Ne, 1=Po, ...
    const diff = day === 0 ? -6 : 1 - day;
    d.setDate(d.getDate() + diff);
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }

  const now = Date.now();
  const thisWeekStart = getMondayOf(now);
  const lastWeekStart = thisWeekStart - 7 * 24 * 60 * 60 * 1000;

  const thisWeekDone = archived.filter((t) => {
    const c = t.completedAt ? new Date(t.completedAt).getTime() : null;
    return c && c >= thisWeekStart;
  }).length;

  const lastWeekDone = archived.filter((t) => {
    const c = t.completedAt ? new Date(t.completedAt).getTime() : null;
    return c && c >= lastWeekStart && c < thisWeekStart;
  }).length;

  function weekLabel(mondayTs) {
    const mon = new Date(mondayTs);
    const sun = new Date(mondayTs + 6 * 24 * 60 * 60 * 1000);
    const fmt = (d) => `${d.getDate()}.${d.getMonth() + 1}.`;
    return `${fmt(mon)} – ${fmt(sun)}`;
  }

  const weekDelta = thisWeekDone - lastWeekDone;

  const statsFromStr = new Date(STATS_SINCE).toLocaleDateString("cs-CZ");

  // Barvy sloupců (odpovídají kanban barvám)
  const colColors = {
    preparing:    { hex: "#f59e0b", cls: "text-yellow-400",  bg: "background:#f59e0b" },
    "in-progress":{ hex: "#3b82f6", cls: "text-blue-400",    bg: "background:#3b82f6" },
    review:       { hex: "#ef4444", cls: "text-red-400",     bg: "background:#ef4444" },
    expedice:     { hex: "#10b981", cls: "text-emerald-400", bg: "background:#10b981" },
  };

  // Max průměrný čas pro normalizaci progress barů
  const maxAvgForBar = Math.max(
    ...Object.values(columnTimes).map((d) =>
      d.count > 0 ? d.total / d.count : 0,
    ),
    1,
  );

  // Míra dokončení (progress bar)
  const completionPct = totalCreated > 0
    ? Math.round((totalCompleted / totalCreated) * 100)
    : 0;

  // ── Render ──────────────────────────────────────────────────────────────
  document.getElementById("statsContent").innerHTML = `
    <div class="grid grid-cols-1 md:grid-cols-2 gap-5">

      <!-- ① Přehled úkolů -->
      <div class="bg-gray-800 rounded-xl p-5 border border-gray-700">
        <h3 class="text-sm font-semibold text-blue-400 mb-4 flex items-center gap-2 uppercase tracking-wider">
          <i class="fas fa-tasks"></i> Přehled úkolů
        </h3>
        <div class="space-y-3 text-sm">
          <div class="flex justify-between items-center">
            <span class="text-gray-400">Celkem vytvořeno</span>
            <span class="text-white font-bold text-base">${totalCreated}</span>
          </div>
          <div class="flex justify-between items-center">
            <span class="text-gray-400">Aktuálně ve výrobě</span>
            <span class="bg-blue-900 text-blue-300 font-bold px-2 py-0.5 rounded-full text-xs">${totalActive}</span>
          </div>
          <div class="flex justify-between items-center">
            <span class="text-gray-400">Dokončeno</span>
            <span class="bg-emerald-900 text-emerald-300 font-bold px-2 py-0.5 rounded-full text-xs">${totalCompleted}</span>
          </div>
          <div class="flex justify-between items-center">
            <span class="text-gray-400">Týdenní propustnost</span>
            <span class="text-white font-bold">${weeklyThroughput} úkolů / týden</span>
          </div>
        </div>
      </div>

      <!-- ② Časová analýza -->
      <div class="bg-gray-800 rounded-xl p-5 border border-gray-700">
        <h3 class="text-sm font-semibold text-purple-400 mb-4 flex items-center gap-2 uppercase tracking-wider">
          <i class="fas fa-clock"></i> Časová analýza
        </h3>
        <div class="space-y-3 text-sm">
          <div class="flex justify-between items-center">
            <span class="text-gray-400">Ø doba realizace úkolu</span>
            <span class="text-white font-bold text-base">${avgBoardHours > 0 ? avgBoardHours + " h" : "—"}</span>
          </div>
          <div class="flex justify-between items-center">
            <span class="text-gray-400">Průměrné stáří aktivních úkolů</span>
            <span class="text-white font-bold">${avgActiveAgeHours !== null ? avgActiveAgeHours + " h" : "—"}</span>
          </div>
        </div>
      </div>

      <!-- ③ Metriky fází -->
      <div class="bg-gray-800 rounded-xl p-5 border border-gray-700">
        <h3 class="text-sm font-semibold text-emerald-400 mb-4 flex items-center gap-2 uppercase tracking-wider">
          <i class="fas fa-stream"></i> Čas úkolů ve fázích
        </h3>
        <div class="space-y-3">
          ${Object.entries(columnTimes).map(([col, data]) => {
            const cc = colColors[col];
            if (data.count === 0) {
              return `
              <div>
                <div class="flex justify-between items-center text-sm mb-1">
                  <span class="${cc.cls} font-semibold">${columnNames[col]}</span>
                  <span class="text-gray-600 text-xs">žádná data</span>
                </div>
                <div class="h-1.5 bg-gray-700 rounded-full"></div>
              </div>`;
            }
            const avgMs = data.total / data.count;
            const avgH = (avgMs / (1000 * 60 * 60)).toFixed(1);
            const totalH = (data.total / (1000 * 60 * 60)).toFixed(1);
            const pct = Math.round((avgMs / maxAvgForBar) * 100);
            const ukoly = data.passCount === 1 ? "úkol prošel" : data.passCount < 5 ? "úkoly prošly" : "úkolů prošlo";
            return `
              <div>
                <div class="flex justify-between items-center text-sm mb-1">
                  <span class="${cc.cls} font-semibold">${columnNames[col]}</span>
                  <span class="text-white font-bold">&#8960; ${avgH} h</span>
                </div>
                <div class="h-1.5 bg-gray-700 rounded-full overflow-hidden mb-1">
                  <div class="h-full rounded-full" style="${cc.bg};width:${pct}%"></div>
                </div>
                <div class="flex justify-between text-xs text-gray-500">
                  <span>${data.passCount} ${ukoly}</span>
                  <span>celkem ${totalH} h</span>
                </div>
              </div>`;
          }).join("")}
        </div>
      </div>

      <!-- ④ Přehled výkonu -->
      <div class="bg-gray-800 rounded-xl p-5 border border-gray-700">
        <h3 class="text-sm font-semibold text-orange-400 mb-4 flex items-center gap-2 uppercase tracking-wider">
          <i class="fas fa-chart-bar"></i> Přehled výkonu
        </h3>

        <!-- Nejdéle čekající úkoly -->
        <p class="text-xs text-gray-500 uppercase tracking-wider mb-2">Nejdéle čekající úkoly</p>
        <div class="space-y-2 mb-4">
          ${waitingTasks.length === 0
            ? `<p class="text-gray-600 italic text-sm">Žádné aktivní zakázky</p>`
            : waitingTasks.map(({ task, createdTs }) => {
                const hoursWaiting = (Date.now() - createdTs) / (1000 * 60 * 60);
                const label = hoursWaiting >= 48
                  ? `${Math.round(hoursWaiting / 24)} dní`
                  : `${Math.round(hoursWaiting)} h`;
                const urgColor = hoursWaiting >= 72 ? "text-red-400"
                               : hoursWaiting >= 36 ? "text-yellow-400"
                               : "text-emerald-400";
                const cc = colColors[task.status] || { cls: "text-gray-400" };
                return `
                <div class="flex items-center gap-2 text-sm">
                  <span class="w-1.5 h-1.5 rounded-full flex-shrink-0" style="${(colColors[task.status]||{}).bg||"background:#6b7280"}"></span>
                  <span class="text-gray-300 truncate flex-1 min-w-0" title="${esc(task.title)}">${esc(task.title)}</span>
                  <span class="${cc.cls} text-xs flex-shrink-0">${columnNames[task.status] || task.status}</span>
                  <span class="${urgColor} font-bold flex-shrink-0">${label}</span>
                </div>`;
              }).join("")}
        </div>

        <!-- Týdenní srovnání -->
        <p class="text-xs text-gray-500 uppercase tracking-wider mb-2">Dokončené zakázky – srovnání týdnů</p>
        <div class="space-y-2">
          <div class="flex justify-between items-center text-sm">
            <span class="text-gray-500">${weekLabel(lastWeekStart)}</span>
            <span class="text-gray-400 font-bold">${lastWeekDone}</span>
          </div>
          <div class="flex justify-between items-center text-sm">
            <span class="text-gray-300 font-medium">${weekLabel(thisWeekStart)}</span>
            <div class="flex items-center gap-2">
              <span class="text-white font-bold text-base">${thisWeekDone}</span>
              ${weekDelta !== 0 ? `
              <span class="text-xs font-bold px-1.5 py-0.5 rounded ${weekDelta > 0 ? "bg-emerald-900 text-emerald-300" : "bg-red-900 text-red-300"}">
                ${weekDelta > 0 ? "▲" : "▼"} ${Math.abs(weekDelta)}
              </span>` : `<span class="text-xs text-gray-500">=</span>`}
            </div>
          </div>
        </div>
      </div>

    </div>

    <div class="mt-5 p-3 bg-gray-800 rounded-lg border border-gray-700 flex items-start gap-3">
      <i class="fas fa-info-circle text-blue-400 mt-0.5 flex-shrink-0"></i>
      <p class="text-xs text-gray-500">
        Časové metriky jsou sledovány od <strong class="text-gray-400">${statsFromStr}</strong>.
        Zahrnují pouze úkoly vytvořené a dokončené po tomto datu.
        Počítá se první výrobní cyklus (vytvoření → první dokončení). Fázové průměry zahrnují pouze úkoly, které danou fází skutečně prošly.
      </p>
    </div>
  `;
}

// Toggle funkce pro statistiky
window.toggleStatDetails = (section) => {
  const details = document.getElementById(`${section}-details`);
  const icon = document.getElementById(`${section}-icon`);
  const label = document.getElementById(`${section}-label`);

  if (details.classList.contains("hidden")) {
    details.classList.remove("hidden");
    icon.classList.remove("fa-chevron-down");
    icon.classList.add("fa-chevron-up");
    label.textContent = "Skrýt";
  } else {
    details.classList.add("hidden");
    icon.classList.remove("fa-chevron-up");
    icon.classList.add("fa-chevron-down");
    label.textContent =
      section === "basic"
        ? "Zobrazit vše"
        : section === "time"
          ? "Zobrazit vše"
          : "Zobrazit všechny fáze";
  }
};

window.changePin = async (role) => {
  if (!USER_PROFILES) return;
  if (role === currentUser?.role) {
    await showAlert(
      "Pro změnu vlastního PINu se odhlaste a přihlaste znovu s novým PINem nastaveným jiným adminem.",
    );
    return;
  }
  const p = await showPinPrompt(
    `Nový 4-místný PIN pro ${USER_PROFILES[role].name}:`,
  );
  if (!p) return;
  const newSalt = generateSalt();
  PIN_HASHES[role] = { pin: await hashPin(p, newSalt), pinSalt: newSalt };
  try {
    if (pinRef) await setDoc(pinRef, { PIN_HASHES });
    updateDashboard();
    await showAlert("PIN byl úspěšně změněn.");
  } catch (error) {
    console.error("Chyba při změně PINu:", error);
    await showAlert("Nepodařilo se uložit změnu PINu.");
  }
};

// Nouzový reset – vymaže všechny hashe a nastaví PIN 1234 pro každého
document
  .getElementById("emergencyResetPins")
  ?.addEventListener("click", async () => {
    const confirmed = await showConfirm(
      "Opravdu resetovat VŠECHNY PINy na výchozí hodnotu 1234?\nPoužijte pouze pokud se nikdo nemůže přihlásit.",
    );
    if (!confirmed || !USER_PROFILES) return;
    for (const role of Object.keys(USER_PROFILES)) {
      const salt = generateSalt();
      PIN_HASHES[role] = { pin: await hashPin("1234", salt), pinSalt: salt };
    }
    try {
      if (pinRef) await setDoc(pinRef, { PIN_HASHES });
      updateDashboard();
      await showAlert(
        "Všechny PINy byly resetovány na 1234. Ihned je změňte v sekci Změnit PIN.",
      );
    } catch (e) {
      await showAlert("Chyba při resetování PINů: " + e.message);
    }
  });

// ─── CSV EXPORT ───────────────────────────────────────────────────────────────

document.getElementById("exportCsvBtn").onclick = () => {
  const headers = [
    "ID",
    "Název",
    "Popis",
    "Přiřazeno",
    "Termín",
    "Priorita",
    "Stav",
    "Problém",
    "Poslední změna",
  ];
  const priorityLabels = { low: "Nízká", medium: "Střední", high: "Vysoká" };
  const rows = Object.values(tasks).map((t) => [
    t.id,
    `"${(t.title || "").replace(/"/g, '""')}"`,
    `"${(t.description || "").replace(/"/g, '""').replace(/\n/g, " ")}"`,
    `"${(t.assignee || "").replace(/"/g, '""')}"`,
    t.dueDate || "",
    priorityLabels[t.priority] || t.priority,
    columns[t.status]?.title || t.status,
    t.hasProblem ? "Ano" : "Ne",
    `"${(t.lastUpdated || "").replace(/"/g, '""')}"`,
  ]);

  const csv = [headers.join(";"), ...rows.map((r) => r.join(";"))].join("\n");
  const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `ruml-ukoly-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
};

// ─── UTILITY ──────────────────────────────────────────────────────────────────

function formatDate(iso) {
  if (!iso) return "";
  const [y, m, d] = iso.split("-");
  return `${d}.${m}.${y}`;
}

// ─── EVENTY ───────────────────────────────────────────────────────────────────

document.getElementById("toggleDashboard").onclick = () => {
  updateDashboard();
  document.getElementById("dashboardOverlay").style.display = "block";
};

document.getElementById("closeDashboard").onclick = () =>
  (document.getElementById("dashboardOverlay").style.display = "none");

document.getElementById("toggleStats").onclick = () => {
  updateStats();
  document.getElementById("statsOverlay").style.display = "block";
};

document.getElementById("closeStats").onclick = () =>
  (document.getElementById("statsOverlay").style.display = "none");

// Company credentials management removed - use Firebase Console to change email/password

document.getElementById("global-add-task-btn").onclick = () => openEdit();

function closeTaskModal() {
  document.getElementById("taskModal").style.display = "none";
  if (_editOpenedFromDetailId) {
    const returnId = _editOpenedFromDetailId;
    _editOpenedFromDetailId = null;
    openDetail(returnId);
  }
}
document.querySelector(".close-btn").onclick = closeTaskModal;
document.getElementById("cancelModalBtn").onclick = closeTaskModal;
document.querySelector(".close-detail").onclick = () => {
  document.getElementById("deleteConfirmPopup")?.classList.add("hidden");
  document.getElementById("detailModal").style.display = "none";
};

// Globální click handler – používáme addEventListener, ne window.onclick
// (window.onclick by přepsal jakýkoliv budoucí handler)
document.addEventListener("click", (e) => {
  // Zavři delete popup pokud se kliklo mimo něj
  const deletePopup = document.getElementById("deleteConfirmPopup");
  const deleteWrap = document.getElementById("deleteFromDetailWrap");
  if (
    deletePopup &&
    !deletePopup.classList.contains("hidden") &&
    !deleteWrap?.contains(e.target)
  ) {
    deletePopup.classList.add("hidden");
  }
  // loginModal je fullscreen overlay – nelze zavřít kliknutím mimo
  if (e.target.classList.contains("modal") && e.target.id !== "loginModal") {
    e.target.style.display = "none";
  }
});

// ─── MOBILE TAB BAR ───────────────────────────────────────────────────────────

/**
 * Aplikuje mobilní zobrazení – zobrazí pouze aktivní sloupec.
 * Volá se jak po renderu boardu, tak po kliknutí na tab.
 */
function applyMobileView() {
  const isMobile = window.innerWidth < 900;
  document.querySelectorAll(".kanban-column").forEach((col) => {
    if (isMobile) {
      const isActive = col.dataset.status === activeMobileColumn;
      col.style.display = isActive ? "flex" : "none";
      col.style.minWidth = "100%";
      col.style.flex = "";
    } else {
      // Desktop – vše zobrazit normálně (CSS se postará o flex)
      col.style.display = "";
      col.style.minWidth = "";
      col.style.flex = "";
    }
  });
}

document.querySelectorAll(".tab-item").forEach((tab) => {
  tab.onclick = () => {
    const status = tab.dataset.status;
    activeMobileColumn = status;

    // Nastav barvu proužku podle aktivní fáze
    const tabBar = document.querySelector(".mobile-tab-bar");
    const color = columns[status]?.color || "#3b82f6";
    if (tabBar) {
      tabBar.style.setProperty("--active-tab-color", color);
    }

    // Aktivní tab
    document
      .querySelectorAll(".tab-item")
      .forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");

    // Zobraz správný sloupec
    applyMobileView();
  };
});

// Přepočítej při změně orientace / resize
window.addEventListener("resize", applyMobileView);

// ─── COMPLETE TASK (EXPEDICE → ARCHIV) ───────────────────────────────────────

/**
 * Přesune úkol do archivu (dokončené)
 */
async function completeTask(taskId) {
  if (!tasks[taskId]) return;

  const backup = { ...tasks[taskId] };
  try {
    const task = tasks[taskId];
    task.completedAt = new Date().toISOString();
    task.completedBy = currentUser?.name || "?";
    // Přidej audit záznam PŘED přesunem (addAuditEntry pracuje s tasks[])
    addAuditEntry(taskId, "Úkol dokončen a archivován");
    const archived = { ...tasks[taskId] };
    delete tasks[taskId];

    // Ulož aktivní úkoly (bez archivovaného)
    await syncTasks();

    // Ulož archivovaný úkol do chunku
    archivedTasks[taskId] = archived;
    await syncArchivedTask(taskId, archived);

    updateCompletedCount();
  } catch (e) {
    // Rollback
    tasks[taskId] = backup;
    delete archivedTasks[taskId];
    await showAlert("Nepodařilo se uložit. Zkontrolujte připojení.");
  }
}

function updateCompletedCount() {
  const count = Object.keys(archivedTasks).length;
  const badge = document.getElementById("completedCount");
  if (badge) badge.textContent = count;
}

// Complete button v detail modalu
document
  .getElementById("completeTaskBtn")
  ?.addEventListener("click", async () => {
    if (!activeDetailTaskId || !tasks[activeDetailTaskId]) return;

    await completeTask(activeDetailTaskId);
    document.getElementById("detailModal").style.display = "none";
  });

function _fillYearSelect(years, currentYear) {
  const yearSelect = document.getElementById("archiveYearSelect");
  yearSelect.innerHTML = "";
  years.forEach((year) => {
    const opt = document.createElement("option");
    opt.value = year;
    opt.textContent = year;
    opt.selected = year === currentYear;
    yearSelect.appendChild(opt);
  });
}

document
  .getElementById("showCompletedBtn")
  ?.addEventListener("click", async () => {
    const spinner = document.getElementById("completedSpinner");
    const list = document.getElementById("completedTasksList");
    const currentYear = new Date().getFullYear();

    document.getElementById("completedModal").style.display = "block";

    const cachedYears = loadYearsCache();
    const cachedTasks = loadArchiveCache(currentYear);

    if (cachedYears && cachedTasks) {
      // Okamžité zobrazení z cache – žádný spinner
      _fillYearSelect(cachedYears, currentYear);
      archivedTasks = cachedTasks;
      renderCompletedTasks();

      // Refresh na pozadí (tiše)
      getAvailableArchiveYears()
        .then((years) => {
          _fillYearSelect(years, currentYear);
          return loadArchiveYear(currentYear);
        })
        .then((data) => {
          archivedTasks = data;
          renderCompletedTasks();
        })
        .catch(() => {});
    } else {
      // Žádná cache – zobraz spinner a načti
      spinner?.classList.remove("hidden");
      if (list) list.innerHTML = "";

      const availableYears = await getAvailableArchiveYears();
      _fillYearSelect(availableYears, currentYear);
      archivedTasks = await loadArchiveYear(currentYear);

      spinner?.classList.add("hidden");
      renderCompletedTasks();
    }
  });

// Event listener pro změnu roku v archivu
document
  .getElementById("archiveYearSelect")
  ?.addEventListener("change", async (e) => {
    const spinner = document.getElementById("completedSpinner");
    const list = document.getElementById("completedTasksList");
    const selectedYear = parseInt(e.target.value);

    const cached = loadArchiveCache(selectedYear);
    if (cached) {
      archivedTasks = cached;
      renderCompletedTasks();
      // Refresh na pozadí
      loadArchiveYear(selectedYear)
        .then((d) => { archivedTasks = d; renderCompletedTasks(); })
        .catch(() => {});
    } else {
      spinner?.classList.remove("hidden");
      if (list) list.innerHTML = "";
      archivedTasks = await loadArchiveYear(selectedYear);
      spinner?.classList.add("hidden");
      renderCompletedTasks();
    }
  });

document.querySelector(".close-completed")?.addEventListener("click", () => {
  document.getElementById("completedModal").style.display = "none";
});

function renderCompletedTasks() {
  const container = document.getElementById("completedTasksList");
  const searchInput = document.getElementById("completedSearchInput");
  const filterAssignee = document.getElementById("completedFilterAssignee");
  const sortBy = document.getElementById("completedSortBy");

  // Update assignee filter – hodnotu uložíme PŘED resetem innerHTML
  const savedAssignee = filterAssignee?.value || "";
  const assignees = [
    ...new Set(
      Object.values(archivedTasks)
        .map((t) => t.assignee)
        .filter(Boolean),
    ),
  ].sort();
  filterAssignee.innerHTML = '<option value="">Všichni pracovníci</option>';
  assignees.forEach((a) => {
    const opt = document.createElement("option");
    opt.value = a;
    opt.textContent = a;
    if (a === savedAssignee) opt.selected = true;
    filterAssignee.appendChild(opt);
  });

  // Filter & sort
  let filtered = Object.values(archivedTasks);

  const search = searchInput?.value?.toLowerCase() || "";
  if (search) {
    filtered = filtered.filter(
      (t) =>
        t.title.toLowerCase().includes(search) ||
        (t.description || "").toLowerCase().includes(search),
    );
  }

  const assigneeFilter = savedAssignee;
  if (assigneeFilter) {
    filtered = filtered.filter((t) => t.assignee === assigneeFilter);
  }

  const sort = sortBy?.value || "date-desc";
  filtered.sort((a, b) => {
    switch (sort) {
      case "date-asc":
        return new Date(a.completedAt) - new Date(b.completedAt);
      case "date-desc":
        return new Date(b.completedAt) - new Date(a.completedAt);
      case "alpha-asc":
        return a.title.localeCompare(b.title);
      case "alpha-desc":
        return b.title.localeCompare(a.title);
      default:
        return 0;
    }
  });

  // Render
  container.innerHTML = "";
  if (!filtered.length) {
    container.innerHTML =
      '<p class="text-gray-500 text-center py-8">Žádné dokončené úkoly.</p>';
    return;
  }

  const priorityLabels = { low: "Nízká", medium: "Střední", high: "Vysoká" };
  filtered.forEach((t) => {
    const div = document.createElement("div");
    div.className =
      "bg-gray-800 border border-gray-700 rounded-lg p-4 hover:bg-gray-750 transition";
    div.innerHTML = `
            <div class="flex justify-between items-start mb-2">
                <h3 class="archived-detail-link font-bold text-white text-base flex-grow cursor-pointer hover:text-blue-300 transition">${esc(t.title)}</h3>
                <div class="flex items-center gap-2 ml-3 flex-shrink-0">
                    <span class="priority-tag ${t.priority} text-xs">${priorityLabels[t.priority]}</span>
                    <button class="archived-edit-btn bg-gray-700 hover:bg-blue-700 text-blue-400 hover:text-white px-2 py-1 rounded text-sm transition" title="Upravit úkol">
                        <i class="fas fa-pencil-alt"></i>
                    </button>
                    <button class="archived-restore-btn bg-gray-700 hover:bg-yellow-700 text-yellow-400 hover:text-white px-2 py-1 rounded text-sm transition" title="Vrátit do aktivních">
                        <i class="fas fa-undo"></i>
                    </button>
                </div>
            </div>
            ${t.description ? `<p class="text-sm text-gray-400 mb-2">${esc(t.description.substring(0, 120))}${t.description.length > 120 ? "..." : ""}</p>` : ""}
            <div class="flex justify-between items-center text-xs text-gray-500">
                <span><i class="fas fa-user mr-1"></i>${esc(t.assignee || "Nepřiřazeno")}</span>
                <span><i class="fas fa-check-circle mr-1"></i>${new Date(t.completedAt).toLocaleString("cs-CZ")}</span>
            </div>
        `;
    div
      .querySelector(".archived-detail-link")
      .addEventListener("click", () => window.openArchivedTaskDetail(t.id));
    div
      .querySelector(".archived-edit-btn")
      .addEventListener("click", () => window.editArchivedTask(t.id));
    div
      .querySelector(".archived-restore-btn")
      .addEventListener("click", () => window.restoreTask(t.id));
    container.appendChild(div);
  });
}

window.openArchivedTaskDetail = (id) => {
  const t = archivedTasks[id];
  if (!t) return;

  activeDetailTaskId = id;

  document.getElementById("detailTitle").innerText = t.title + " (Dokončeno)";
  document.getElementById("detailDesc").innerText = t.description || "—";
  document.getElementById("detailAssignee").innerText =
    t.assignee || "Nepřiřazeno";
  document.getElementById("detailDueDate").innerText = t.dueDate
    ? formatDate(t.dueDate)
    : "Neuvedeno";
  document.getElementById("detailStatus").innerText = "Dokončeno";
  document.getElementById("detailLastUpdate").innerText =
    `Dokončeno: ${new Date(t.completedAt).toLocaleString("cs-CZ")} (${t.completedBy})`;

  const p = document.getElementById("detailPriority");
  const priorityLabels = { low: "Nízká", medium: "Střední", high: "Vysoká" };
  p.innerText = priorityLabels[t.priority] || t.priority;
  p.className = `priority-tag ${t.priority}`;

  // Hide complete button, show restore button instead
  document.getElementById("completeTaskSection").classList.add("hidden");

  // Show edit button (editor+) - can edit archived tasks
  const editBtn = document.getElementById("openEditFromDetail");
  editBtn.style.display = canEditTasks() ? "inline" : "none";
  editBtn.onclick = () => {
    document.getElementById("detailModal").style.display = "none";
    openEdit(id); // Will load from archivedTasks
  };

  // Hide delete, show restore
  document.getElementById("deleteFromDetail").style.display = "none";
  const restoreBtn = document.getElementById("restoreFromArchive");
  restoreBtn.classList.remove("hidden");
  restoreBtn.onclick = async () => {
    await restoreTask(id);
    document.getElementById("detailModal").style.display = "none";
    document.getElementById("completedModal").style.display = "block";
    renderCompletedTasks();
  };

  renderComments(t);
  renderAuditLog(t);

  document.getElementById("completedModal").style.display = "none";
  document.getElementById("detailModal").style.display = "block";
};

window.restoreTask = async (id) => {
  if (!archivedTasks[id]) return;

  const task = { ...archivedTasks[id] };
  delete task.completedAt;
  delete task.completedBy;

  tasks[id] = task;
  addAuditEntry(
    id,
    `Úkol obnoven z archivu (vrácen do: ${columns[task.status]?.title || task.status})`,
  );

  // Smaž z archivu a ulož aktivní úkoly
  delete archivedTasks[id];
  await deleteArchivedTaskFromChunk(id);
  await syncTasks();

  renderCompletedTasks();
};

window.editArchivedTask = (id) => {
  if (!archivedTasks[id]) return;
  document.getElementById("completedModal").style.display = "none";
  openEdit(id);
};

// Event listeners pro filtr dokončených
document
  .getElementById("completedSearchInput")
  ?.addEventListener("input", renderCompletedTasks);
document
  .getElementById("completedFilterAssignee")
  ?.addEventListener("change", renderCompletedTasks);
document
  .getElementById("completedSortBy")
  ?.addEventListener("change", renderCompletedTasks);

// ─── PROFILE MANAGEMENT ───────────────────────────────────────────────────────

document.getElementById("openProfileMgmt")?.addEventListener("click", () => {
  renderProfileManagement();
  document.getElementById("profileManagementModal").style.display = "block";
});

document.querySelector(".close-profiles")?.addEventListener("click", () => {
  document.getElementById("profileManagementModal").style.display = "none";
  updateDashboard(); // Obnov dashboard po zavření
});

const PERM_LABELS = { passive: "Pasivní", active: "Aktivní", admin: "Admin" };
const PERM_COLORS = {
  passive: "background:#4b5563;color:#fff",
  active: "background:#2563eb;color:#fff",
  admin: "background:#7c3aed;color:#fff",
};

function renderProfileManagement() {
  const container = document.getElementById("profilesList");
  if (!USER_PROFILES) {
    container.innerHTML = '<p class="text-gray-500">Načítání profilů...</p>';
    return;
  }
  container.innerHTML = "";
  Object.entries(USER_PROFILES).forEach(([key]) => _renderProfileCard(key));
}

function _renderProfileCard(key) {
  const container = document.getElementById("profilesList");
  const profile = USER_PROFILES[key];
  const perm = normalizePermissions(profile.permissions);
  const isAdminProfile = perm === "admin";

  let card = document.getElementById(`profile-card-${key}`);
  if (!card) {
    card = document.createElement("div");
    card.id = `profile-card-${key}`;
    card.className = "bg-gray-800 border border-gray-700 rounded-lg p-4";
    container.appendChild(card);
  }

  card.innerHTML = `
    <div class="flex justify-between items-center">
      <div class="flex-grow">
        <h3 class="font-bold text-white text-lg flex items-center gap-2">
          ${esc(profile.name)}
          <span class="text-xs px-2 py-1 rounded" style="${PERM_COLORS[perm] || PERM_COLORS.passive}">
            ${PERM_LABELS[perm] || perm}
          </span>
        </h3>
      </div>
      <div class="flex gap-2">
        <button class="profile-edit-btn bg-blue-600 hover:bg-blue-700 text-white px-3 py-1 rounded text-sm">
          <i class="fas fa-edit"></i> Upravit
        </button>
        ${!isAdminProfile
          ? `<button class="profile-delete-btn bg-red-600 hover:bg-red-700 text-white px-3 py-1 rounded text-sm"><i class="fas fa-trash"></i></button>`
          : ""}
      </div>
    </div>`;

  card.querySelector(".profile-edit-btn").addEventListener("click", () =>
    _renderProfileEditForm(key),
  );
  card.querySelector(".profile-delete-btn")?.addEventListener("click", () =>
    window.deleteProfile(key),
  );
}

function _renderProfileEditForm(key) {
  const card = document.getElementById(`profile-card-${key}`);
  if (!card) return;
  const profile = USER_PROFILES[key];
  const perm = normalizePermissions(profile.permissions);

  card.innerHTML = `
    <div class="space-y-3">
      <div>
        <label class="block text-xs font-bold mb-1 text-gray-400 uppercase tracking-wider">Jméno</label>
        <input type="text" id="edit-name-${key}" value="${esc(profile.name)}" class="form-input" />
      </div>
      <div>
        <label class="block text-xs font-bold mb-1 text-gray-400 uppercase tracking-wider">Úroveň oprávnění</label>
        <select id="edit-perm-${key}" class="form-input">
          <option value="passive" ${perm === "passive" ? "selected" : ""}>Pasivní – náhled, přesouvání, Andon, dokončení, komentáře</option>
          <option value="active"  ${perm === "active"  ? "selected" : ""}>Aktivní – vše Pasivní + vytváření a editace úkolů</option>
          <option value="admin"   ${perm === "admin"   ? "selected" : ""}>Admin – plné pravomoce včetně správy profilů</option>
        </select>
      </div>
      <div>
        <label class="block text-xs font-bold mb-1 text-gray-400 uppercase tracking-wider">Nový PIN <span class="text-gray-600 normal-case">(volitelné – nechat prázdné = beze změny)</span></label>
        <input type="password" id="edit-pin-${key}" class="form-input" placeholder="4 číslice" maxlength="4" inputmode="numeric" autocomplete="off" />
      </div>
      <div class="flex gap-2 pt-1">
        <button id="save-profile-${key}" class="bg-blue-600 hover:bg-blue-700 text-white font-bold px-4 py-2 rounded-lg text-sm flex items-center gap-2">
          <i class="fas fa-save"></i> Uložit
        </button>
        <button id="cancel-edit-${key}" class="bg-gray-600 hover:bg-gray-500 text-white font-bold px-4 py-2 rounded-lg text-sm">
          Zrušit
        </button>
      </div>
    </div>`;

  card.querySelector(`#save-profile-${key}`).addEventListener("click", () =>
    _saveProfileEdit(key),
  );
  card.querySelector(`#cancel-edit-${key}`).addEventListener("click", () =>
    _renderProfileCard(key),
  );
}

async function _saveProfileEdit(key) {
  const newName = document.getElementById(`edit-name-${key}`)?.value.trim();
  const newPerm = document.getElementById(`edit-perm-${key}`)?.value;
  const newPin  = document.getElementById(`edit-pin-${key}`)?.value;

  if (!newName) {
    await showAlert("Jméno nesmí být prázdné.");
    return;
  }
  if (newPin && !/^\d{4}$/.test(newPin)) {
    await showAlert("PIN musí být přesně 4 číslice.");
    document.getElementById(`edit-pin-${key}`).value = "";
    document.getElementById(`edit-pin-${key}`).focus();
    return;
  }

  USER_PROFILES[key].name = newName;
  USER_PROFILES[key].permissions = newPerm;

  if (newPin) {
    const salt = generateSalt();
    PIN_HASHES[key] = { pin: await hashPin(newPin, salt), pinSalt: salt };
  }

  await saveProfiles();
}

document
  .getElementById("addNewProfileBtn")
  ?.addEventListener("click", async () => {
    const name = await showPrompt(
      'Zadejte název nového profilu\n(např. "Svářeč", "Montážník"):',
    );
    if (!name) return;

    const roleId = name.toLowerCase().replace(/\s+/g, "-");
    if (USER_PROFILES[roleId]) {
      await showAlert("Profil s tímto názvem již existuje!");
      return;
    }

    const pin = await showPinPrompt(
      `Zadejte 4-místný PIN pro profil "${name}":`,
    );
    if (!pin) return;

    // Hash PIN ihned při vytvoření profilu
    const newSalt = generateSalt();
    USER_PROFILES[roleId] = {
      name,
      permissions: "passive",
      role: roleId,
    };
    PIN_HASHES[roleId] = { pin: await hashPin(pin, newSalt), pinSalt: newSalt };

    await saveProfiles();
  });

window.deleteProfile = async (key) => {
  if (key === currentUser?.role) {
    await showAlert(
      "Nemůžete smazat vlastní profil, pod kterým jste přihlášeni.",
    );
    return;
  }
  const profile = USER_PROFILES[key];
  const ok = await showConfirm(
    `Opravdu smazat profil "${profile.name}"?\nTato akce je nevratná.`,
  );
  if (ok) {
    delete USER_PROFILES[key];
    delete PIN_HASHES[key];
    await saveProfiles();
  }
};

async function saveProfiles() {
  try {
    // POZOR: setDoc BEZ merge – merge:true by ponechalo smazané profily v Firestore
    await Promise.all([
      userRef ? setDoc(userRef, { USER_PROFILES }) : Promise.resolve(),
      pinRef  ? setDoc(pinRef,  { PIN_HASHES })    : Promise.resolve(),
    ]);
    localStorage.setItem(
      "user-profiles-" + appId,
      JSON.stringify(USER_PROFILES),
    );
    renderProfileManagement();
    populateProfileSelector();
    updateDashboard();
    await showAlert("Profily byly úspěšně uloženy.");
  } catch (error) {
    console.error("Chyba při ukládání profilů:", error);
    await showAlert("Nepodařilo se uložit změny.");
  }
}
