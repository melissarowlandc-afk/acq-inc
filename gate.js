export const ITERATIONS = 600_000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const TAG_BYTES = 16;

const STORAGE_KEY = "quiz-gate.code-word";
const WRONG_WORD = [
  "Nope. Nice try, sub-intern.",
  "Wrong. Security has been told. Security is Mini P.",
  "Still no. The dragon heard that one.",
];
const STATIC_IMPORT = /^([ \t]*import\b\s*(?:[^;()"'`]*?\bfrom\s*)?)(["'])([^"'\r\n]+)\2/gm;
const MODULE_ROOT = new URL("file:///src/");

export function normalizeCodeWord(word) {
  return word.normalize("NFC").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
}

export async function decryptSite(bytes, word) {
  const subtle = globalThis.crypto.subtle;
  const ivEnd = SALT_BYTES + IV_BYTES;
  const material = await subtle.importKey("raw", new TextEncoder().encode(normalizeCodeWord(word)), "PBKDF2", false, ["deriveKey"]);
  const key = await subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: bytes.subarray(0, SALT_BYTES), iterations: ITERATIONS },
    material, { name: "AES-GCM", length: 256 }, false, ["decrypt"],
  );
  const plaintext = await subtle.decrypt(
    { name: "AES-GCM", iv: bytes.subarray(SALT_BYTES, ivEnd), tagLength: TAG_BYTES * 8 },
    key, bytes.subarray(ivEnd),
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

export function rewriteModules(files, makeUrl) {
  const urls = new Map();
  const visiting = new Set();
  const decoder = new TextDecoder();

  function visit(path) {
    if (urls.has(path)) return urls.get(path);
    if (visiting.has(path)) throw new Error(`Circular module import at ${path}`);
    if (!Object.hasOwn(files, path)) throw new Error(`Missing module ${path}`);
    visiting.add(path);

    const bytes = Uint8Array.from(atob(files[path]), (character) => character.charCodeAt(0));
    const source = decoder.decode(bytes).replace(STATIC_IMPORT, (_, prefix, quote, specifier) => {
      const target = new URL(specifier, new URL(path, MODULE_ROOT));
      if (!/^\.\.?\//.test(specifier) || !target.href.startsWith(MODULE_ROOT.href) || target.search || target.hash) {
        throw new Error(`Unsupported module import ${specifier} in ${path}`);
      }
      const dependency = decodeURIComponent(target.pathname.slice(MODULE_ROOT.pathname.length));
      return `${prefix}${quote}${visit(dependency)}${quote}`;
    });

    const url = makeUrl(source, path);
    urls.set(path, url);
    visiting.delete(path);
    return url;
  }

  return visit("app.js");
}

async function openSite({ files, body }) {
  const urls = [];
  try {
    const entry = rewriteModules(files, (source) => {
      const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
      urls.push(url);
      return url;
    });

    const page = document.createElement("template");
    page.innerHTML = body;
    const lock = [...document.body.childNodes];
    document.body.replaceChildren(page.content);
    try {
      await import(entry);
    } catch (error) {
      document.body.replaceChildren(...lock);
      throw error;
    }

    const focus = document.querySelector("#screens h1") ?? document.querySelector("#screens");
    if (focus && document.activeElement !== focus) {
      focus.tabIndex = -1;
      focus.focus({ preventScroll: true });
    }
  } finally {
    for (const url of urls) URL.revokeObjectURL(url);
  }
}

function readRememberedWord() {
  try {
    return globalThis.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function saveRememberedWord(word) {
  try {
    globalThis.localStorage.setItem(STORAGE_KEY, word);
  } catch {
    // Unlocking also works when the browser blocks storage.
  }
}

function forgetRememberedWord(word) {
  try {
    const storage = globalThis.localStorage;
    if (storage.getItem(STORAGE_KEY) === word) storage.removeItem(STORAGE_KEY);
  } catch {
    // The lock can still accept a new word when storage is unavailable.
  }
}

function startGate() {
  const message = document.querySelector("#gate-message");
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    message.textContent = "This browser can't decrypt the site. Open it over HTTPS in a current browser.";
    return;
  }

  const form = document.querySelector("#gate-form");
  const input = document.querySelector("#code-word");
  const submit = document.querySelector("#gate-submit");
  const status = document.querySelector("#gate-status");
  let checking = false;
  let wrong = 0;

  function rejectWord(candidate, automatic) {
    if (automatic) {
      forgetRememberedWord(candidate);
      return;
    }
    message.textContent = WRONG_WORD[wrong];
    wrong = (wrong + 1) % WRONG_WORD.length;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    input.select();
  }

  async function checkWord(candidate, automatic = false) {
    if (checking) return;
    message.textContent = "";
    input.removeAttribute("aria-invalid");
    const word = normalizeCodeWord(candidate);
    if (!word) {
      rejectWord(candidate, automatic);
      return;
    }

    checking = true;
    submit.disabled = true;
    submit.textContent = "Checking your badge...";
    status.textContent = submit.textContent;

    try {
      let bytes;
      try {
        const response = await fetch("./site.bin", { cache: "no-store" });
        if (!response.ok) throw new Error("Download failed");
        bytes = new Uint8Array(await response.arrayBuffer());
        if (bytes.length <= SALT_BYTES + IV_BYTES + TAG_BYTES) throw new Error("Incomplete download");
      } catch {
        message.textContent = "The site couldn't be downloaded. Try again.";
        return;
      }

      let site;
      try {
        site = await decryptSite(bytes, word);
      } catch (error) {
        if (error.name === "OperationError") rejectWord(candidate, automatic);
        else message.textContent = "This browser couldn't decrypt the site.";
        return;
      }

      try {
        await openSite(site);
      } catch {
        message.textContent = "The site couldn't start. Reload to try again.";
        return;
      }
      if (!automatic) saveRememberedWord(word);
    } finally {
      checking = false;
      submit.disabled = false;
      submit.textContent = "Let me in";
      status.textContent = "";
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void checkWord(input.value);
  });
  form.hidden = false;
  submit.hidden = false;

  const remembered = readRememberedWord();
  if (remembered !== null) void checkWord(remembered, true);
}

if (typeof document !== "undefined") startGate();
