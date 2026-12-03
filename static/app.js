// app.js - all encryption happens here, on the user's device (Web Crypto API).
// Messages: AES-GCM + AES-CMAC + RSA-OAEP/PSS 2048 bits with SHA-512
"use strict";
const THRESHOLD = 3;                       // rejected messages before AES-256
const $ = id => document.getElementById(id);
const utf8 = new TextEncoder();
const b64 = data => btoa(String.fromCharCode(...new Uint8Array(data)));
const unb64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
const join = (...parts) => new Uint8Array(parts.flatMap(p => [...new Uint8Array(p)]));
const random = n => crypto.getRandomValues(new Uint8Array(n));

let session = null, me = null, myKeys = null; // kept in memory only
let chat = null;                              // the open conversation
let lastCounter = 0;

// ---------- CMAC (RFC 4493), using AES only as a 128-bit block primitive ----------
function double(block) {                      // creates the CMAC subkeys
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = ((block[i] << 1) | (i < 15 ? block[i + 1] >> 7 : 0)) & 255;
  if (block[0] & 128) out[15] ^= 0x87;
  return out;
}
function xor(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}
async function aesBlockEncrypt(rawKey, block) {
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-CTR", false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-CTR", counter: block, length: 128 }, key, new Uint8Array(16)));
}
async function cmac(rawKey, data) {
  const k1 = double(await aesBlockEncrypt(rawKey, new Uint8Array(16)));
  const k2 = double(k1);
  const blocks = Math.max(1, Math.ceil(data.length / 16));
  const complete = data.length > 0 && data.length % 16 === 0;
  const padded = new Uint8Array(blocks * 16);
  padded.set(data);
  if (!complete) padded[data.length] = 0x80;
  const subkey = complete ? k1 : k2;
  let state = new Uint8Array(16);
  for (let i = 0; i < blocks - 1; i++) {
    state = await aesBlockEncrypt(rawKey, xor(state, padded.slice(i * 16, (i + 1) * 16)));
  }
  const last = xor(padded.slice((blocks - 1) * 16, blocks * 16), subkey);
  return await aesBlockEncrypt(rawKey, xor(state, last));
}

// ---------- Private keys: stored on this device only (IndexedDB) ----------
function store(mode, action) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("securechat2", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction("keys", mode);
      const request = action(tx.objectStore("keys"));
      tx.oncomplete = () => { open.result.close(); resolve(request.result); };
      tx.onerror = tx.onabort = () => { open.result.close(); reject(tx.error); };
    };
  });
}
const load = name => store("readonly", s => s.get(name));
const save = (name, value) => store("readwrite", s => s.put(value, name));

async function createKeys() {
  const rsa = { modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-512" };
  // false = the private keys can never be exported, even by this page
  const enc = await crypto.subtle.generateKey({ name: "RSA-OAEP", ...rsa }, false, ["encrypt", "decrypt"]);
  const sig = await crypto.subtle.generateKey({ name: "RSA-PSS", ...rsa }, false, ["sign", "verify"]);
  return { enc, sig,
    encKey: b64(await crypto.subtle.exportKey("spki", enc.publicKey)),
    sigKey: b64(await crypto.subtle.exportKey("spki", sig.publicKey)) };
}
const importPublic = (text, name, use) => crypto.subtle.importKey(
  "spki", unb64(text), { name, hash: "SHA-512" }, false, [use]);

// ---------- Encrypt / decrypt a message ----------
const headerBytes = m => utf8.encode(JSON.stringify(
  [m.from, m.to, m.counter, m.bits, m.keyTo, m.keyFrom]));

async function aesGcmEncrypt(rawKey, nonce, data, aad) {
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, data));
}
async function aesGcmDecrypt(rawKey, nonce, data, aad) {
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, data));
}
const newNonce = () => random(12);

async function encryptMessage(text, c) {
  const bits = c.anomalies >= THRESHOLD ? 256 : 128;
  const aesRaw = random(bits / 8), macRaw = random(bits / 8), iv = newNonce();
  const secrets = join(aesRaw, macRaw);
  const wrap = async key => b64(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, secrets));
  lastCounter = Math.max(Date.now(), lastCounter + 1);
  const m = { from: me, to: c.name, counter: String(lastCounter), bits: String(bits),
              keyTo: await wrap(c.encKey),                    // for the recipient
              keyFrom: await wrap(myKeys.enc.publicKey) };    // so I can reread it
  const header = headerBytes(m);
  const ct = await aesGcmEncrypt(aesRaw, iv, utf8.encode(text), header);
  const content = join(header, iv, ct);
  const mac = await cmac(macRaw, content);
  const signature = await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 64 },
    myKeys.sig.privateKey, join(content, mac));
  return { ...m, iv: b64(iv), ciphertext: b64(ct), mac: b64(mac), signature: b64(signature) };
}

async function decryptMessage(m, c) {
  const mine = m.from === me;
  if (!(mine ? m.to === c.name : m.from === c.name && m.to === me)) throw new Error("wrong conversation");
  const header = headerBytes(m), iv = unb64(m.iv), ct = unb64(m.ciphertext), mac = unb64(m.mac);
  const content = join(header, iv, ct);
  // 1) signature
  const ok = await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 64 },
    mine ? myKeys.sig.publicKey : c.sigKey, unb64(m.signature), join(content, mac));
  if (!ok) throw new Error("invalid signature (modified or fake message)");
  // 2) replay
  if (Number(m.counter) <= (c.counters[m.from] || 0)) throw new Error("replayed message");
  // 3) unlock the keys with my private key
  const secrets = new Uint8Array(await crypto.subtle.decrypt({ name: "RSA-OAEP" },
    myKeys.enc.privateKey, unb64(mine ? m.keyFrom : m.keyTo)));
  const half = secrets.length / 2;
  // 4) CMAC
  const expected = await cmac(secrets.slice(half), content);
  if (b64(expected) !== b64(mac)) throw new Error("invalid CMAC");
  // 5) decrypt only after every check passed
  const clear = await aesGcmDecrypt(secrets.slice(0, half), iv, ct, header);
  c.counters[m.from] = Number(m.counter);
  return new TextDecoder().decode(clear);
}

// ---------- Server ----------
async function api(path, body) {
  const method = body ? "POST" : "GET";
  const text = body ? JSON.stringify(body) : "";
  const headers = {};
  if (session) {                               // CMAC on every request
    const stamp = String(Date.now()), nonce = b64(random(12));
    const hash = await crypto.subtle.digest("SHA-512", utf8.encode(text));
    const signed = [method, path, stamp, nonce, b64(hash)].join("|");
    const tag = await cmac(session.key, utf8.encode(signed));
    headers["X-Auth"] = [session.id, stamp, nonce, b64(tag)].join("|");
  }
  const response = await fetch(path, { method, headers, body: text || undefined });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

// The password never leaves the device: only a slow PBKDF2-SHA-512 proof does.
async function passwordProof(username, password) {
  const base = await crypto.subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, ["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-512",
    salt: utf8.encode("securechat:" + username), iterations: 210000 }, base, 512));
}

// Login data is encrypted (AES-GCM), sealed (CMAC) and its keys locked (RSA).
async function sendEnvelope(action, data) {
  const serverKey = await importPublic((await api("/api/server-key")).key, "RSA-OAEP", "encrypt");
  const aesRaw = random(32), macRaw = random(32), iv = newNonce(), sessionKey = random(32);
  const clear = utf8.encode(JSON.stringify(
    { ...data, sessionKey: b64(sessionKey), time: Date.now() }));
  const keys = b64(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, serverKey, join(aesRaw, macRaw)));
  const ivBase64 = b64(iv);
  const aad = utf8.encode([action, keys, ivBase64].join("|"));
  const box = { keys, iv: ivBase64,
                ciphertext: b64(await aesGcmEncrypt(aesRaw, iv, clear, aad)) };
  box.mac = b64(await cmac(macRaw, utf8.encode([action, keys, box.iv, box.ciphertext].join("|"))));
  const answer = await api("/api/" + action, box);
  return { id: answer.session, key: sessionKey, username: answer.username };
}

// ---------- Screens ----------
function screen(name) {
  for (const id of ["auth", "contacts", "chat"]) $(id).hidden = id !== name;
}

$("authForm").onsubmit = async event => {
  event.preventDefault();
  const action = event.submitter?.value || "login";
  const username = $("username").value.trim().toLowerCase(), password = $("password").value;
  const buttons = $("authForm").querySelectorAll("button");
  buttons.forEach(b => b.disabled = true);
  try {
    if (password.length < 8) throw new Error("password: at least 8 characters");
    let keys, opened;
    $("authStatus").textContent = "Securing your data...";
    const proof = await passwordProof(username, password);
    if (action === "register") {
      keys = await createKeys();
      opened = await sendEnvelope("register",
        { username, proof, encKey: keys.encKey, sigKey: keys.sigKey });
      await save(username, keys);
    } else {
      opened = await sendEnvelope("login", { username, proof });
      keys = await load(username);
      if (!keys) throw new Error("Your private keys are in the browser where you created this account.");
    }
    session = opened; me = opened.username; myKeys = keys;
    $("password").value = ""; $("authStatus").textContent = "";
    await showContacts();
  } catch (error) {
    $("authStatus").textContent = error.message;
  } finally {
    buttons.forEach(b => b.disabled = false);
  }
};

async function showContacts() {
  chat = null;
  $("me").textContent = "👤 " + me;
  screen("contacts");
  await refreshContacts();
}

async function refreshContacts() {
  const names = await api("/api/users");
  const list = me + ":" + names.join(",");
  if ($("userList").dataset.names === list) return;
  $("userList").dataset.names = list;
  $("userList").replaceChildren(...names.map(name => {
    const item = document.createElement("li"), button = document.createElement("button");
    button.textContent = "💬 " + name;
    button.onclick = () => openChat(name).catch(e => alert(e.message));
    item.append(button);
    return item;
  }));
}

async function fingerprint(a, b) {            // identical on both phones
  const text = [a, b].sort().join("|");
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(text)));
  return [...hash.slice(0, 10)].map(x => x.toString(16).padStart(2, "0")).join(" ");
}

async function openChat(name) {
  const keys = await api("/api/keys?user=" + encodeURIComponent(name));
  // remember the contact's keys the first time; refuse if they change later
  const pinName = `pin:${me}:${name}`, current = keys.encKey + keys.sigKey;
  const pinned = await load(pinName);
  if (pinned && pinned !== current) throw new Error("WARNING: this contact's keys changed. Possible attack.");
  await save(pinName, current);
  $("safety").textContent = "Safety number: " +
    await fingerprint(myKeys.encKey + myKeys.sigKey, current);
  chat = { name, last: 0, anomalies: 0, counters: {}, busy: false,
           encKey: await importPublic(keys.encKey, "RSA-OAEP", "encrypt"),
           sigKey: await importPublic(keys.sigKey, "RSA-PSS", "verify") };
  $("peer").textContent = name;
  $("messages").replaceChildren();
  $("chatStatus").textContent = "";
  showLevel();
  screen("chat");
  await poll();
}

function showLevel() {
  $("level").textContent = chat.anomalies >= THRESHOLD
    ? "AES-256-GCM + CMAC ⚠" : "AES-128-GCM + CMAC";
}

function bubble(text, style, detail) {
  const box = document.createElement("div"), small = document.createElement("small");
  box.className = "msg " + style;
  box.textContent = text;                     // textContent: no code injection
  small.textContent = detail;
  box.append(small);
  $("messages").append(box);
  box.scrollIntoView();
}

async function poll() {
  const c = chat;
  if (!c || c.busy) return;
  c.busy = true;
  try {
    const list = await api(`/api/messages?with=${encodeURIComponent(c.name)}&after=${c.last}`);
    for (const m of list) {
      if (chat !== c) return;
      try {
        const text = await decryptMessage(m, c);
        if (chat !== c) return;
        bubble(text, m.from === me ? "mine" : "", `🔒 AES-${m.bits}`);
      } catch (error) {
        c.anomalies++;
        bubble("⛔ Message blocked", "bad", error.message || "decryption failed");
      }
      c.last = m.id;
      showLevel();
    }
  } catch (error) {
    $("chatStatus").textContent = error.message;
  } finally {
    c.busy = false;
  }
}

$("sendForm").onsubmit = async event => {
  event.preventDefault();
  const text = $("text").value.trim(), c = chat;
  if (!text || !c) return;
  $("sendButton").disabled = true;
  try {
    await api("/api/send", await encryptMessage(text, c));
    $("text").value = ""; $("chatStatus").textContent = "";
    await poll();
  } catch (error) {
    $("chatStatus").textContent = error.message;
  } finally {
    $("sendButton").disabled = false;
  }
};

$("back").onclick = () => showContacts();
$("logout").onclick = () => location.reload();
setInterval(() => {
  if (!$("chat").hidden) poll();
  else if (!$("contacts").hidden) refreshContacts().catch(() => {});
}, 2000);
