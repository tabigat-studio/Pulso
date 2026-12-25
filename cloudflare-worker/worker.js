/**
 * PULSO 1.1 — Cloudflare Worker API (GitHub Pages -> Worker -> D1)
 *
 * Привязки (bindings): D1 "DB" или "PULSO_DB" (подойдёт любая — код берёт ту, что есть).
 * Секреты (Cloudflare Secrets, НЕ в GitHub и НЕ в index.html):
 *   SESSION_SECRET     — обязательно, случайная строка 32+ символов
 *   RESEND_API_KEY     — по желанию: отправка писем с кодом (resend.com, есть бесплатный тариф)
 *   OWNER_SETUP_CODE   — по желанию: одноразовый код владельца, если почта не подключена
 * Переменные (wrangler.toml [vars]): OWNER_EMAIL, ALLOWED_ORIGINS, MAIL_FROM
 *
 * Принцип безопасности: браузеру не доверяем ничего. Все права проверяются здесь.
 */

const enc = new TextEncoder();
const PBKDF2_ITER = 100000; // максимум, который поддерживает Cloudflare Workers
const SESSION_DAYS = 30;
const MAX_BODY = 1_200_000;
const MAX_DOC = 1_000_000;
const COLLECTIONS = ["profiles", "feed", "comments", "likes", "follows", "mod", "grants", "reports", "owner", "stories", "votes", "pics", "data"];
const RANK_NAMES = ["user", "junior_mod", "mod", "senior_mod", "admin", "owner"];
const DB_ROLE = { junior_mod: "junior_moderator", mod: "moderator", senior_mod: "senior_moderator", admin: "admin" };

// ---------- утилиты ----------
const nowIso = () => new Date().toISOString();
const uuid = () => crypto.randomUUID();
const b64u = bytes => {
  let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const fromB64u = s => {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
};
const randomToken = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
const VAPID_PUBLIC_KEY = "BG4nnggUDkK0Cd-ZleomWec-9ttnhMOd3Aw-URNUeOMrI1JlKl0zg22S8dE0h79NCRANJxLguYpnD_TOrDXY8to";
const bytes = s => enc.encode(s);
const concatBytes = (...parts) => { const n=parts.reduce((a,p)=>a+p.length,0), out=new Uint8Array(n); let o=0; for(const p of parts){out.set(p,o);o+=p.length;} return out; };
async function hmacBytes(keyBytes, data) {
  const k=await crypto.subtle.importKey("raw",keyBytes,{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC",k,data));
}
async function hkdfExpand(prk, info, length) {
  let out=new Uint8Array(0), prev=new Uint8Array(0), i=1;
  while(out.length<length){prev=await hmacBytes(prk,concatBytes(prev,info,new Uint8Array([i++])));out=concatBytes(out,prev);}
  return out.slice(0,length);
}
async function vapidToken(endpoint, env) {
  if(!env.VAPID_PRIVATE_KEY) throw new Error("VAPID_PRIVATE_KEY is missing");
  const aud=new URL(endpoint).origin, now=Math.floor(Date.now()/1000);
  const head=b64u(bytes(JSON.stringify({typ:"JWT",alg:"ES256"})));
  const body=b64u(bytes(JSON.stringify({aud,exp:now+12*60*60,sub:"mailto:malyuskinyt@gmail.com"})));
  const input=head+"."+body;
  const key=await crypto.subtle.importKey("jwk",{kty:"EC",crv:"P-256",x:"bieeCBQOQrQJ35mV6iZZ5z7222eEw53cDD5RE1R44ys",y:"I1JlKl0zg22S8dE0h79NCRANJxLguYpnD_TOrDXY8to",d:env.VAPID_PRIVATE_KEY,ext:true,key_ops:["sign"]},{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);
  const sig=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key,bytes(input));
  return input+"."+b64u(sig);
}
async function encryptPush(payload, p256dh, auth) {
  const uaPub=fromB64u(p256dh), authSecret=fromB64u(auth);
  const receiver=await crypto.subtle.importKey("raw",uaPub,{name:"ECDH",namedCurve:"P-256"},false,[]);
  const ephemeral=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
  const asPub=new Uint8Array(await crypto.subtle.exportKey("raw",ephemeral.publicKey));
  const shared=new Uint8Array(await crypto.subtle.deriveBits({name:"ECDH",public:receiver},ephemeral.privateKey,256));
  const authPrk=await hmacBytes(authSecret,shared);
  const ikm=await hkdfExpand(authPrk,concatBytes(bytes("WebPush: info\0"),uaPub,asPub),32);
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const prk=await hmacBytes(salt,ikm);
  const cek=await hkdfExpand(prk,bytes("Content-Encoding: aes128gcm\0"),16);
  const nonce=await hkdfExpand(prk,bytes("Content-Encoding: nonce\0"),12);
  const plain=concatBytes(bytes(JSON.stringify(payload)),new Uint8Array([2]));
  const aes=await crypto.subtle.importKey("raw",cek,{name:"AES-GCM"},false,["encrypt"]);
  const cipher=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:nonce,tagLength:128},aes,plain));
  const rs=new Uint8Array([0,0,16,0]);
  return concatBytes(salt,rs,new Uint8Array([asPub.length]),asPub,cipher);
}
async function sendPushToUser(env, userId, payload) {
  if(!env.VAPID_PRIVATE_KEY) return;
  const rows=(await env.DB.prepare("SELECT id,endpoint,p256dh,auth FROM push_subscriptions WHERE user_id=?").bind(userId).all()).results||[];
  await Promise.all(rows.map(async row=>{
    try {
      const jwt=await vapidToken(row.endpoint,env), body=await encryptPush(payload,row.p256dh,row.auth);
      const response=await fetch(row.endpoint,{method:"POST",headers:{"Authorization":"vapid t="+jwt+", k="+VAPID_PUBLIC_KEY,"Content-Encoding":"aes128gcm","Content-Type":"application/octet-stream","TTL":"86400","Urgency":"high"},body});
      if(response.status===404||response.status===410) await env.DB.prepare("DELETE FROM push_subscriptions WHERE id=?").bind(row.id).run();
      else if(!response.ok) console.error("PULSO push delivery failed",response.status);
    } catch(e) { console.error("PULSO push error",e&&e.message||e); }
  }));
}

const safeEq = (a, b) => {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
};
async function hmac(secret, data) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
}
async function pbkdf2(password, salt, iter) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return b64u(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, key, 256));
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { hash: await pbkdf2(password, salt, PBKDF2_ITER), salt: b64u(salt), iter: PBKDF2_ITER };
}
const DUMMY_SALT = new Uint8Array(16);

class HttpError extends Error { constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; } }
const bad = (m, extra) => new HttpError(400, m, extra);

const validEmail = s => typeof s === "string" && s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const validPassword = s => typeof s === "string" && s.length >= 10 && s.length <= 200;
const normEmail = s => s.trim().toLowerCase();
// Закрытая семейная сеть: вход и создание аккаунта разрешены только утверждённым адресам.
const ALLOWED_FAMILY_EMAILS = new Set([
  "malyuskinyt@gmail.com",
  "mrdanielytb@gmail.com",
  "tatal.jw@gmail.com",
  "tatarinovaana0812@gmail.com",
  "autogors2@gmail.com",
  "enwatyt@gmail.com"
]);
const isAllowedFamilyEmail = email => ALLOWED_FAMILY_EMAILS.has(normEmail(email || ""));
const ownerEmail = env => normEmail(env.OWNER_EMAIL || "malyuskinyt@gmail.com");
const mailEnabled = env => !!(env.RESEND_API_KEY && env.MAIL_FROM);
const clientIp = req => req.headers.get("CF-Connecting-IP") || "0.0.0.0";

// ---------- CORS и ответы ----------
function allowedOrigins(env) {
  const list = (env.ALLOWED_ORIGINS || "https://tabigat-studio.github.io").split(",").map(s => s.trim()).filter(Boolean);
  return list;
}
function corsHeaders(req, env) {
  const origin = req.headers.get("Origin") || "";
  const ok = allowedOrigins(env).includes(origin) ||
    (env.ALLOW_LOCALHOST === "1" && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin));
  const h = {
    "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store"
  };
  if (ok) h["Access-Control-Allow-Origin"] = origin;
  return h;
}
const reply = (data, status, cors) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...cors } });

async function readJson(req) {
  const text = await req.text();
  if (text.length > MAX_BODY) throw new HttpError(413, "Слишком большой запрос.");
  try { const v = JSON.parse(text); return v && typeof v === "object" ? v : {}; } catch { throw bad("Некорректный JSON."); }
}

// ---------- ограничение частоты ----------
async function rateLimit(env, key, limit, windowSec) {
  const bucket = Math.floor(Date.now() / 1000 / windowSec);
  const k = `${key}:${bucket}`;
  const exp = (bucket + 2) * windowSec;
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits(k,n,exp) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1 RETURNING n"
  ).bind(k, exp).first();
  if (Math.random() < 0.02) await env.DB.prepare("DELETE FROM rate_limits WHERE exp<?").bind(Math.floor(Date.now() / 1000)).run();
  if (row && row.n > limit) throw new HttpError(429, "Слишком много попыток. Подожди немного и попробуй снова.");
}

// ---------- почта (реальная отправка через Resend) ----------
async function sendMail(env, to, subject, text) {
  if (!mailEnabled(env)) return false;
  try {
    const r = await fetch(env.MAIL_API_URL || "https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text })
    });
    return r.ok;
  } catch { return false; }
}
const sixDigits = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");

async function issueCode(env, userId, email, purpose) {
  const code = sixDigits(), id = uuid();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM email_codes WHERE user_id=? AND purpose=?").bind(userId, purpose),
    env.DB.prepare("INSERT INTO email_codes(id,user_id,purpose,code_hash,expires_at) VALUES(?,?,?,?,?)")
      .bind(id, userId, purpose, await hmac(env.SESSION_SECRET, id + ":" + code), new Date(Date.now() + 15 * 60000).toISOString())
  ]);
  const text = purpose === "verify"
    ? `Твой код подтверждения PULSO: ${code}\nОн действует 15 минут. Если это был не ты, просто проигнорируй письмо.`
    : `Код для смены пароля PULSO: ${code}\nОн действует 15 минут. Если ты не просил смену пароля, проигнорируй письмо.`;
  return sendMail(env, email, purpose === "verify" ? "PULSO: код подтверждения" : "PULSO: смена пароля", text);
}
async function checkCode(env, userId, purpose, code) {
  const row = await env.DB.prepare("SELECT id,code_hash,expires_at,attempts FROM email_codes WHERE user_id=? AND purpose=?").bind(userId, purpose).first();
  if (!row || row.expires_at < nowIso() || row.attempts >= 5) return false;
  await env.DB.prepare("UPDATE email_codes SET attempts=attempts+1 WHERE id=?").bind(row.id).run();
  const ok = safeEq(row.code_hash, await hmac(env.SESSION_SECRET, row.id + ":" + String(code || "").trim()));
  if (ok) await env.DB.prepare("DELETE FROM email_codes WHERE id=?").bind(row.id).run();
  return ok;
}

// ---------- сессии ----------
async function createSession(env, userId, req) {
  const token = "ps_" + randomToken(32);
  const exp = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await env.DB.prepare("INSERT INTO sessions(id,user_id,expires_at,user_agent) VALUES(?,?,?,?)")
    .bind(await hmac(env.SESSION_SECRET, token), userId, exp, (req.headers.get("User-Agent") || "").slice(0, 200)).run();
  return token;
}
async function authUser(env, req) {
  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token.startsWith("ps_") || token.length > 100) return null;
  const user = await env.DB.prepare(
    `SELECT u.id,u.email,u.email_verified,u.status,s.id AS sid FROM sessions s JOIN users u ON u.id=s.user_id
     WHERE s.id=? AND s.expires_at>? AND u.status='active'`
  ).bind(await hmac(env.SESSION_SECRET, token), nowIso()).first();
  return user && isAllowedFamilyEmail(user.email) ? user : null;
}

// ---------- роли и модерация (серверная копия логики приложения) ----------
const latest = (map, id, v) => { if (!map[id] || (v.t || 0) > (map[id].t || 0)) map[id] = v; };
async function loadDocs(env, parent) {
  const rows = (await env.DB.prepare("SELECT path,data FROM pulso_docs WHERE parent=? LIMIT 5000").bind(parent).all()).results || [];
  return rows.map(r => { let d = {}; try { d = JSON.parse(r.data); } catch {} return { id: r.path.split("/").pop(), data: d }; });
}
async function getOwnerId(env) {
  const r = await env.DB.prepare("SELECT user_id FROM user_roles WHERE role='owner' LIMIT 1").first();
  return r ? r.user_id : null;
}
async function modState(env) {
  const ownerId = await getOwnerId(env);
  const [adminsRow, grants, mods] = await Promise.all([
    env.DB.prepare("SELECT data FROM pulso_docs WHERE path='owner/admins'").first(),
    loadDocs(env, "grants"), loadDocs(env, "mod")
  ]);
  let adminsDoc = {}; try { adminsDoc = adminsRow ? JSON.parse(adminsRow.data) : {}; } catch {}
  const admins = new Set(), roles = {};
  Object.entries(adminsDoc.ids || {}).forEach(([id, v]) => { if (v && v.a === 1 && id !== ownerId) { admins.add(id); roles[id] = "admin"; } });
  const chiefs = new Set([ownerId, ...admins].filter(Boolean));
  const granted = {};
  grants.forEach(g => { if (chiefs.has(g.id)) Object.entries((g.data && g.data.mods) || {}).forEach(([id, v]) => latest(granted, id, { ...v, by: g.id })); });
  const mods_ = new Set();
  Object.entries(granted).forEach(([id, v]) => {
    if (v.a === 1 && id !== ownerId && !admins.has(id)) { mods_.add(id); roles[id] = ["junior_mod", "mod", "senior_mod"].includes(v.role) ? v.role : "mod"; }
  });
  const rank = id => !id ? 0 : id === ownerId ? 5 : admins.has(id) ? 4 : mods_.has(id) ? ({ junior_mod: 1, mod: 2, senior_mod: 3 }[roles[id]] || 2) : 0;
  const bans = {};
  mods.forEach(m => {
    const g = rank(m.id); if (g < 1) return;
    Object.entries((m.data && m.data.acts) || {}).forEach(([k, v]) => {
      if (k[0] === "b" && g >= 3 && g > rank(k.slice(2))) latest(bans, k.slice(2), { ...v, by: m.id });
    });
  });
  const banned = new Set(Object.entries(bans).filter(([, v]) => v.a === 1).map(([id]) => id));
  return { ownerId, rank, roles, banned, admins, mods: mods_ };
}
async function syncRoles(env, st) {
  const ids = Object.keys(st.roles);
  const existing = new Set(((await env.DB.prepare("SELECT id FROM users").all()).results || []).map(r => r.id));
  const stmts = [env.DB.prepare("UPDATE user_roles SET role='user',updated_at=? WHERE role<>'owner' AND role<>'user'").bind(nowIso())];
  ids.filter(id => existing.has(id)).forEach(id => stmts.push(
    env.DB.prepare("INSERT INTO user_roles(user_id,role,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET role=excluded.role,updated_at=excluded.updated_at WHERE role<>'owner'")
      .bind(id, st.roles[id] === "admin" ? "admin" : DB_ROLE[st.roles[id]], nowIso())));
  await env.DB.batch(stmts);
}
async function maybeGrantOwner(env, user) {
  if (!user.email_verified || normEmail(user.email) !== ownerEmail(env)) return false;
  return await claimOwner(env, user);
}
async function claimOwner(env, user) {
  if (normEmail(user.email) !== ownerEmail(env)) return false;
  if (await getOwnerId(env)) return (await getOwnerId(env)) === user.id;
  try {
    await env.DB.batch([
      env.DB.prepare("INSERT INTO user_roles(user_id,role,updated_at) VALUES(?,'owner',?) ON CONFLICT(user_id) DO UPDATE SET role='owner',updated_at=excluded.updated_at").bind(user.id, nowIso()),
      env.DB.prepare("INSERT INTO pulso_docs(path,parent,data,updated_at) VALUES('owner/info','owner',?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at")
        .bind(JSON.stringify({ uid: user.id }), nowIso()),
      env.DB.prepare("INSERT INTO collection_rev(name,rev) VALUES('owner',1) ON CONFLICT(name) DO UPDATE SET rev=rev+1")
    ]);
    return true;
  } catch { return false; } // уникальный индекс: второй OWNER невозможен
}

// ---------- правила доступа к документам ----------
const SEG = /^[A-Za-z0-9_~.:@+\-]{1,200}$/;
function parsePath(p) {
  if (typeof p !== "string" || p.length > 400) throw bad("Некорректный путь документа.");
  const parts = p.split("/");
  if (parts.length < 2 || parts.length % 2 !== 0 || !parts.every(s => SEG.test(s) && s !== "." && s !== "..")) throw bad("Некорректный путь документа.");
  if (!COLLECTIONS.includes(parts[0])) throw bad("Неизвестная коллекция.");
  return parts;
}
function parseCollection(name) {
  if (typeof name !== "string" || name.length > 400) throw bad("Некорректная коллекция.");
  const parts = name.split("/");
  if (parts.length % 2 !== 1 || !parts.every(s => SEG.test(s) && s !== "." && s !== "..") || !COLLECTIONS.includes(parts[0])) throw bad("Некорректная коллекция.");
  return parts;
}
function canRead(parts, me, rank) {
  if (parts[0] === "data") return parts[1] === "users" && parts[2] === me;
  if (parts[0] === "reports") return parts[1] === me || rank >= 1;
  return true;
}

async function authorizeWrite(env, user, parts, newData, oldData, st) {
  const me = user.id, rank = st.rank(me), top = parts[0], second = parts[1];
  if (st.banned.has(me)) throw new HttpError(403, "Аккаунт ограничен модераторами.");
  if (top === "owner") {
    if (rank !== 5) throw new HttpError(403, "Только владелец может менять эти данные.");
    if (parts.length !== 2) throw new HttpError(403, "Недопустимый путь.");
    if (second === "info" && newData && newData.uid !== me) throw new HttpError(403, "Недопустимое значение.");
    return;
  }
  if (top === "grants") {
    if (parts.length !== 2) throw new HttpError(403, "Недопустимый путь.");
    if (rank === 5 || (rank === 4 && second === me)) return;
    throw new HttpError(403, "Назначать модераторов может только владелец или администратор.");
  }
  if (top === "mod") {
    if (parts.length !== 2 || second !== me || rank < 1) throw new HttpError(403, "Недостаточно прав модератора.");
    const before = (oldData && oldData.acts) || {}, after = (newData && newData.acts) || {};
    for (const [k, v] of Object.entries(after)) {
      if (JSON.stringify(before[k]) === JSON.stringify(v)) continue;
      const kind = k[0], target = k.slice(2);
      if (k[1] !== "~" || !target) throw bad("Некорректное действие модератора.");
      if (kind === "b") { if (!(rank >= 3 && rank > st.rank(target))) throw new HttpError(403, "Нельзя заблокировать этого пользователя."); }
      else if (kind === "h") { if (!(rank > st.rank(target.split("~")[0]))) throw new HttpError(403, "Нельзя скрыть эту публикацию."); }
      else if (kind !== "r") throw bad("Неизвестное действие модератора.");
    }
    return;
  }
  if (top === "data") {
    if (second === "users" && parts[2] === me) return;
    throw new HttpError(403, "Нет доступа.");
  }
  // profiles, feed, comments, likes, follows, stories, votes, reports, pics: только свои документы
  if (second === me && (parts.length === 2 || top === "pics")) return;
  throw new HttpError(403, "Можно менять только свои данные.");
}

async function writeDoc(env, user, req, parts, data) {
  const path = parts.join("/"), parent = parts.slice(0, -1).join("/");
  const old = await env.DB.prepare("SELECT data FROM pulso_docs WHERE path=?").bind(path).first();
  let oldData = null; try { oldData = old ? JSON.parse(old.data) : null; } catch {}
  const st = await modState(env);
  await authorizeWrite(env, user, parts, data, oldData, st);
  if (data && ["feed","comments","stories","profiles"].includes(parts[0]) && textGate(data)) throw new HttpError(400, "Публикация не сохранена: текст нарушает правила семейной сети.");

  const stmts = [];
  if (data === null) {
    // удалять чужое может только владелец (кроме служебных коллекций — они проверены выше)
    stmts.push(env.DB.prepare("DELETE FROM pulso_docs WHERE path=?").bind(path));
  } else {
    const ser = JSON.stringify(data);
    if (ser.length > MAX_DOC) throw new HttpError(413, "Документ слишком большой.");
    stmts.push(env.DB.prepare("INSERT INTO pulso_docs(path,parent,data,updated_at) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET parent=excluded.parent,data=excluded.data,updated_at=excluded.updated_at")
      .bind(path, parent, ser, nowIso()));
  }
  stmts.push(env.DB.prepare("INSERT INTO collection_rev(name,rev) VALUES(?,1) ON CONFLICT(name) DO UPDATE SET rev=rev+1").bind(parent));

  // история действий модераторов
  if (parts[0] === "mod" && data) {
    const before = (oldData && oldData.acts) || {};
    const label = { b: ["ban", "unban"], h: ["hide", "unhide"], r: ["close_report", "reopen_report"] };
    for (const [k, v] of Object.entries(data.acts || {})) {
      if (JSON.stringify(before[k]) === JSON.stringify(v) || !label[k[0]]) continue;
      stmts.push(env.DB.prepare("INSERT INTO moderation_actions(id,actor_id,action_type,target_id,note) VALUES(?,?,?,?,?)")
        .bind(uuid(), user.id, label[k[0]][v && v.a === 1 ? 0 : 1], k.slice(2).slice(0, 200), String((v && v.r) || "").slice(0, 500)));
    }
  }
  await env.DB.batch(stmts);

  if (parts[0] === "owner" && parts[1] === "admins" || parts[0] === "grants") {
    const st2 = await modState(env);
    await syncRoles(env, st2);
    await env.DB.prepare("INSERT INTO moderation_actions(id,actor_id,action_type,target_id,note) VALUES(?,?,?,?,?)")
      .bind(uuid(), user.id, "roles_updated", path.slice(0, 200), "").run();
  }
}


// Conservative server-side text gate for public family content. It blocks explicit abuse/threats,
// not ordinary disagreement. Owner/moderators still review reports and context.
const FAMILY_BLOCK_PATTERNS = [
  /\b(?:kill yourself|go die|i will kill you|i'll kill you)\b/i,
  /(?:убью тебя|убейся|сдохни|я тебя убью|желаю смерти)/i,
  /(?:порно|порнография|секс-услуги|эротик[аи])/i,
  /\b(?:porn|xxx|nudes?)\b/i,
  /(?:расистск|нацистск|террористическ)[\p{L}]*/iu
];
function textGate(value) {
  const found = [];
  const walk = (v, depth=0) => {
    if (depth > 8 || v == null) return;
    if (typeof v === "string") found.push(v);
    else if (Array.isArray(v)) v.forEach(x => walk(x, depth+1));
    else if (typeof v === "object") {
      for (const [k,x] of Object.entries(v)) {
        if (/^(body|text|caption|content|message)$/i.test(k)) walk(x, depth+1);
        else if (Array.isArray(x) || (x && typeof x === "object")) walk(x, depth+1);
      }
    }
  };
  walk(value);
  return found.some(s => FAMILY_BLOCK_PATTERNS.some(re => re.test(s)));
}

// ---------- обработчик ----------
export default {
  async fetch(req, env, ctx) {
    const cors = corsHeaders(req, env);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const send = (d, s = 200) => reply(d, s, cors);
    try {
      env = { ...env, DB: env.DB || env.PULSO_DB };
      if (!env.DB) throw new HttpError(500, "Не подключена база D1 (binding DB или PULSO_DB).");
      if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) throw new HttpError(500, "Не задан секрет SESSION_SECRET (минимум 32 символа).");
      const url = new URL(req.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const m = req.method, q = url.searchParams, ip = clientIp(req);

      if (path === "/api/health" && m === "GET") return send({ ok: true, service: "PULSO API", version: "1.1", mail: mailEnabled(env), time: nowIso() });

      await rateLimit(env, "ip:" + ip, 300, 60);

      // Семейное приглашение: одноразовый код создаёт только OWNER.
      if (path === "/api/invitations/accept" && m === "POST") {
        await rateLimit(env, "invite-accept:" + ip, 8, 3600);
        const b = await readJson(req);
        const code = typeof b.code === "string" ? b.code.trim() : "";
        if (code.length < 20 || code.length > 100 || !validEmail(b.email) || !validPassword(b.password)) throw bad("Нужны действующий код, почта и пароль не короче 10 символов.");
        const email = normEmail(b.email);
        if (!isAllowedFamilyEmail(email)) throw new HttpError(403, "Этот адрес электронной почты не включён в список разрешённых участников семьи.");
        const tokenHash = await hmac(env.SESSION_SECRET, "family-invite:" + code);
        const invite = await env.DB.prepare("SELECT token_hash,email FROM family_invitations WHERE token_hash=? AND used_at IS NULL AND expires_at>?").bind(tokenHash, nowIso()).first();
        if (!invite || (invite.email && normEmail(invite.email) !== email)) throw new HttpError(403, "Приглашение недействительно, уже использовано или предназначено для другой почты.");
        const existing = await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
        if (existing) throw new HttpError(409, "Аккаунт с этой почтой уже существует. Войди в него.");
        const p = await hashPassword(b.password), uid = uuid();
        // Reserve the one-time invitation first. used_by references users(id), so it
        // must remain NULL until the new user row exists (otherwise D1 FK fails).
        const claimed = await env.DB.prepare("UPDATE family_invitations SET used_at=?,used_by=NULL WHERE token_hash=? AND used_at IS NULL AND expires_at>? RETURNING token_hash").bind(nowIso(), tokenHash, nowIso()).first();
        if (!claimed) throw new HttpError(409, "Это приглашение уже использовано.");
        try {
          await env.DB.batch([
            env.DB.prepare("INSERT INTO users(id,email,password_hash,password_salt,password_iter,email_verified,status) VALUES(?,?,?,?,?,0,'active')").bind(uid,email,p.hash,p.salt,p.iter),
            env.DB.prepare("INSERT INTO user_roles(user_id,role,updated_at) VALUES(?,'user',?)").bind(uid,nowIso())
          ]);
          await env.DB.prepare("UPDATE family_invitations SET used_by=? WHERE token_hash=? AND used_at IS NOT NULL AND used_by IS NULL").bind(uid,tokenHash).run();
        } catch (e) {
          await env.DB.prepare("UPDATE family_invitations SET used_at=NULL,used_by=NULL WHERE token_hash=? AND used_at IS NOT NULL AND used_by IS NULL").bind(tokenHash).run();
          throw e;
        }
        return send({ok:true,message:"Семейный аккаунт создан. Теперь войди с почтой и паролем."},201);
      }

      // ===== регистрация и вход =====
      if (path === "/api/register" && m === "POST") {
        // Закрытая семейная сеть: создание аккаунтов только через одобренное владельцем приглашение.
        return send({ error: "Регистрация закрыта. Доступ выдаётся только по семейному приглашению." }, 403);
      }

      if (path === "/api/verify-email" && m === "POST") {
        await rateLimit(env, "ver:" + ip, 20, 900);
        const b = await readJson(req);
        if (!validEmail(b.email)) throw bad("Проверь почту.");
        if (!isAllowedFamilyEmail(b.email)) throw new HttpError(403, "Этот адрес электронной почты не включён в список разрешённых участников семьи.");
        const u = await env.DB.prepare("SELECT id,email,email_verified,status FROM users WHERE email=?").bind(normEmail(b.email)).first();
        if (!u || u.status !== "active" || !(await checkCode(env, u.id, "verify", b.code))) throw new HttpError(400, "Код неверный или устарел.");
        await env.DB.prepare("UPDATE users SET email_verified=1,updated_at=? WHERE id=?").bind(nowIso(), u.id).run();
        u.email_verified = 1;
        await maybeGrantOwner(env, u);
        return send({ token: await createSession(env, u.id, req), user: await publicUser(env, u) });
      }

      if (path === "/api/resend-code" && m === "POST") {
        await rateLimit(env, "resend:" + ip, 5, 900);
        const b = await readJson(req);
        if (validEmail(b.email) && mailEnabled(env)) {
          const u = await env.DB.prepare("SELECT id,email,email_verified FROM users WHERE email=? AND status='active'").bind(normEmail(b.email)).first();
          if (u && !u.email_verified) await issueCode(env, u.id, u.email, "verify");
        }
        return send({ ok: true, message: "Если такой аккаунт есть, мы отправили новый код." });
      }

      if (path === "/api/login" && m === "POST") {
        await rateLimit(env, "login:" + ip, 20, 600);
        const b = await readJson(req);
        if (!validEmail(b.email) || typeof b.password !== "string") throw bad("Проверь почту и пароль.");
        const email = normEmail(b.email);
        if (!isAllowedFamilyEmail(email)) throw new HttpError(403, "Доступ в PULSO разрешён только по утверждённым семейным адресам электронной почты.");
        await rateLimit(env, "loginmail:" + email, 8, 600);
        const u = await env.DB.prepare("SELECT id,email,password_hash,password_salt,password_iter,email_verified,status FROM users WHERE email=?").bind(email).first();
        const salt = u ? fromB64u(u.password_salt) : DUMMY_SALT;
        const hash = await pbkdf2(b.password.slice(0, 200), salt, Math.min((u && u.password_iter) || PBKDF2_ITER, PBKDF2_ITER));
        if (!u || u.status !== "active" || !safeEq(hash, u.password_hash)) throw new HttpError(401, "Неверная почта или пароль.");
        if (mailEnabled(env) && !u.email_verified) {
          await issueCode(env, u.id, u.email, "verify");
          throw new HttpError(403, "Сначала подтверди почту: мы отправили новый код.", { needsVerification: true });
        }
        return send({ token: await createSession(env, u.id, req), user: await publicUser(env, u) });
      }

      if (path === "/api/password/forgot" && m === "POST") {
        await rateLimit(env, "forgot:" + ip, 5, 900);
        const b = await readJson(req);
        if (!mailEnabled(env)) return send({ mailEnabled: false, message: "Почта не подключена. Используй код восстановления, который показали при регистрации." });
        if (validEmail(b.email)) {
          const u = await env.DB.prepare("SELECT id,email FROM users WHERE email=? AND status='active'").bind(normEmail(b.email)).first();
          if (u) await issueCode(env, u.id, u.email, "reset");
        }
        return send({ mailEnabled: true, message: "Если такой аккаунт есть, мы отправили код на почту." });
      }

      if (path === "/api/password/reset" && m === "POST") {
        await rateLimit(env, "reset:" + ip, 10, 900);
        const b = await readJson(req);
        if (!validEmail(b.email) || !validPassword(b.newPassword)) throw bad("Проверь почту и новый пароль (от 10 символов).");
        const u = await env.DB.prepare("SELECT id,email,recovery_hash FROM users WHERE email=? AND status='active'").bind(normEmail(b.email)).first();
        let ok = false, newRecovery = null;
        if (u) {
          if (mailEnabled(env)) ok = await checkCode(env, u.id, "reset", b.code);
          else {
            await rateLimit(env, "recmail:" + u.id, 5, 3600);
            const given = String(b.recoveryCode || "").trim().toUpperCase();
            ok = !!u.recovery_hash && safeEq(u.recovery_hash, await hmac(env.SESSION_SECRET, "rec:" + given));
            if (ok) newRecovery = (randomToken(9).replace(/[-_]/g, "x").toUpperCase().match(/.{1,5}/g) || []).join("-");
          }
        }
        if (!ok) throw new HttpError(400, "Код неверный или устарел.");
        const p = await hashPassword(b.newPassword);
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET password_hash=?,password_salt=?,password_iter=?,recovery_hash=COALESCE(?,recovery_hash),updated_at=? WHERE id=?")
            .bind(p.hash, p.salt, p.iter, newRecovery ? await hmac(env.SESSION_SECRET, "rec:" + newRecovery) : null, nowIso(), u.id),
          env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(u.id)
        ]);
        return send({ ok: true, recoveryCode: newRecovery, message: "Пароль изменён. Войди с новым паролем." });
      }

      if(path==="/api/push/public-key"&&m==="GET") return send({publicKey:VAPID_PUBLIC_KEY});
      // ===== дальше нужен вход =====
      const user = await authUser(env, req);
      if (!user) throw new HttpError(401, "Требуется вход.");
      if (m !== "GET") await rateLimit(env, "w:" + user.id, 240, 60);
      const st0 = () => modState(env);
      if(path==="/api/push/subscribe"&&m==="POST"){
        const b=await readJson(req), sub=b.subscription||b;
        if(!sub||typeof sub.endpoint!=="string"||!sub.endpoint.startsWith("https://")||!sub.keys||typeof sub.keys.p256dh!=="string"||typeof sub.keys.auth!=="string") throw bad("Некорректная push-подписка.");
        if(sub.endpoint.length>2048||sub.keys.p256dh.length>256||sub.keys.auth.length>256) throw bad("Подписка слишком большая.");
        let pushHost=""; try{pushHost=new URL(sub.endpoint).hostname}catch{throw bad("Некорректная push-подписка.")}
        if(!["fcm.googleapis.com","updates.push.services.mozilla.com","web.push.apple.com"].includes(pushHost)&&!pushHost.endsWith(".notify.windows.com")) throw bad("Некорректная push-подписка.");
        const id=uuid();
        await env.DB.prepare("INSERT INTO push_subscriptions(id,user_id,endpoint,p256dh,auth,expiration_time,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,p256dh=excluded.p256dh,auth=excluded.auth,expiration_time=excluded.expiration_time,updated_at=excluded.updated_at").bind(id,user.id,sub.endpoint,sub.keys.p256dh,sub.keys.auth,sub.expirationTime||null,nowIso()).run();
        return send({ok:true});
      }
      if(path==="/api/push/unsubscribe"&&m==="POST"){
        const b=await readJson(req);
        if(typeof b.endpoint!=="string") throw bad("Не указан endpoint.");
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint=? AND user_id=?").bind(b.endpoint,user.id).run();
        return send({ok:true});
      }
      if(path==="/api/push/test"&&m==="POST"){
        ctx.waitUntil(sendPushToUser(env,user.id,{title:"PULSO",body:"Уведомления подключены.",tag:"pulso-test",url:"./"}));
        return send({ok:true});
      }

      if (path === "/api/invitations" && m === "POST") {
        if ((await st0()).rank(user.id) !== 5) throw new HttpError(403, "Приглашения может создавать только OWNER.");
        await rateLimit(env, "invite-create:" + user.id, 20, 3600);
        const b = await readJson(req);
        const email = b.email == null || b.email === "" ? null : (validEmail(b.email) ? normEmail(b.email) : null);
        if (b.email && !email) throw bad("Некорректная почта.");
        const code = randomToken(32), tokenHash = await hmac(env.SESSION_SECRET, "family-invite:" + code);
        const days = Math.min(14, Math.max(1, Number(b.days) || 7));
        const expires = new Date(Date.now()+days*86400000).toISOString();
        await env.DB.prepare("INSERT INTO family_invitations(token_hash,email,created_by,expires_at) VALUES(?,?,?,?)").bind(tokenHash,email,user.id,expires).run();
        await env.DB.prepare("INSERT INTO moderation_actions(id,actor_id,action_type,target_id,note) VALUES(?,?,?,?,?)").bind(uuid(),user.id,"family_invite_created",email||"any-family-email",expires).run();
        return send({code,email,expiresAt:expires,uses:1},201);
      }
      if (path === "/api/invitations" && m === "GET") {
        if ((await st0()).rank(user.id) !== 5) throw new HttpError(403, "Только OWNER может просматривать приглашения.");
        const rows=(await env.DB.prepare("SELECT email,created_at,expires_at,used_at,used_by FROM family_invitations ORDER BY created_at DESC LIMIT 100").all()).results||[];
        return send(rows);
      }
      if (path === "/api/invitations/revoke" && m === "POST") {
        if ((await st0()).rank(user.id) !== 5) throw new HttpError(403, "Только OWNER может отзывать приглашения.");
        const b=await readJson(req);
        if(typeof b.code!=="string"||!b.code) throw bad("Не указан код.");
        const tokenHash=await hmac(env.SESSION_SECRET,"family-invite:"+b.code.trim());
        await env.DB.prepare("DELETE FROM family_invitations WHERE token_hash=? AND used_at IS NULL").bind(tokenHash).run();
        return send({ok:true});
      }

      if (path === "/api/logout" && m === "POST") {
        await env.DB.prepare("DELETE FROM sessions WHERE id=?").bind(user.sid).run();
        return send({ ok: true });
      }
      if (path === "/api/me" && m === "GET") {
        const ownerId = await getOwnerId(env);
        return send({ user: await publicUser(env, user), ownerClaimable: !ownerId && normEmail(user.email) === ownerEmail(env) && !mailEnabled(env) && !!env.OWNER_SETUP_CODE });
      }
      if (path === "/api/owner/claim" && m === "POST") {
        await rateLimit(env, "claim:" + user.id, 5, 3600);
        const b = await readJson(req);
        if (!env.OWNER_SETUP_CODE || typeof b.code !== "string" || !safeEq(b.code, env.OWNER_SETUP_CODE)) throw new HttpError(403, "Неверный код владельца.");
        if (!(await claimOwner(env, user))) throw new HttpError(403, "Роль владельца недоступна для этого аккаунта.");
        return send({ ok: true, user: await publicUser(env, user) });
      }
      if (path === "/api/password/change" && m === "POST") {
        const b = await readJson(req);
        if (!validPassword(b.newPassword) || typeof b.password !== "string") throw bad("Новый пароль — от 10 символов.");
        const u = await env.DB.prepare("SELECT password_hash,password_salt,password_iter FROM users WHERE id=?").bind(user.id).first();
        if (!safeEq(await pbkdf2(b.password.slice(0, 200), fromB64u(u.password_salt), Math.min(u.password_iter || PBKDF2_ITER, PBKDF2_ITER)), u.password_hash)) throw new HttpError(403, "Текущий пароль неверный.");
        const p = await hashPassword(b.newPassword);
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET password_hash=?,password_salt=?,password_iter=?,updated_at=? WHERE id=?").bind(p.hash, p.salt, p.iter, nowIso(), user.id),
          env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND id<>?").bind(user.id, user.sid)
        ]);
        return send({ ok: true });
      }
      if (path === "/api/account" && m === "DELETE") {
        const b = await readJson(req);
        const u = await env.DB.prepare("SELECT password_hash,password_salt,password_iter FROM users WHERE id=?").bind(user.id).first();
        if (!safeEq(await pbkdf2(String(b.password || "").slice(0, 200), fromB64u(u.password_salt), Math.min(u.password_iter || PBKDF2_ITER, PBKDF2_ITER)), u.password_hash)) throw new HttpError(403, "Пароль неверный.");
        if ((await getOwnerId(env)) === user.id) throw new HttpError(403, "Владельца удалить нельзя.");
        // точный список: документы вида <коллекция>/<uid>, data/users/<uid>/..., pics/<uid>/...
        const mine = (await env.DB.prepare("SELECT path,parent FROM pulso_docs WHERE path LIKE ?1 OR path LIKE ?2 OR path LIKE ?3").bind("%/" + user.id, "data/users/" + user.id + "/%", "pics/" + user.id + "/%").all()).results || [];
        const targets = mine.filter(r => !r.path.startsWith("owner/"));
        const parents = [...new Set(targets.map(r => r.parent))];
        const stmts = targets.map(r => env.DB.prepare("DELETE FROM pulso_docs WHERE path=?").bind(r.path));
        parents.forEach(p => stmts.push(env.DB.prepare("INSERT INTO collection_rev(name,rev) VALUES(?,1) ON CONFLICT(name) DO UPDATE SET rev=rev+1").bind(p)));
        stmts.push(env.DB.prepare("DELETE FROM users WHERE id=?").bind(user.id));
        await env.DB.batch(stmts);
        return send({ ok: true });
      }

      // ===== документы приложения (с проверкой прав на сервере) =====
      if (path === "/api/sync" && m === "GET") {
        const names = (q.get("names") || "").split(",").filter(Boolean).slice(0, 30);
        names.forEach(parseCollection);
        const out = {};
        if (names.length) {
          const rows = (await env.DB.prepare(`SELECT name,rev FROM collection_rev WHERE name IN (${names.map(() => "?").join(",")})`).bind(...names).all()).results || [];
          names.forEach(n => (out[n] = 0)); rows.forEach(r => (out[r.name] = r.rev));
        }
        return send({ revs: out });
      }
      if (path === "/api/collections" && m === "GET") {
        const name = q.get("name") || "", parts = parseCollection(name);
        const rank = (await st0()).rank(user.id);
        const rev = (await env.DB.prepare("SELECT rev FROM collection_rev WHERE name=?").bind(name).first())?.rev || 0;
        const rows = (await env.DB.prepare("SELECT path,data,updated_at FROM pulso_docs WHERE parent=? ORDER BY path LIMIT 5000").bind(name).all()).results || [];
        const docs = [];
        for (const r of rows) {
          if (!canRead(r.path.split("/"), user.id, rank)) continue;
          let d = {}; try { d = JSON.parse(r.data); } catch {}
          docs.push({ path: r.path, data: d, updatedAt: r.updated_at });
        }
        return send({ rev, docs });
      }
      if (path === "/api/docs" && m === "GET") {
        const parts = parsePath(q.get("path") || "");
        const rank = (await st0()).rank(user.id);
        if (!canRead(parts, user.id, rank)) return send({ exists: false, path: parts.join("/") });
        const row = await env.DB.prepare("SELECT path,data,updated_at FROM pulso_docs WHERE path=?").bind(parts.join("/")).first();
        return send(row ? { exists: true, path: row.path, data: JSON.parse(row.data), updatedAt: row.updated_at } : { exists: false, path: parts.join("/") });
      }
      if (path === "/api/docs" && m === "PUT") {
        const b = await readJson(req);
        const parts = parsePath(b.path);
        if (!b.data || typeof b.data !== "object" || Array.isArray(b.data)) throw bad("Некорректный документ.");
        await writeDoc(env, user, req, parts, b.data);
        return send({ ok: true, path: parts.join("/") });
      }
      if (path === "/api/docs" && m === "DELETE") {
        const parts = parsePath(q.get("path") || "");
        const st = await st0();
        if (!(parts[1] === user.id || st.rank(user.id) === 5)) throw new HttpError(403, "Можно удалять только свои данные.");
        if (parts[0] === "owner" && ["info","admins"].includes(parts[1])) throw new HttpError(403, "Служебные данные владельца удалять нельзя.");
        await writeDoc(env, user, req, parts, null);
        return send({ ok: true });
      }

      // ===== PULSO private calls / Cloudflare RealtimeKit =====
      const rtk = async (method, endpoint, body) => {
        if (!env.REALTIME_API_TOKEN || !env.REALTIME_APP_ID || !env.CLOUDFLARE_ACCOUNT_ID) throw new HttpError(503,"Звонки не подключены: не настроены секреты RealtimeKit.");
        const resp=await fetch("https://api.cloudflare.com/client/v4/accounts/"+env.CLOUDFLARE_ACCOUNT_ID+"/realtime/kit/"+env.REALTIME_APP_ID+endpoint,{method,headers:{"Authorization":"Bearer "+env.REALTIME_API_TOKEN,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});
        const data=await resp.json().catch(()=>({}));
        if(!resp.ok||data.success===false) throw new HttpError(502,"Сервис звонков вернул ошибку.");
        return data.result||{};
      };
      if(path==="/api/calls/start"&&m==="POST"){
        const b=await readJson(req),peer=String(b.recipientId||""),type=b.type==="video"?"video":"audio";
        if(!peer||peer===user.id) throw bad("Некорректный собеседник.");
        if((await st0()).banned.has(user.id)) throw new HttpError(403,"Аккаунт ограничен модераторами.");
        if(!(await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(peer).first())) throw new HttpError(404,"Пользователь не найден.");
        if(await env.DB.prepare("SELECT 1 FROM user_blocks WHERE (blocker_id=?1 AND blocked_id=?2) OR (blocker_id=?2 AND blocked_id=?1) LIMIT 1").bind(user.id,peer).first()) throw new HttpError(403,"Звонок недоступен.");
        if(await env.DB.prepare("SELECT id FROM calls WHERE (status='accepted' OR (status='ringing' AND created_at>datetime('now','-2 minutes'))) AND (caller_id IN (?,?) OR recipient_id IN (?,?)) LIMIT 1").bind(user.id,peer,user.id,peer).first()) throw new HttpError(409,"Один из участников уже разговаривает.");
        const meeting=await rtk("POST","/meetings",{title:"PULSO private call"});
        if(!meeting.id) throw new HttpError(502,"Не удалось создать комнату звонка.");
        const callId=uuid(), profile=await env.DB.prepare("SELECT json_extract(data,'$.nick') nick FROM pulso_docs WHERE path=?").bind("profiles/"+user.id).first();
        const p=await rtk("POST","/meetings/"+meeting.id+"/participants",{name:profile?.nick||"Участник",preset_name:"group_call_host",custom_participant_id:user.id});
        const token=p.token||p.authToken;if(!token) throw new HttpError(502,"Не получен токен участника.");
        await env.DB.prepare("INSERT INTO calls(id,caller_id,recipient_id,meeting_id,call_type,status) VALUES(?,?,?,?,?,'ringing')").bind(callId,user.id,peer,meeting.id,type).run();
        ctx.waitUntil(sendPushToUser(env,peer,{title:"Входящий "+(type==="video"?"видеозвонок":"аудиозвонок"),body:(profile?.nick||"Участник")+" звонит тебе",tag:"pulso-call-"+callId,url:"./"}));
        return send({callId,meetingId:meeting.id,token,type,peerId:peer},201);
      }
      if(path==="/api/calls/incoming"&&m==="GET"){
        return send((await env.DB.prepare("SELECT c.id,c.caller_id,c.call_type,c.created_at,COALESCE(json_extract(d.data,'$.nick'),'Участник') nick FROM calls c LEFT JOIN pulso_docs d ON d.path='profiles/'||c.caller_id WHERE c.recipient_id=? AND c.status='ringing' AND c.created_at>datetime('now','-2 minutes') ORDER BY c.created_at DESC LIMIT 5").bind(user.id).all()).results||[]);
      }
      if(path==="/api/calls/accept"&&m==="POST"){
        const b=await readJson(req),call=await env.DB.prepare("SELECT * FROM calls WHERE id=? AND recipient_id=? AND status='ringing' AND created_at>datetime('now','-2 minutes')").bind(String(b.callId||""),user.id).first();
        if(!call) throw new HttpError(404,"Вызов уже завершён.");
        const profile=await env.DB.prepare("SELECT json_extract(data,'$.nick') nick FROM pulso_docs WHERE path=?").bind("profiles/"+user.id).first();
        const p=await rtk("POST","/meetings/"+call.meeting_id+"/participants",{name:profile?.nick||"Участник",preset_name:"group_call_participant",custom_participant_id:user.id});
        const token=p.token||p.authToken;if(!token) throw new HttpError(502,"Не получен токен участника.");
        await env.DB.prepare("UPDATE calls SET status='accepted',updated_at=? WHERE id=? AND status='ringing'").bind(nowIso(),call.id).run();
        return send({callId:call.id,meetingId:call.meeting_id,token,type:call.call_type,peerId:call.caller_id});
      }
      if(path==="/api/calls/decline"&&m==="POST"){const b=await readJson(req);await env.DB.prepare("UPDATE calls SET status='declined',updated_at=?,ended_at=? WHERE id=? AND recipient_id=? AND status='ringing'").bind(nowIso(),nowIso(),String(b.callId||""),user.id).run();return send({ok:true});}
      if(path==="/api/calls/end"&&m==="POST"){const b=await readJson(req);await env.DB.prepare("UPDATE calls SET status='ended',updated_at=?,ended_at=? WHERE id=? AND (caller_id=? OR recipient_id=?) AND status IN ('ringing','accepted')").bind(nowIso(),nowIso(),String(b.callId||""),user.id,user.id).run();return send({ok:true});}

      // ===== поиск людей =====
      if (path === "/api/users" && m === "GET") {
        const term = (q.get("q") || "").trim().slice(0, 40);
        if (term.length < 2) return send([]);
        const like = "%" + term.replace(/[\\%_]/g, c => "\\" + c) + "%";
        const rows = (await env.DB.prepare(
          `SELECT substr(d.path,10) AS id, json_extract(d.data,'$.nick') AS nick, json_extract(d.data,'$.hue') AS hue, json_extract(d.data,'$.bio') AS bio
           FROM pulso_docs d JOIN users u ON u.id=substr(d.path,10)
           WHERE d.parent='profiles' AND u.status='active' AND substr(d.path,10)<>?
             AND (json_extract(d.data,'$.nick') LIKE ? ESCAPE '\\' OR json_extract(d.data,'$.handle') LIKE ? ESCAPE '\\') LIMIT 30`
        ).bind(user.id, like, like).all()).results || [];
        return send(rows);
      }

      // ===== личные сообщения =====
      if (path === "/api/messages/inbox" && m === "GET") {
        const rows = (await env.DB.prepare(
          "SELECT id,sender_id,recipient_id,body,read_at,created_at FROM messages WHERE sender_id=?1 OR recipient_id=?1 ORDER BY created_at DESC LIMIT 1500"
        ).bind(user.id).all()).results || [];
        const blocks = (await env.DB.prepare("SELECT blocked_id FROM user_blocks WHERE blocker_id=?").bind(user.id).all()).results || [];
        return send({ messages: rows.reverse(), blocked: blocks.map(b => b.blocked_id) });
      }
      if (path === "/api/messages" && m === "POST") {
        await rateLimit(env, "msg:" + user.id, 40, 60);
        const b = await readJson(req);
        const peer = typeof b.recipientId === "string" ? b.recipientId : "", body = typeof b.body === "string" ? b.body.trim() : "";
        if (!peer || peer === user.id || !body || body.length > 2000) throw bad("Проверь получателя и текст сообщения.");
        if (textGate({body})) throw new HttpError(400, "Сообщение не отправлено: текст нарушает правила семейной сети.");
        if ((await st0()).banned.has(user.id)) throw new HttpError(403, "Аккаунт ограничен модераторами.");
        const target = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(peer).first();
        if (!target) throw new HttpError(404, "Пользователь не найден.");
        const blocked = await env.DB.prepare("SELECT 1 FROM user_blocks WHERE (blocker_id=?1 AND blocked_id=?2) OR (blocker_id=?2 AND blocked_id=?1) LIMIT 1").bind(user.id, peer).first();
        if (blocked) throw new HttpError(403, "Отправка сообщений этому пользователю недоступна.");
        const id = uuid();
        await env.DB.batch([
          env.DB.prepare("INSERT INTO messages(id,sender_id,recipient_id,body) VALUES(?,?,?,?)").bind(id, user.id, peer, body),
          env.DB.prepare("INSERT INTO notifications(id,user_id,actor_id,type,title,body) VALUES(?,?,?,'message','Новое сообщение','Тебе пришло личное сообщение.')").bind(uuid(), peer, user.id)
        ]);
        const senderProfile=await env.DB.prepare("SELECT json_extract(data,'$.nick') nick FROM pulso_docs WHERE path=?").bind("profiles/"+user.id).first();
        ctx.waitUntil(sendPushToUser(env,peer,{title:senderProfile?.nick||"Новое сообщение",body:body.slice(0,120),tag:"pulso-message-"+id,url:"./"}));
        return send(await env.DB.prepare("SELECT id,sender_id,recipient_id,body,read_at,created_at FROM messages WHERE id=?").bind(id).first(), 201);
      }
      if (path === "/api/messages/read" && m === "POST") {
        const b = await readJson(req);
        if (typeof b.senderId !== "string") throw bad("Не указан собеседник.");
        await env.DB.prepare("UPDATE messages SET read_at=COALESCE(read_at,?) WHERE sender_id=? AND recipient_id=?").bind(nowIso(), b.senderId, user.id).run();
        return send({ ok: true });
      }
      if (path === "/api/messages/unread" && m === "GET") {
        const r = await env.DB.prepare("SELECT count(*) n FROM messages WHERE recipient_id=? AND read_at IS NULL").bind(user.id).first();
        return send({ unread: r.n });
      }

      // ===== блокировки =====
      if (path === "/api/blocks" && (m === "POST" || m === "DELETE")) {
        const b = await readJson(req);
        if (typeof b.userId !== "string" || b.userId === user.id) throw bad("Некорректный пользователь.");
        if (m === "POST" && !(await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(b.userId).first())) throw new HttpError(404, "Пользователь не найден.");
        if (m === "POST") await env.DB.prepare("INSERT OR IGNORE INTO user_blocks(blocker_id,blocked_id) VALUES(?,?)").bind(user.id, b.userId).run();
        else await env.DB.prepare("DELETE FROM user_blocks WHERE blocker_id=? AND blocked_id=?").bind(user.id, b.userId).run();
        return send({ ok: true });
      }

      // ===== жалобы из личных сообщений и на профили =====
      if (path === "/api/reports" && m === "POST") {
        await rateLimit(env, "rep:" + user.id, 10, 3600);
        const b = await readJson(req);
        const reasons = ["spam", "harassment", "hate", "nudity", "impersonation", "other"];
        if (!["profile", "message", "post", "comment"].includes(b.targetType) || typeof b.targetId !== "string" || !b.targetId || !reasons.includes(b.reason)) throw bad("Проверь данные жалобы.");
        const id = uuid();
        await env.DB.prepare("INSERT INTO reports(id,reporter_id,target_type,target_id,reason,details) VALUES(?,?,?,?,?,?)")
          .bind(id, user.id, b.targetType, b.targetId.slice(0, 200), b.reason, String(b.details || "").slice(0, 500)).run();
        return send({ id }, 201);
      }
      if (path === "/api/moderation/reports" && m === "GET") {
        if ((await st0()).rank(user.id) < 1) throw new HttpError(403, "Недостаточно прав.");
        const rows = (await env.DB.prepare("SELECT id,reporter_id,target_type,target_id,reason,details,status,moderation_note,created_at,reviewed_at FROM reports ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END,created_at DESC LIMIT 200").all()).results || [];
        return send(rows);
      }
      const resolve = path.match(/^\/api\/moderation\/reports\/([^/]+)$/);
      if (resolve && m === "POST") {
        if ((await st0()).rank(user.id) < 1) throw new HttpError(403, "Недостаточно прав.");
        const b = await readJson(req);
        if (!["resolved", "dismissed"].includes(b.status)) throw bad("Некорректный статус.");
        const note = String(b.note || "").slice(0, 500);
        await env.DB.batch([
          env.DB.prepare("UPDATE reports SET status=?,reviewed_by=?,moderation_note=?,reviewed_at=? WHERE id=?").bind(b.status, user.id, note, nowIso(), resolve[1]),
          env.DB.prepare("INSERT INTO moderation_actions(id,actor_id,action_type,target_id,note) VALUES(?,?,?,?,?)").bind(uuid(), user.id, "report_" + b.status, resolve[1], note)
        ]);
        return send({ ok: true });
      }
      if (path === "/api/moderation/log" && m === "GET") {
        if ((await st0()).rank(user.id) < 1) throw new HttpError(403, "Недостаточно прав.");
        return send((await env.DB.prepare("SELECT id,actor_id,action_type,target_id,note,created_at FROM moderation_actions ORDER BY created_at DESC LIMIT 200").all()).results || []);
      }

      throw new HttpError(404, "Маршрут не найден.");
    } catch (e) {
      if (e instanceof HttpError) return reply({ error: e.message, ...(e.extra || {}) }, e.status, cors);
      console.error("PULSO API error:", e && e.stack || e);
      return reply({ error: "Внутренняя ошибка сервера. Попробуй позже." }, 500, cors);
    }
  }
};

async function publicUser(env, u) {
  const st = await modState(env);
  const rank = st.rank(u.id);
  return { id: u.id, email: u.email, emailVerified: !!u.email_verified, role: RANK_NAMES[rank], isOwner: rank === 5 };
}
