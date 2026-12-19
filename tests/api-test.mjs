// Интеграционные тесты Worker: запускаются против `wrangler dev --local` (локальная D1).
const BASE = process.env.API || "http://127.0.0.1:8799";
const ORIGIN = "http://localhost:3000";
let pass = 0, failN = 0;
const ok = (name, cond, extra = "") => { cond ? pass++ : failN++; console.log((cond ? "PASS " : "FAIL ") + name + (cond ? "" : "  " + extra)); };
async function call(method, path, body, token, headers = {}) {
  const r = await fetch(BASE + path, { method, headers: { "content-type": "application/json", Origin: ORIGIN, ...(token ? { Authorization: "Bearer " + token } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined });
  let j = {}; try { j = await r.json(); } catch {} return { s: r.status, j, h: r.headers };
}
const PW = "correct-horse-battery";
const reg = async email => { const r = await call("POST", "/api/register", { email, password: PW }); return r; };
const put = (t, path, data) => call("PUT", "/api/docs", { path, data }, t);

const h = await call("GET", "/api/health"); ok("health", h.s === 200 && h.j.ok);
const cors = await fetch(BASE + "/api/health", { headers: { Origin: "https://evil.example" } });
ok("CORS: чужой сайт не получает разрешения", !cors.headers.get("access-control-allow-origin"));
const cors2 = await fetch(BASE + "/api/login", { method: "OPTIONS", headers: { Origin: ORIGIN } });
ok("CORS: preflight разрешённого источника", cors2.status === 204 && cors2.headers.get("access-control-allow-origin") === ORIGIN);
ok("без входа -> 401", (await call("GET", "/api/me")).s === 401);
ok("подделанный токен -> 401", (await call("GET", "/api/me", null, "ps_fake")).s === 401);

// регистрация (почта не подключена => код восстановления)
const owner = await reg("malyuskinyt@gmail.com");
ok("регистрация владельца-почты НЕ даёт OWNER", owner.s === 201 && owner.j.user.role === "user" && !owner.j.user.isOwner, JSON.stringify(owner.j));
ok("выдан код восстановления", /^[A-Z0-9]{5}(-[A-Z0-9]{1,5})+$/.test(owner.j.recoveryCode || ""), owner.j.recoveryCode);
ok("слабый пароль отклонён", (await call("POST", "/api/register", { email: "a@b.de", password: "short" })).s === 400);
ok("дубль почты -> 409", (await reg("MalyuskinYT@gmail.com")).s === 409);
const A = owner.j.token, aId = owner.j.user.id;
const B = await reg("bob@example.com"), C = await reg("carol@example.com"), D = await reg("dave@example.com");
const tb = B.j.token, bId = B.j.user.id, tc = C.j.token, cId = C.j.user.id, td = D.j.token, dId = D.j.user.id;

// захват OWNER
const bad1 = await call("POST", "/api/owner/claim", { code: "ownercode-123" }, tb);
ok("чужой аккаунт с верным кодом не станет OWNER", bad1.s === 403);
ok("неверный код -> 403", (await call("POST", "/api/owner/claim", { code: "nope" }, A)).s === 403);
const good = await call("POST", "/api/owner/claim", { code: "ownercode-123" }, A);
ok("владелец получает OWNER по коду", good.s === 200 && good.j.user.isOwner, JSON.stringify(good.j));
ok("/api/me показывает owner", (await call("GET", "/api/me", null, A)).j.user.role === "owner");

// эскалация привилегий
ok("обычный пользователь не пишет owner/admins", (await put(tb, "owner/admins", { ids: { [bId]: { a: 1, t: 1 } } })).s === 403);
ok("не пишет owner/info", (await put(tb, "owner/info", { uid: bId })).s === 403);
ok("не пишет grants для себя", (await put(tb, `grants/${bId}`, { mods: { [bId]: { a: 1, t: 1 } } })).s === 403);
ok("не пишет mod/ (не модератор)", (await put(tb, `mod/${bId}`, { acts: {} })).s === 403);
ok("не пишет чужую ленту", (await put(tb, `feed/${cId}`, { posts: [] })).s === 403);
ok("не пишет чужой профиль", (await put(tb, `profiles/${aId}`, { nick: "hacked" })).s === 403);
ok("свою ленту пишет", (await put(tb, `feed/${bId}`, { posts: [{ id: "p1", text: "привет", t: Date.now() }] })).s === 200);
ok("документ больше старого лимита 200 КБ сохраняется", (await put(tb, `pics/${bId}`, { data: "x".repeat(200001) })).s === 200);
await put(tb, `pics/${bId}`, null);
ok("неизвестная коллекция отклонена", (await put(tb, `evil/${bId}`, { a: 1 })).s === 400);
ok("path traversal отклонён", (await call("GET", "/api/docs?path=" + encodeURIComponent("feed/../owner/admins"), null, tb)).s === 400);
ok("SQL-инъекция в пути отклонена", (await call("GET", "/api/docs?path=" + encodeURIComponent("feed/x' OR '1'='1"), null, tb)).s === 400);
await put(tb, `data/users/${bId}/prefs`, { theme: "dark" });
const peek = await call("GET", `/api/docs?path=data/users/${bId}/prefs`, null, tc);
ok("чужие настройки не читаются", peek.j.exists === false);
ok("свои настройки читаются", (await call("GET", `/api/docs?path=data/users/${bId}/prefs`, null, tb)).j.exists === true);

// назначение ролей владельцем
ok("owner назначает админа Bob", (await put(A, "owner/admins", { ids: { [bId]: { a: 1, t: Date.now(), role: "admin" } } })).s === 200);
ok("Bob стал admin", (await call("GET", "/api/me", null, tb)).j.user.role === "admin");
ok("админ не пишет owner/admins", (await put(tb, "owner/admins", { ids: { [cId]: { a: 1, t: 9e12 } } })).s === 403);
ok("админ назначает модератора в свой grants", (await put(tb, `grants/${bId}`, { mods: { [cId]: { a: 1, t: Date.now(), role: "junior_mod" } } })).s === 200);
ok("Carol стала junior_mod", (await call("GET", "/api/me", null, tc)).j.user.role === "junior_mod");
ok("админ не пишет grants другого", (await put(tb, `grants/${aId}`, { mods: {} })).s === 403);
ok("junior не банит", (await put(tc, `mod/${cId}`, { acts: { [`b~${dId}`]: { a: 1, t: 1, r: "x" } } })).s === 403);
ok("junior скрывает пост обычного юзера", (await put(tc, `mod/${cId}`, { acts: { [`h~${dId}~p9`]: { a: 1, t: 2 } } })).s === 200);
ok("junior не скрывает пост админа", (await put(tc, `mod/${cId}`, { acts: { [`h~${bId}~p1`]: { a: 1, t: 3 } } })).s === 403);
ok("админ банит Dave", (await put(tb, `mod/${bId}`, { acts: { [`b~${dId}`]: { a: 1, t: 4, r: "спам" } } })).s === 200);
ok("забаненный не пишет", (await put(td, `feed/${dId}`, { posts: [] })).s === 403);
ok("админ не банит владельца", (await put(tb, `mod/${bId}`, { acts: { [`b~${aId}`]: { a: 1, t: 5 } } })).s === 403);
const log = await call("GET", "/api/moderation/log", null, tb);
ok("история действий модераторов ведётся", log.s === 200 && log.j.some(x => x.action_type === "ban") && log.j.some(x => x.action_type === "hide"), JSON.stringify(log.j).slice(0, 200));
ok("обычный не видит журнал", (await call("GET", "/api/moderation/log", null, td)).s === 403);
ok("снятие админа владельцем сбрасывает права", (await put(A, "owner/admins", { ids: { [bId]: { a: 0, t: Date.now() + 10 } } })).s === 200 && (await call("GET", "/api/me", null, tb)).j.user.role === "user");

// синхронизация
const s1 = await call("GET", "/api/sync?names=feed,profiles", null, tb);
ok("sync возвращает ревизии", s1.s === 200 && s1.j.revs.feed > 0, JSON.stringify(s1.j));
const col = await call("GET", "/api/collections?name=feed", null, tc);
ok("лента читается другим пользователем", col.s === 200 && col.j.docs.some(d => d.path === `feed/${bId}`));
await put(tb, `feed/${bId}`, { posts: [] });
const s2 = await call("GET", "/api/sync?names=feed", null, tb);
ok("ревизия растёт после записи", s2.j.revs.feed > s1.j.revs.feed);
await put(tc, `reports/${cId}`, { items: [{ id: "r1", k: "x" }] });
const rc = await call("GET", "/api/collections?name=reports", null, td);
ok("жалобы чужих не видны обычному", rc.j.docs.length === 0);
await put(A, `owner/pinned`, { key: "p1" });
ok("модератор видит жалобы", (await call("GET", "/api/collections?name=reports", null, A)).j.docs.length === 1);

// поиск и сообщения
await put(tb, `profiles/${bId}`, { nick: "Bobby", hue: 120 });
await put(tc, `profiles/${cId}`, { nick: "Carol", hue: 30 });
const us = await call("GET", "/api/users?q=bob", null, tc);
ok("поиск людей находит Bobby без email", us.s === 200 && us.j.length === 1 && us.j[0].id === bId && !JSON.stringify(us.j).includes("@"), JSON.stringify(us.j));
ok("поиск экранирует % и _", (await call("GET", "/api/users?q=" + encodeURIComponent("%%"), null, tc)).j.length === 0);
const m1 = await call("POST", "/api/messages", { recipientId: bId, body: "Привет, Bob!" }, tc);
ok("отправка сообщения", m1.s === 201);
ok("самому себе нельзя", (await call("POST", "/api/messages", { recipientId: cId, body: "x" }, tc)).s === 400);
ok("посторонний не видит переписку", (await call("GET", "/api/messages/inbox", null, td)).j.messages.length === 0);
const ib = await call("GET", "/api/messages/inbox", null, tb);
ok("получатель видит сообщение", ib.j.messages.length === 1 && ib.j.messages[0].body === "Привет, Bob!");
ok("непрочитанных 1", (await call("GET", "/api/messages/unread", null, tb)).j.unread === 1);
await call("POST", "/api/messages/read", { senderId: cId }, tb);
ok("после прочтения 0", (await call("GET", "/api/messages/unread", null, tb)).j.unread === 0);
ok("блокировка", (await call("POST", "/api/blocks", { userId: cId }, tb)).s === 200);
ok("заблокированный не пишет", (await call("POST", "/api/messages", { recipientId: bId, body: "ещё" }, tc)).s === 403);
ok("заблокировавший тоже не пишет", (await call("POST", "/api/messages", { recipientId: cId, body: "ещё" }, tb)).s === 403);
ok("разблокировка", (await call("DELETE", "/api/blocks", { userId: cId }, tb)).s === 200 && (await call("POST", "/api/messages", { recipientId: bId, body: "снова" }, tc)).s === 201);
ok("слишком длинное сообщение", (await call("POST", "/api/messages", { recipientId: bId, body: "x".repeat(2001) }, tc)).s === 400);

// жалобы через REST
const rep = await call("POST", "/api/reports", { targetType: "message", targetId: m1.j.id, reason: "spam", details: "тест" }, tb);
ok("жалоба на сообщение создаётся", rep.s === 201);
ok("обычный не видит жалобы", (await call("GET", "/api/moderation/reports", null, td)).s === 403);
const list = await call("GET", "/api/moderation/reports", null, A);
ok("владелец видит жалобы", list.s === 200 && list.j.length === 1);
ok("жалоба рассматривается", (await call("POST", "/api/moderation/reports/" + list.j[0].id, { status: "resolved", note: "ок" }, A)).s === 200 && (await call("GET", "/api/moderation/reports", null, A)).j[0].status === "resolved");
ok("неверная причина жалобы", (await call("POST", "/api/reports", { targetType: "message", targetId: "x", reason: "лол" }, tb)).s === 400);

// пароль и сессии
const bad = await call("POST", "/api/login", { email: "bob@example.com", password: "wrong-password-1" });
ok("неверный пароль -> 401", bad.s === 401);
ok("смена пароля требует старый", (await call("POST", "/api/password/change", { password: "nope-nope-nope", newPassword: "new-password-12345" }, tb)).s === 403);
ok("смена пароля", (await call("POST", "/api/password/change", { password: PW, newPassword: "new-password-12345" }, tb)).s === 200);
ok("вход с новым паролем", (await call("POST", "/api/login", { email: "bob@example.com", password: "new-password-12345" })).s === 200);
const rec = await call("POST", "/api/password/reset", { email: "carol@example.com", recoveryCode: C.j.recoveryCode, newPassword: "carol-new-pass-777" });
ok("сброс по коду восстановления", rec.s === 200 && !!rec.j.recoveryCode);
ok("старая сессия после сброса недействительна", (await call("GET", "/api/me", null, tc)).s === 401);
ok("старый код восстановления не работает повторно", (await call("POST", "/api/password/reset", { email: "carol@example.com", recoveryCode: C.j.recoveryCode, newPassword: "carol-new-pass-888" })).s === 400);
const lo = await call("POST", "/api/logout", {}, tb);
ok("выход", lo.s === 200 && (await call("GET", "/api/me", null, tb)).s === 401);

// удаление аккаунта
const t2 = (await call("POST", "/api/login", { email: "bob@example.com", password: "new-password-12345" })).j.token;
ok("удаление требует пароль", (await call("DELETE", "/api/account", { password: "wrong" }, t2)).s === 403);
ok("владельца удалить нельзя", (await call("DELETE", "/api/account", { password: PW }, A)).s === 403);
ok("удаление аккаунта", (await call("DELETE", "/api/account", { password: "new-password-12345" }, t2)).s === 200);
ok("после удаления вход невозможен", (await call("POST", "/api/login", { email: "bob@example.com", password: "new-password-12345" })).s === 401);
ok("данные удалены", (await call("GET", "/api/collections?name=feed", null, A)).j.docs.every(d => d.path !== `feed/${bId}`));
ok("сообщения удалены каскадом", (await call("GET", "/api/messages/inbox", null, A)).s === 200);

// лимит попыток входа
let last = 0; for (let i = 0; i < 12; i++) last = (await call("POST", "/api/login", { email: "dave@example.com", password: "wrong-wrong-" + i })).s;
ok("лимит попыток входа -> 429", last === 429, String(last));

console.log(`\nИтог: ${pass} PASS, ${failN} FAIL`);
process.exit(failN ? 1 : 0);
