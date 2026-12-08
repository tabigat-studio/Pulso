// Тест пути «с почтой»: поднимает фальшивый почтовый сервер и проверяет, что письма реально уходят и коды работают.
import http from "node:http";
const BASE = process.env.API || "http://127.0.0.1:8798", MAILPORT = 8797;
const mails = [];
http.createServer((req, res) => { let b = ""; req.on("data", c => b += c); req.on("end", () => { mails.push({ auth: req.headers.authorization, ...JSON.parse(b) }); res.end("{}"); }); }).listen(MAILPORT);
let pass = 0, failN = 0; const ok = (n, c, e = "") => { c ? pass++ : failN++; console.log((c ? "PASS " : "FAIL ") + n + (c ? "" : " " + e)); };
const call = async (m, p, b, t) => { const r = await fetch(BASE + p, { method: m, headers: { "content-type": "application/json", Origin: "http://localhost:3000", ...(t ? { Authorization: "Bearer " + t } : {}) }, body: b ? JSON.stringify(b) : undefined }); return { s: r.status, j: await r.json().catch(() => ({})) }; };
const lastCode = () => (mails.at(-1).text.match(/\b(\d{6})\b/) || [])[1];
const PW = "correct-horse-battery";

const h = await call("GET", "/api/health"); ok("почта включена", h.j.mail === true);
const r = await call("POST", "/api/register", { email: "malyuskinyt@gmail.com", password: PW });
ok("регистрация требует подтверждения, токена нет", r.s === 201 && r.j.needsVerification && !r.j.token, JSON.stringify(r.j));
ok("письмо реально отправлено через почтовый API", mails.length === 1 && mails[0].to[0] === "malyuskinyt@gmail.com" && mails[0].auth === "Bearer test-key" && /\d{6}/.test(mails[0].text));
ok("вход до подтверждения запрещён", (await call("POST", "/api/login", { email: "malyuskinyt@gmail.com", password: PW })).s === 403);
ok("неверный код", (await call("POST", "/api/verify-email", { email: "malyuskinyt@gmail.com", code: "000000" })).s === 400);
const code = lastCode(); // после попытки входа ушёл новый код
const v = await call("POST", "/api/verify-email", { email: "malyuskinyt@gmail.com", code });
ok("верный код подтверждает почту и даёт сессию", v.s === 200 && !!v.j.token, JSON.stringify(v.j));
ok("владелец получает OWNER ТОЛЬКО после подтверждения почты", v.j.user.isOwner === true && v.j.user.emailVerified === true);
ok("код одноразовый", (await call("POST", "/api/verify-email", { email: "malyuskinyt@gmail.com", code })).s === 400);

const b = await call("POST", "/api/register", { email: "bob@example.com", password: PW });
ok("обычный пользователь тоже получает письмо", mails.at(-1).to[0] === "bob@example.com");
let bad = 0; for (let i = 0; i < 6; i++) bad = (await call("POST", "/api/verify-email", { email: "bob@example.com", code: "11111" + i })).s;
ok("после 5 неверных попыток настоящий код блокируется", (await call("POST", "/api/verify-email", { email: "bob@example.com", code: lastCode() })).s === 400);
await call("POST", "/api/resend-code", { email: "bob@example.com" });
const bv = await call("POST", "/api/verify-email", { email: "bob@example.com", code: lastCode() });
ok("повторная отправка кода работает", bv.s === 200 && bv.j.user.role === "user" && !bv.j.user.isOwner);

const n = mails.length;
await call("POST", "/api/password/forgot", { email: "bob@example.com" });
ok("письмо для сброса отправлено", mails.length === n + 1 && /смены пароля/i.test(mails.at(-1).subject + mails.at(-1).text));
const n2 = mails.length;
const unknown = await call("POST", "/api/password/forgot", { email: "nobody@example.com" });
ok("неизвестная почта: тот же ответ, письма нет", unknown.s === 200 && mails.length === n2);
ok("сброс с неверным кодом", (await call("POST", "/api/password/reset", { email: "bob@example.com", code: "123456", newPassword: "another-pass-123" })).s === 400);
const rs = await call("POST", "/api/password/reset", { email: "bob@example.com", code: lastCode(), newPassword: "another-pass-123" });
ok("сброс пароля по коду из письма", rs.s === 200);
ok("вход с новым паролем", (await call("POST", "/api/login", { email: "bob@example.com", password: "another-pass-123" })).s === 200);
ok("старая сессия отозвана", (await call("GET", "/api/me", null, bv.j.token)).s === 401);
console.log(`\nИтог: ${pass} PASS, ${failN} FAIL`); process.exit(failN ? 1 : 0);
