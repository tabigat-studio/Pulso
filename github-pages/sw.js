// PULSO: работает офлайн-оболочка и быстрая загрузка. Данные всегда берутся из сети.
const CACHE = "pulso-v8";
const SHELL = ["./", "index.html", "manifest.webmanifest", "icon-192.png", "icon-512.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))); self.clients.claim(); });
self.addEventListener("fetch", e => {
  const r = e.request;
  if (r.method !== "GET" || new URL(r.url).origin !== location.origin) return;
  e.respondWith(fetch(r).then(res => { if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(r, copy)); } return res; })
    .catch(() => caches.match(r).then(m => m || caches.match("index.html"))));
});

self.addEventListener("push", event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch { data = { body: event.data ? event.data.text() : "" }; }
  const title = data.title || "PULSO";
  const options = { body: data.body || "У тебя новое уведомление.", icon: "icon-192.png", badge: "icon-192.png", tag: data.tag || "pulso-notification", renotify: false, data: { url: data.url || "./" } };
  event.waitUntil(self.registration.showNotification(title, options));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  let target = new URL("./", self.location.origin).href; try { const u = new URL(event.notification.data && event.notification.data.url || "./", self.location.origin); if (u.origin === self.location.origin) target = u.href; } catch {}
  event.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true }).then(list => {
    for (const client of list) if (client.url.startsWith(self.location.origin) && "focus" in client) { client.navigate(target); return client.focus(); }
    return clients.openWindow(target);
  }));
});
