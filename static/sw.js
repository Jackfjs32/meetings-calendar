// Service worker: оболочка приложения + push-уведомления.
// Данные совещаний (/api/...) НЕ кэшируются — чтобы на устройстве не оставались конфиденциальные данные.
const CACHE = "meetings-shell-v4";
const SHELL = ["/", "/style.css?v=4", "/app.js?v=4", "/icon.svg", "/icon-192.png", "/badge-96.png", "/manifest.webmanifest"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE && k !== "meta").map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;
  // сеть в приоритете, кэш — если нет связи
  e.respondWith(
    fetch(e.request)
      .then((resp) => {
        const copy = resp.clone();
        caches.open(CACHE).then((c) => c.put(e.request, copy));
        return resp;
      })
      .catch(() => caches.match(e.request))
  );
});

// ---------------------------------------------------------------- push
// Push приходит без текста. Текст забираем с сервера по сессии пользователя:
// так содержимое не проходит через чужие push-серверы, а после выхода из аккаунта ничего не показывается.
async function getLastShown() {
  const r = await (await caches.open("meta")).match("/__last-notification");
  return r ? Number(await r.text()) || 0 : 0;
}
async function setLastShown(id) {
  await (await caches.open("meta")).put("/__last-notification", new Response(String(id)));
}

async function handlePush() {
  let items = null;
  try {
    const r = await fetch("/api/notifications?unread=1", { credentials: "same-origin", cache: "no-store" });
    if (r.ok) items = (await r.json()).items;
  } catch (e) { /* нет связи */ }

  const opts = { icon: "/icon-192.png", badge: "/badge-96.png", vibrate: [200, 100, 200], lang: "ru" };
  if (!items) {
    return self.registration.showNotification("Календарь совещаний", { ...opts, body: "Есть обновления. Откройте календарь.", tag: "generic" });
  }
  const last = await getLastShown();
  const fresh = items.filter((n) => n.id > last).slice(0, 4).reverse();
  if (!fresh.length) {
    if (items.length) return; // уже показано
    return self.registration.showNotification("Календарь совещаний", { ...opts, body: "Есть обновления", tag: "generic" });
  }
  await setLastShown(Math.max(...fresh.map((n) => n.id)));
  for (const n of fresh) {
    await self.registration.showNotification(n.title, {
      ...opts, body: n.body, tag: "n" + n.id, data: { day: n.day },
      requireInteraction: n.kind === "reminder",
    });
  }
}

self.addEventListener("push", (e) => e.waitUntil(handlePush()));

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const day = e.notification.data && e.notification.data.day;
  const url = day ? "/?day=" + encodeURIComponent(day) : "/";
  e.waitUntil((async () => {
    const list = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const c of list) {
      if (new URL(c.url).origin === location.origin && "focus" in c) {
        await c.focus();
        c.postMessage({ type: "open-day", day });
        return;
      }
    }
    return self.clients.openWindow(url);
  })());
});
