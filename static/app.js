"use strict";
// Календарь совещаний руководителя — клиентская часть.
// Безопасность: весь пользовательский текст вставляется через textContent (без innerHTML) — защита от XSS.

const state = {
  user: null,
  csrf: null,
  view: localStorage.getItem("view") || "day", // day | week | list
  cursor: todayStr(),
  meetings: [],
  search: "",
  menuOpen: false,
  modalOpen: false,
};

const STATUS = { planned: "Запланировано", moved: "Перенесено", cancelled: "Отменено", done: "Состоялось" };
const PRIORITY = { normal: "Обычная", high: "Высокая", low: "Низкая" };
const COLORS = { blue: "Синий", green: "Зелёный", red: "Красный", orange: "Оранжевый", yellow: "Жёлтый",
  purple: "Фиолетовый", teal: "Бирюзовый", pink: "Розовый", gray: "Серый" };
const ROLE = { owner: "Руководитель", editor: "Помощник", viewer: "Просмотр" };
const ROLE_HINT = { owner: "всё + сотрудники", editor: "добавляет и правит", viewer: "только смотрит" };
const ACTIONS = {
  login: "Вход", login_failed: "Неудачный вход", password_changed: "Смена пароля",
  meeting_created: "Совещание добавлено", meeting_updated: "Совещание изменено", meeting_deleted: "Совещание удалено",
  user_created: "Пользователь создан", user_updated: "Пользователь изменён", user_deleted: "Пользователь удалён",
};

// ---------------------------------------------------------------- утилиты
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
function pad(n) { return String(n).padStart(2, "0"); }
function toStr(d) { return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
function todayStr() { return toStr(new Date()); }
function parseDay(s) { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); }
function addDays(s, n) { const d = parseDay(s); d.setDate(d.getDate() + n); return toStr(d); }
function weekStart(s) { const d = parseDay(s); const wd = (d.getDay() + 6) % 7; d.setDate(d.getDate() - wd); return toStr(d); }
function fmtDay(s, opts) { return parseDay(s).toLocaleDateString("ru-RU", opts || { weekday: "long", day: "numeric", month: "long" }); }
function minutes(t) { const [a, b] = t.split(":").map(Number); return a * 60 + b; }
function dur(m) { const hh = Math.floor(m / 60), mm = m % 60; return (hh ? hh + " ч " : "") + (mm ? mm + " мин" : (hh ? "" : "0 мин")); }
function nowHM() { const d = new Date(); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; }
function canEdit() { return state.user && (state.user.role === "owner" || state.user.role === "editor"); }
function isOwner() { return state.user && state.user.role === "owner"; }

function toast(msg, isErr) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = "toast" + (isErr ? " err" : "");
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.hidden = true), 3500);
}

async function api(method, url, body) {
  const opts = { method, headers: {}, credentials: "same-origin", cache: "no-store" };
  if (method !== "GET") opts.headers["X-CSRF-Token"] = state.csrf || "";
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  let resp;
  try { resp = await fetch(url, opts); }
  catch { throw new Error("Нет связи с сервером"); }
  let data = {};
  try { data = await resp.json(); } catch { /* пусто */ }
  if (resp.status === 401 && url !== "/api/login") {
    state.user = null; renderLogin("Сессия истекла, войдите снова"); throw new Error("Требуется вход");
  }
  if (!resp.ok) { const e = new Error(data.error || "Ошибка " + resp.status); e.status = resp.status; throw e; }
  return data;
}

// ---------------------------------------------------------------- старт
async function boot() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
    // нажали на уведомление, а календарь уже открыт — переходим к нужному дню
    navigator.serviceWorker.addEventListener("message", (e) => {
      if (e.data && e.data.type === "open-day" && state.user) openDayFromNotification(e.data.day);
    });
  }
  // календарь открыт нажатием на уведомление: /?day=ГГГГ-ММ-ДД
  const qd = new URLSearchParams(location.search).get("day");
  if (qd && /^\d{4}-\d{2}-\d{2}$/.test(qd)) { state.cursor = qd; state.view = "day"; }
  if (location.search) history.replaceState(null, "", "/");
  try {
    const me = await api("GET", "/api/me");
    state.user = me.user; state.csrf = me.csrf;
    afterLogin();
  } catch (e) {
    if (!state.user) renderLogin();
  }
}

function afterLogin() {
  if (state.user.must_change_pw) return renderForcedPassword();
  renderShell();
  load();
}

// ---------------------------------------------------------------- вход
function renderLogin(message) {
  closeModal();
  const err = h("div", { class: "error" }, message || "");
  const u = h("input", { name: "username", autocomplete: "username", required: true, autocapitalize: "off", spellcheck: "false" });
  const p = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Войти");
  const form = h("form", { class: "auth-card", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = ""; btn.disabled = true;
    try {
      const r = await api("POST", "/api/login", { username: u.value, password: p.value });
      state.user = r.user; state.csrf = r.csrf; p.value = "";
      afterLogin();
    } catch (ex) { err.textContent = ex.message; btn.disabled = false; p.value = ""; p.focus(); }
  } },
    h("img", { class: "logo", src: "/icon.svg", alt: "" }),
    h("h1", {}, "Календарь совещаний"),
    h("p", {}, "Войдите под своей учётной записью"),
    h("label", { class: "field" }, "Логин", u),
    h("label", { class: "field" }, "Пароль", p),
    err, btn);
  document.getElementById("app").replaceChildren(h("div", { class: "auth-wrap" }, form));
  u.focus();
}

function passwordForm(onDone, intro) {
  const err = h("div", { class: "error" });
  const oldp = h("input", { type: "password", autocomplete: "current-password", required: true });
  const n1 = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 10 });
  const n2 = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 10 });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Сменить пароль");
  const form = h("form", { class: "auth-card", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    if (n1.value !== n2.value) { err.textContent = "Новые пароли не совпадают"; return; }
    btn.disabled = true;
    try {
      await api("POST", "/api/password", { old_password: oldp.value, new_password: n1.value });
      toast("Пароль изменён. Остальные устройства отключены.");
      onDone();
    } catch (ex) { err.textContent = ex.message; btn.disabled = false; }
  } },
    h("h1", {}, "Смена пароля"),
    intro ? h("p", {}, intro) : null,
    h("label", { class: "field" }, "Текущий пароль", oldp),
    h("label", { class: "field" }, "Новый пароль (от 10 символов, буквы + цифры)", n1),
    h("label", { class: "field" }, "Новый пароль ещё раз", n2),
    err, btn);
  return form;
}

function renderForcedPassword() {
  const form = passwordForm(() => { state.user.must_change_pw = false; afterLogin(); },
    "Вам выдан временный пароль. Придумайте свой, чтобы продолжить.");
  form.append(h("button", { class: "btn ghost", type: "button", onclick: logout }, "Выйти"));
  document.getElementById("app").replaceChildren(h("div", { class: "auth-wrap" }, form));
}

async function logout() {
  // это устройство перестаёт получать уведомления вышедшего пользователя
  try {
    const sub = await currentPushSub();
    if (sub) await api("POST", "/api/push/unsubscribe", { endpoint: sub.endpoint });
  } catch { /* не критично */ }
  try { await api("POST", "/api/logout"); } catch { /* всё равно выходим */ }
  notifState.lastId = null; notifState.unread = 0;
  state.user = null; state.csrf = null; state.meetings = [];
  renderLogin();
}

// ---------------------------------------------------------------- каркас
let els = {};
function renderShell() {
  // Верхнее меню: все пункты видны сразу, с подписями
  const navBtn = (icon, label, fn, extra) =>
    h("button", { class: "nav-btn" + (extra ? " " + extra : ""), type: "button", title: label, onclick: () => fn() },
      h("span", { class: "ico", "aria-hidden": "true" }, icon), h("span", { class: "lbl" }, label));
  const bell = navBtn("🔔", "Уведомления", openNotifications, "bell");
  bell.append(h("span", { class: "nbadge", hidden: true }));
  const nav = h("nav", { class: "topnav" },
    bell,
    isOwner() ? navBtn("👥", "Сотрудники", openUsers) : null,
    isOwner() ? navBtn("📋", "Журнал", openAudit) : null,
    navBtn("🔑", "Пароль", openPasswordModal),
    navBtn("⏻", "Выйти", logout, "exit"));

  const top = h("header", { class: "topbar" },
    h("div", { class: "title" }, h("img", { src: "/icon.svg", alt: "" }),
      h("div", {}, "Совещания", h("small", { class: "who" }, `${state.user.full_name || state.user.username} · ${ROLE[state.user.role]}`))),
    nav);

  const seg = h("div", { class: "seg" });
  for (const [v, label] of [["day", "День"], ["week", "Неделя"], ["list", "30 дней"]]) {
    seg.append(h("button", { type: "button", class: state.view === v ? "on" : "", onclick: (e) => {
      state.view = v; localStorage.setItem("view", v);
      [...seg.children].forEach((b) => b.classList.toggle("on", b === e.currentTarget));
      load();
    } }, label));
  }
  const dateInput = h("input", { type: "date", value: state.cursor, "aria-label": "Перейти к дате",
    onchange: (e) => { if (e.target.value) { state.cursor = e.target.value; load(); } } });
  // нажатие на дату открывает выбор даты
  const period = h("button", { class: "period", type: "button", title: "Выбрать дату", onclick: () => {
    try { if (dateInput.showPicker) { dateInput.showPicker(); return; } } catch (e) { /* ignore */ }
    dateInput.focus();
  } });
  const search = h("input", { type: "search", placeholder: "Поиск по теме, месту, участникам", value: state.search,
    oninput: (e) => { state.search = e.target.value.trim().toLowerCase(); renderMain(); } });
  const searchBtn = h("button", { class: "btn icon-only", type: "button", "aria-label": "Поиск", onclick: () => {
    const on = toolbar.classList.toggle("searching");
    if (on) search.focus(); else { search.value = ""; state.search = ""; renderMain(); }
  } }, "🔍");

  const toolbar = h("div", { class: "toolbar" },
    seg,
    h("span", { class: "nav" },
      h("button", { class: "btn", type: "button", "aria-label": "Назад", onclick: () => step(-1) }, "‹"),
      h("button", { class: "btn", type: "button", onclick: () => { state.cursor = todayStr(); load(); } }, "Сегодня"),
      h("button", { class: "btn", type: "button", "aria-label": "Вперёд", onclick: () => step(1) }, "›")),
    period, h("span", { class: "grow" }), dateInput, searchBtn, search,
    canEdit() ? h("button", { class: "btn primary add-desktop", type: "button", onclick: () => openMeeting(null) }, "+ Добавить совещание") : null);

  const main = h("main", {});
  const fab = canEdit() ? h("button", { class: "fab", type: "button", "aria-label": "Добавить совещание",
    onclick: () => openMeeting(null) }, "+ Добавить") : null;

  els = { period, main, dateInput, top, toolbar, bellBadge: bell.querySelector(".nbadge") };
  document.getElementById("app").replaceChildren(top, toolbar, main, fab || "");
  placeToolbar();
  updateBellBadge();
}

// на телефоне строка навигации закреплена сразу под шапкой
function placeToolbar() {
  if (!els.toolbar) return;
  els.toolbar.style.top = isPhone() ? els.top.offsetHeight + "px" : "";
}

function step(dir) {
  const n = state.view === "day" ? 1 : state.view === "week" ? 7 : 14;
  state.cursor = addDays(state.cursor, dir * n);
  load();
}

function range() {
  if (state.view === "day") return [state.cursor, state.cursor];
  if (state.view === "week") { const s = weekStart(state.cursor); return [s, addDays(s, 6)]; }
  return [state.cursor, addDays(state.cursor, 30)];
}

let loadSeq = 0;
async function load(silent) {
  const [from, to] = range();
  const seq = ++loadSeq;
  try {
    const r = await api("GET", `/api/meetings?from=${from}&to=${to}`);
    if (seq !== loadSeq) return;
    state.meetings = r.meetings;
    renderMain();
  } catch (e) {
    if (!silent && state.user) toast(e.message, true);
  }
  refreshNotifications();
}

// ---------------------------------------------------------------- уведомления
const notifState = { unread: 0, lastId: null, items: [] };
const REMIND_CHOICES = [[0, "Не напоминать"], [5, "За 5 минут"], [10, "За 10 минут"], [15, "За 15 минут"], [30, "За 30 минут"], [60, "За 1 час"]];

function updateBellBadge() {
  if (!els.bellBadge) return;
  els.bellBadge.hidden = !notifState.unread;
  els.bellBadge.textContent = notifState.unread > 99 ? "99+" : String(notifState.unread);
}

async function refreshNotifications() {
  if (!state.user || state.user.must_change_pw) return;
  try {
    const r = await api("GET", "/api/notifications");
    const maxId = r.items.length ? r.items[0].id : 0;
    // пока календарь открыт — показываем новые уведомления прямо на экране
    if (notifState.lastId !== null) {
      const fresh = r.items.filter((n) => n.id > notifState.lastId && !n.is_read);
      if (fresh.length) {
        toast(fresh.length === 1 ? fresh[0].title : `${fresh[0].title} (+ещё ${fresh.length - 1})`);
        if (navigator.vibrate) navigator.vibrate([150, 80, 150]);
        if (fresh.some((n) => n.kind !== "reminder")) load(true);
      }
    }
    notifState.lastId = Math.max(notifState.lastId || 0, maxId);
    notifState.unread = r.unread;
    notifState.items = r.items;
    updateBellBadge();
  } catch { /* не критично */ }
}

function openDayFromNotification(day) {
  closeModal();
  if (day) { state.cursor = day; state.view = "day"; localStorage.setItem("view", "day"); }
  renderShell(); load();
}

function b64ToBytes(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

function pushSupport() {
  if (!window.isSecureContext) return "https";
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) return "unsupported";
  return "ok";
}

async function currentPushSub() {
  if (pushSupport() !== "ok") return null;
  const reg = await navigator.serviceWorker.getRegistration();
  return reg ? reg.pushManager.getSubscription() : null;
}

async function enablePush() {
  const perm = await Notification.requestPermission();
  if (perm !== "granted") throw new Error("Уведомления запрещены. Разрешите их в настройках браузера для этого сайта.");
  const reg = await navigator.serviceWorker.ready;
  const { key } = await api("GET", "/api/push/key");
  let sub = await reg.pushManager.getSubscription();
  if (sub) {
    // если сервер сменил ключ — переподписываемся
    const cur = sub.options && sub.options.applicationServerKey;
    const same = cur && btoa(String.fromCharCode(...new Uint8Array(cur))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") === key;
    if (!same) { await sub.unsubscribe(); sub = null; }
  }
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(key) });
  await api("POST", "/api/push/subscribe", { endpoint: sub.endpoint });
}

async function disablePush() {
  const sub = await currentPushSub();
  if (sub) {
    try { await api("POST", "/api/push/unsubscribe", { endpoint: sub.endpoint }); } catch { /* ignore */ }
    await sub.unsubscribe();
  }
}

async function openNotifications() {
  await refreshNotifications();
  const err = h("div", { class: "error" });

  // --- этот телефон / компьютер
  const device = h("div", { class: "notif-device" });
  async function renderDevice() {
    const support = pushSupport();
    const sub = support === "ok" ? await currentPushSub() : null;
    const on = !!sub && Notification.permission === "granted";
    device.replaceChildren(
      h("div", { class: "nd-row" },
        h("div", {},
          h("b", {}, on ? "✅ Уведомления на этом устройстве включены" : "🔕 Уведомления на этом устройстве выключены"),
          support === "https" ? h("div", { class: "note" }, "Нужен защищённый адрес (https://). Сейчас календарь открыт по http — телефон не разрешит уведомления. См. README → «Уведомления на телефоне».") : null,
          support === "unsupported" ? h("div", { class: "note" }, "Браузер не поддерживает уведомления. На iPhone: Safari → «Поделиться» → «На экран Домой», затем откройте календарь с экрана Домой.") : null),
        support === "ok" ? h("div", { class: "nd-actions" },
          on ? h("button", { class: "btn small", type: "button", onclick: async () => {
            try { await api("POST", "/api/push/test"); toast("Проверочное уведомление отправлено"); } catch (e) { err.textContent = e.message; }
          } }, "Проверить") : null,
          h("button", { class: "btn small" + (on ? "" : " primary"), type: "button", onclick: async (ev) => {
            ev.target.disabled = true; err.textContent = "";
            try { if (on) await disablePush(); else { await enablePush(); toast("Уведомления включены"); } }
            catch (e) { err.textContent = e.message || "Не удалось включить уведомления"; }
            renderDevice();
          } }, on ? "Выключить" : "Включить")) : null));
  }
  await renderDevice();

  // --- что присылать
  const remind = h("select", {}, REMIND_CHOICES.map(([v, l]) => h("option", { value: v, selected: v === state.user.notify_before }, l)));
  const changes = h("input", { type: "checkbox", checked: state.user.notify_changes });
  const saveSettings = async () => {
    try {
      await api("PUT", "/api/notify-settings", { notify_before: Number(remind.value), notify_changes: changes.checked });
      state.user.notify_before = Number(remind.value); state.user.notify_changes = changes.checked;
      toast("Сохранено");
    } catch (e) { err.textContent = e.message; }
  };
  remind.addEventListener("change", saveSettings);
  changes.addEventListener("change", saveSettings);

  // --- список
  const list = h("div", { class: "nlist" });
  if (!notifState.items.length) list.append(h("div", { class: "empty" }, "Уведомлений пока нет"));
  for (const n of notifState.items) {
    list.append(h("div", { class: "nitem" + (n.is_read ? "" : " unread"), onclick: () => n.day && openDayFromNotification(n.day) },
      h("div", { class: "ntitle" }, n.title),
      n.body ? h("div", { class: "nbody" }, n.body) : null,
      h("div", { class: "ntime" }, new Date(n.at).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" }))));
  }

  openModal("Уведомления", [
    device,
    h("div", { class: "row" },
      h("label", { class: "field" }, "Напоминать о совещании", remind),
      h("label", { class: "field check" }, changes, "Сообщать о новых, перенесённых, отменённых и удалённых совещаниях")),
    err,
    list,
  ]);

  // открыли список — всё прочитано
  if (notifState.unread) {
    try { await api("POST", "/api/notifications/read"); notifState.unread = 0; updateBellBadge(); } catch { /* ignore */ }
  }
}

// ---------------------------------------------------------------- отрисовка
function filtered() {
  if (!state.search) return state.meetings;
  return state.meetings.filter((m) =>
    [m.title, m.location, m.participants, m.agenda].some((x) => (x || "").toLowerCase().includes(state.search)));
}

function conflictsOf(list) {
  // пересечения по времени между активными совещаниями одного дня
  const ids = new Set();
  const active = list.filter((m) => m.status !== "cancelled");
  for (let i = 0; i < active.length; i++)
    for (let j = i + 1; j < active.length; j++) {
      const a = active[i], b = active[j];
      if (a.day === b.day && a.start_time < b.end_time && b.start_time < a.end_time) { ids.add(a.id); ids.add(b.id); }
    }
  return ids;
}

function renderMain() {
  if (!els.main) return;
  const [from, to] = range();
  els.dateInput.value = state.cursor;
  const ph = isPhone();
  HOUR = ph ? 64 : 52;
  if (state.view === "day") els.period.textContent = ph ? fmtDay(from, { weekday: "short", day: "numeric", month: "short" }) : fmtDay(from);
  else if (state.view === "week") els.period.textContent =
    `${fmtDay(from, { day: "numeric", month: "short" })} – ${fmtDay(to, ph ? { day: "numeric", month: "short" } : { day: "numeric", month: "short", year: "numeric" })}`;
  else els.period.textContent = ph ? `${fmtDay(from, { day: "numeric", month: "short" })} + 30 дней` : `С ${fmtDay(from, { day: "numeric", month: "long" })} на 30 дней`;

  const list = filtered();
  const conflicts = conflictsOf(state.meetings);
  const nodes = [];
  const key = state.view + from + (ph ? "p" : "d");
  // при автообновлении сохраняем прокрутку (на телефоне — прокрутку страницы, на ПК — сетки)
  const sameKey = els.main.dataset.key === key;
  const oldBody = els.main.querySelector(".cal-body");
  const keepScroll = sameKey ? (ph ? "page" : oldBody ? oldBody.scrollTop : null) : null;
  els.main.dataset.key = key;
  els.main.classList.toggle("grid-mode", state.view !== "list");
  if (state.view === "day") {
    nodes.push(daySummary(state.cursor, list.filter((m) => m.day === state.cursor), conflicts));
    nodes.push(renderGrid([state.cursor], list, conflicts, keepScroll));
  } else if (state.view === "week" && !ph) {
    nodes.push(renderGrid([0, 1, 2, 3, 4, 5, 6].map((i) => addDays(from, i)), list, conflicts, keepScroll));
  } else if (state.view === "week") {
    // на телефоне неделя — понятный список по дням вместо 7 узких колонок
    for (let i = 0; i < 7; i++) nodes.push(renderDay(addDays(from, i), list, conflicts, false, true));
  } else {
    const days = [...new Set(list.map((m) => m.day))];
    if (!days.length) nodes.push(h("div", { class: "empty" }, state.search ? "Ничего не найдено" : "В ближайшие 30 дней совещаний нет"));
    for (const d of days) nodes.push(renderDay(d, list, conflicts, false));
  }
  els.main.replaceChildren(...nodes);

  // телефон: при смене вида/периода — к началу списка (в неделе — к сегодняшнему дню)
  if (ph && !sameKey && state.view !== "day") {
    requestAnimationFrame(() => {
      const t = state.view === "week" ? els.main.querySelector(".day-block.is-today") : null;
      window.scrollTo({ top: t ? Math.max(0, t.getBoundingClientRect().top + window.scrollY - stickyHeight() - 8) : 0 });
    });
  }
}

function daySummary(day, items, conflicts) {
  const act = items.filter((m) => m.status !== "cancelled");
  if (!act.length) return h("div", { class: "summary" }, h("span", { class: "chip" }, "Совещаний нет"));
  const total = act.reduce((s, m) => s + minutes(m.end_time) - minutes(m.start_time), 0);
  const nConf = items.filter((m) => conflicts.has(m.id)).length;
  const next = day === todayStr() ? act.find((m) => m.start_time > nowHM()) : null;
  return h("div", { class: "summary" },
    h("span", { class: "chip" }, h("b", {}, act.length), ` ${plural(act.length, "совещание", "совещания", "совещаний")} · занято ${dur(total)}`),
    next ? h("span", { class: "chip" }, "Далее: ", h("b", {}, `${next.start_time} ${next.title}`)) : null,
    nConf ? h("span", { class: "chip warn" }, `⚠ Пересекаются: ${nConf}`) : null);
}

// ---------------------------------------------------------------- сетка по часам (день / неделя)
let HOUR = 52; // высота часа в сетке; на телефоне больше, чтобы попадать пальцем
const isPhone = () => window.matchMedia("(max-width: 760px)").matches;
const isTouch = () => window.matchMedia("(pointer: coarse)").matches;
try { history.scrollRestoration = "manual"; } catch (e) { /* прокрутку выставляем сами */ }

function stickyHeight() {
  const t = document.querySelector(".topbar"), b = document.querySelector(".toolbar");
  return (t ? t.offsetHeight : 0) + (b ? b.offsetHeight : 0);
}

function goDay(d) {
  state.cursor = d; state.view = "day"; localStorage.setItem("view", "day");
  renderShell(); load();
}

function renderGrid(days, list, conflicts, keepScroll) {
  const today = todayStr();
  const wrap = h("div", { class: "cal cols-" + days.length });

  const head = h("div", { class: "cal-head" }, h("div", { class: "cal-gutter" }));
  for (const d of days) {
    const dt = parseDay(d);
    head.append(h("div", { class: "cal-dayhead" + (d === today ? " today" : "") + (days.length > 1 ? " link" : ""),
      onclick: days.length > 1 ? () => goDay(d) : null, title: days.length > 1 ? "Открыть день" : null },
      h("span", { class: "dh-wd" }, dt.toLocaleDateString("ru-RU", { weekday: "short" })),
      h("span", { class: "dh-num" }, dt.getDate())));
  }

  const body = h("div", { class: "cal-body" });
  const times = h("div", { class: "cal-times" });
  times.style.height = 24 * HOUR + "px";
  for (let i = 1; i < 24; i++) {
    const t = h("div", { class: "cal-time" }, pad(i) + ":00");
    t.style.top = i * HOUR + "px";
    times.append(t);
  }
  const cols = h("div", { class: "cal-cols" });
  // на сенсорном экране тап по пустому месту не создаёт совещание: его легко задеть при прокрутке
  const tapToAdd = canEdit() && !isTouch();
  for (const d of days) {
    const col = h("div", { class: "cal-col" + (d === today ? " today" : "") + (tapToAdd ? " clickable" : "") });
    col.style.height = 24 * HOUR + "px";
    col.style.backgroundSize = `100% ${HOUR}px`;
    if (tapToAdd) {
      // клик по пустому месту — новое совещание на это время
      col.addEventListener("click", (e) => {
        if (e.target !== col) return;
        const mins = Math.min(Math.floor((e.offsetY / HOUR) * 2) * 30, 23 * 60);
        openMeeting(null, false, { day: d, start: `${pad(Math.floor(mins / 60))}:${pad(mins % 60)}` });
      });
    }
    for (const ev of layoutDay(list.filter((m) => m.day === d))) col.append(eventBlock(ev, conflicts.has(ev.m.id), days.length));
    if (d === today) {
      const n = new Date();
      const line = h("div", { class: "now-line" });
      line.style.top = ((n.getHours() * 60 + n.getMinutes()) / 60) * HOUR + "px";
      col.append(line);
    }
    cols.append(col);
  }
  body.append(times, cols);
  wrap.append(head, body);

  // прокрутка: к первому совещанию (или к 8:00), при обновлении — туда же, где был пользователь
  const starts = list.filter((m) => days.includes(m.day)).map((m) => minutes(m.start_time));
  const first = starts.length ? Math.min(...starts) : 8 * 60;
  const target = Math.max(0, (first / 60 - 0.5) * HOUR);
  requestAnimationFrame(() => {
    if (isPhone()) {
      // на телефоне сетка в общей прокрутке страницы: прокручиваем страницу к первому совещанию
      if (keepScroll !== "page") window.scrollTo({ top: Math.max(0, body.getBoundingClientRect().top + window.scrollY + target - stickyHeight() - 8) });
    } else {
      body.scrollTop = typeof keepScroll === "number" ? keepScroll : target;
    }
  });
  return wrap;
}

// раскладка пересекающихся совещаний в колонки, как в обычных календарях
function layoutDay(items) {
  const evs = items
    .map((m) => ({ m, s: minutes(m.start_time), e: Math.max(minutes(m.end_time), minutes(m.start_time) + 20) }))
    .sort((a, b) => a.s - b.s || b.e - a.e);
  const out = [];
  let cluster = [], clusterEnd = -1;
  const flush = () => {
    const n = Math.max(...cluster.map((c) => c.col)) + 1;
    cluster.forEach((c) => (c.n = n));
    out.push(...cluster); cluster = []; clusterEnd = -1;
  };
  for (const ev of evs) {
    if (cluster.length && ev.s >= clusterEnd) flush();
    const used = new Set(cluster.filter((c) => c.e > ev.s).map((c) => c.col));
    let col = 0;
    while (used.has(col)) col++;
    ev.col = col; cluster.push(ev); clusterEnd = Math.max(clusterEnd, ev.e);
  }
  if (cluster.length) flush();
  return out;
}

function eventBlock(ev, conflict, nDays) {
  const m = ev.m;
  const len = ev.e - ev.s;
  const short = len < 45;
  const isNow = m.day === todayStr() && m.status !== "cancelled" && m.start_time <= nowHM() && nowHM() < m.end_time;
  const el = h("div", {
    class: `ev c-${m.color || "blue"} st-${m.status}${short ? " short" : ""}${isNow ? " now" : ""}`,
    tabindex: "0", title: `${m.start_time}–${m.end_time}  ${m.title}${m.location ? "\n" + m.location : ""}`,
    onclick: (e) => { e.stopPropagation(); openMeeting(m); },
    onkeydown: (e) => { if (e.key === "Enter") openMeeting(m); },
  },
    h("div", { class: "ev-title" }, conflict ? "⚠ " : "", m.priority === "high" ? h("span", { class: "ev-imp" }, "!") : null, m.title,
      short ? h("span", { class: "ev-time" }, ", " + m.start_time) : null),
    short ? null : h("div", { class: "ev-time" }, `${m.start_time} – ${m.end_time}`),
    !short && len >= 75 && m.location ? h("div", { class: "ev-meta" }, m.location) : null,
    m.status !== "planned" && !short ? h("div", { class: "ev-meta" }, STATUS[m.status]) : null);
  el.style.top = (ev.s / 60) * HOUR + 1 + "px";
  el.style.height = Math.max((len / 60) * HOUR - 3, 18) + "px";
  el.style.left = `calc(${(ev.col / ev.n) * 100}% + 2px)`;
  el.style.width = `calc(${100 / ev.n}% - ${nDays > 1 ? 4 : 8}px)`;
  return el;
}

function renderDay(day, list, conflicts, withSummary, compactEmpty) {
  const items = list.filter((m) => m.day === day);
  const isToday = day === todayStr();
  const block = h("section", { class: "day-block" + (isToday ? " is-today" : "") });
  block.append(h("div", { class: "day-head" },
    h("h2", { onclick: compactEmpty ? () => goDay(day) : null, title: compactEmpty ? "Открыть день" : null }, fmtDay(day)),
    isToday ? h("span", { class: "today-tag" }, "сегодня") : null,
    h("span", { class: "count" }, items.length ? `${items.length} ${plural(items.length, "совещание", "совещания", "совещаний")}` : "")));

  if (withSummary && items.length) {
    const act = items.filter((m) => m.status !== "cancelled");
    const total = act.reduce((s, m) => s + minutes(m.end_time) - minutes(m.start_time), 0);
    const nConf = items.filter((m) => conflicts.has(m.id)).length;
    const next = isToday ? act.find((m) => m.start_time > nowHM()) : null;
    block.append(h("div", { class: "summary" },
      act.length ? h("span", { class: "chip" }, "⏱ ", h("b", {}, `${act[0].start_time}–${act.reduce((x, m) => m.end_time > x ? m.end_time : x, "00:00")}`), ` · занято ${dur(total)}`) : null,
      next ? h("span", { class: "chip" }, "Далее: ", h("b", {}, `${next.start_time} ${next.title}`)) : null,
      nConf ? h("span", { class: "chip warn" }, `⚠ Пересекаются: ${nConf}`) : null));
  }

  if (!items.length) {
    block.append(h("div", { class: "empty" + (compactEmpty ? " small" : "") }, state.search ? "Ничего не найдено" : "Совещаний нет"));
    return block;
  }
  let prevEnd = null;
  for (const m of items) {
    if (withSummary && prevEnd && m.status !== "cancelled" && minutes(m.start_time) - minutes(prevEnd) >= 15)
      block.append(h("div", { class: "gap" }, `свободно ${dur(minutes(m.start_time) - minutes(prevEnd))}`));
    block.append(meetingCard(m, conflicts.has(m.id)));
    if (m.status !== "cancelled" && (!prevEnd || m.end_time > prevEnd)) prevEnd = m.end_time;
  }
  return block;
}

function meetingCard(m, conflict) {
  const isNow = m.day === todayStr() && m.status !== "cancelled" && m.start_time <= nowHM() && nowHM() < m.end_time;
  const cls = ["mtg", "c-" + (m.color || "blue"), m.status, isNow ? "now" : "", conflict ? "conflict" : ""].join(" ");
  const meta = [];
  if (m.location) meta.push(h("span", {}, "📍 " + m.location));
  if (m.participants) meta.push(h("span", {}, "👥 " + m.participants));
  return h("article", { class: cls, tabindex: "0", onclick: () => openMeeting(m),
    onkeydown: (e) => { if (e.key === "Enter") openMeeting(m); } },
    h("div", { class: "m-time" }, m.start_time, h("small", {}, "до " + m.end_time)),
    h("div", {},
      h("div", { class: "m-title" }, m.title),
      meta.length ? h("div", { class: "m-meta" }, meta) : null,
      m.agenda ? h("div", { class: "m-meta" }, m.agenda.length > 140 ? m.agenda.slice(0, 140) + "…" : m.agenda) : null),
    h("div", { class: "badges" },
      isNow ? h("span", { class: "badge now" }, "идёт сейчас") : null,
      conflict ? h("span", { class: "badge conflict" }, "⚠ пересекается") : null,
      m.priority === "high" ? h("span", { class: "badge high" }, "важно") : null,
      m.status !== "planned" ? h("span", { class: "badge " + m.status }, STATUS[m.status]) : null));
}


function plural(n, one, few, many) {
  const a = n % 10, b = n % 100;
  if (a === 1 && b !== 11) return one;
  if (a >= 2 && a <= 4 && (b < 12 || b > 14)) return few;
  return many;
}

// ---------------------------------------------------------------- модальные окна
let overlayEl = null;
function openModal(title, bodyNodes, footerNodes, wide, isForm) {
  closeModal();
  const close = h("button", { class: "btn ghost", type: "button", "aria-label": "Закрыть", onclick: closeModal }, "✕");
  const modal = h("div", { class: "modal" + (wide ? " wide" : ""), role: "dialog", "aria-modal": "true" },
    h("header", {}, h("h2", {}, title), close),
    h("div", { class: "body" }, bodyNodes),
    footerNodes ? h("footer", {}, footerNodes) : null);
  // формы не закрываются случайным кликом мимо окна — чтобы не потерять введённое
  overlayEl = h("div", { class: "overlay", onclick: (e) => { if (e.target === overlayEl && !isForm) closeModal(); } }, modal);
  overlayEl.dataset.form = isForm ? "1" : "";
  document.body.append(overlayEl);
  state.modalOpen = true;
  return modal;
}
function closeModal() {
  if (overlayEl) overlayEl.remove();
  overlayEl = null; state.modalOpen = false;
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && overlayEl && (!overlayEl.dataset.form || confirm("Закрыть без сохранения?"))) closeModal();
});

function openMeeting(m, asCopy, preset) {
  if (!canEdit()) return showMeeting(m);
  const isNew = !m || !!asCopy;
  const src = asCopy ? { ...m, status: "planned" } : m || { day: (preset && preset.day) || state.cursor,
    start_time: (preset && preset.start) || suggestStart(), end_time: "", title: "", location: "",
    participants: "", agenda: "", status: "planned", priority: "normal", color: "blue" };
  if (!src.end_time) src.end_time = addMinutes(src.start_time, 60);

  const f = {
    title: h("input", { value: src.title, maxlength: 200, required: true }),
    day: h("input", { type: "date", value: src.day, required: true }),
    start_time: h("input", { type: "time", value: src.start_time, required: true, step: 300 }),
    end_time: h("input", { type: "time", value: src.end_time, required: true, step: 300 }),
    location: h("input", { value: src.location, maxlength: 300 }),
    participants: h("input", { value: src.participants, maxlength: 1000 }),
    agenda: h("textarea", { maxlength: 5000 }, src.agenda),
    status: h("select", {}, Object.entries(STATUS).map(([k, v]) => h("option", { value: k, selected: k === src.status }, v))),
    priority: h("select", {}, Object.entries(PRIORITY).map(([k, v]) => h("option", { value: k, selected: k === src.priority }, v))),
    color: { value: src.color || "blue" },
  };
  // выбор цвета кружками
  const swatches = h("div", { class: "swatches", role: "radiogroup", "aria-label": "Цвет" });
  for (const [k, name] of Object.entries(COLORS)) {
    const b = h("button", { type: "button", class: `sw c-${k}${k === f.color.value ? " on" : ""}`, title: name, "aria-label": name,
      role: "radio", "aria-checked": k === f.color.value ? "true" : "false",
      onclick: () => {
        f.color.value = k;
        swatches.querySelectorAll(".sw").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-checked", x === b ? "true" : "false"); });
      } });
    swatches.append(b);
  }
  // при смене начала сдвигаем окончание, сохраняя длительность
  let lastStart = src.start_time;
  f.start_time.addEventListener("change", () => {
    if (f.start_time.value && f.end_time.value && lastStart) {
      f.end_time.value = addMinutes(f.start_time.value, minutes(f.end_time.value) - minutes(lastStart));
    }
    lastStart = f.start_time.value;
  });
  const err = h("div", { class: "error" });
  const info = !isNew ? h("div", { class: "note" },
    `Изменил: ${m.updated_by_name || "—"}, ${new Date(m.updated_at).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" })}`) : null;

  const save = h("button", { class: "btn primary", type: "button" }, isNew ? "Добавить" : "Сохранить");
  save.addEventListener("click", async () => {
    err.textContent = "";
    const body = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]));
    if (!body.title.trim()) { err.textContent = "Укажите тему"; f.title.focus(); return; }
    if (!body.day || !body.start_time || !body.end_time) { err.textContent = "Укажите дату и время"; return; }
    if (body.end_time <= body.start_time) { err.textContent = "Окончание должно быть позже начала"; return; }
    save.disabled = true;
    try {
      if (isNew) await api("POST", "/api/meetings", body);
      else await api("PUT", `/api/meetings/${m.id}`, { ...body, version: m.version });
      closeModal(); toast(isNew ? "Совещание добавлено" : "Изменения сохранены");
      if (body.day !== state.cursor && state.view === "day") state.cursor = body.day;
      load();
    } catch (e) {
      err.textContent = e.message; save.disabled = false;
      if (e.status === 409) load(true);
    }
  });

  const footer = [];
  if (!isNew) {
    footer.push(h("button", { class: "btn danger", type: "button", onclick: async (ev) => {
      if (!confirm(`Удалить совещание «${m.title}»?`)) return;
      ev.target.disabled = true;
      try { await api("DELETE", `/api/meetings/${m.id}`); closeModal(); toast("Совещание удалено"); load(); }
      catch (e) { err.textContent = e.message; ev.target.disabled = false; }
    } }, "Удалить"));
    footer.push(h("button", { class: "btn", type: "button", onclick: () => openMeeting(m, true) }, "Дублировать"));
  }
  footer.push(h("span", { class: "grow" }), h("button", { class: "btn", type: "button", onclick: closeModal }, "Отмена"), save);

  openModal(isNew ? "Новое совещание" : "Совещание", [
    h("label", { class: "field" }, "Тема", f.title),
    h("div", { class: "row dt-row" },
      h("label", { class: "field" }, "Дата", f.day),
      h("label", { class: "field" }, "С", f.start_time),
      h("label", { class: "field" }, "До", f.end_time)),
    h("div", { class: "field" }, "Цвет", swatches),
    h("label", { class: "field" }, "Где", f.location),
    h("label", { class: "field" }, "Участники", f.participants),
    h("label", { class: "field" }, "Повестка", f.agenda),
    h("div", { class: "row" },
      h("label", { class: "field" }, "Статус", f.status),
      h("label", { class: "field" }, "Важность", f.priority)),
    info, err,
  ], footer, false, true);
  f.title.focus();
}

function showMeeting(m) {
  const dl = h("dl", { class: "detail" });
  const rows = [
    ["Когда", `${fmtDay(m.day)}, ${m.start_time}–${m.end_time} (${dur(minutes(m.end_time) - minutes(m.start_time))})`],
    ["Где", m.location],
    ["Участники", m.participants],
    ["Повестка", m.agenda],
    ["Статус", m.status !== "planned" ? STATUS[m.status] : ""],
    ["Важность", m.priority !== "normal" ? PRIORITY[m.priority] : ""],
  ];
  for (const [k, v] of rows) if (v) dl.append(h("dt", {}, k), h("dd", {}, v));
  openModal(m.title, [dl], [h("span", { class: "grow" }), h("button", { class: "btn primary", type: "button", onclick: closeModal }, "Закрыть")]);
}

function suggestStart() {
  if (state.cursor === todayStr()) {
    const d = new Date(); d.setMinutes(Math.ceil(d.getMinutes() / 15) * 15 + 15, 0, 0);
    if (d.getHours() < 23) return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  return "10:00";
}
function addMinutes(t, n) {
  const total = Math.min(Math.max(minutes(t) + n, 0), 23 * 60 + 59);
  return `${pad(Math.floor(total / 60))}:${pad(total % 60)}`;
}

function openPasswordModal() {
  const form = passwordForm(closeModal);
  form.className = "stack";
  form.querySelector("h1").remove();
  openModal("Смена пароля", [form]);
}

// ---------------------------------------------------------------- пользователи (только руководитель)
async function openUsers(notice) {
  let users;
  try { users = (await api("GET", "/api/users")).users; } catch (e) { return toast(e.message, true); }
  const err = h("div", { class: "error" });
  const roleOptions = (sel) => Object.entries(ROLE).map(([k, v]) => h("option", { value: k, selected: k === sel }, `${v} — ${ROLE_HINT[k]}`));

  const list = h("div", { class: "ulist" });
  for (const u of users) {
    const me = u.id === state.user.id;
    const role = h("select", { "aria-label": "Роль" }, roleOptions(u.role));
    role.addEventListener("change", () => updateUser(u, { role: role.value }));
    list.append(h("div", { class: "ucard" + (u.active ? "" : " off") },
      h("div", { class: "uname" }, h("b", {}, u.full_name), " ", h("small", {}, u.username),
        me ? h("span", { class: "tag" }, "это вы") : null,
        !u.active ? h("span", { class: "tag red" }, "заблокирован") : null,
        u.must_change_pw ? h("span", { class: "tag" }, "временный пароль") : null),
      role,
      h("div", { class: "uactions" },
        me ? null : h("button", { class: "btn small", type: "button", onclick: () => updateUser(u, { active: !u.active }) }, u.active ? "🚫 Заблокировать" : "✅ Разблокировать"),
        h("button", { class: "btn small", type: "button", onclick: () => {
          if (!confirm(`Выдать ${u.full_name} новый временный пароль?`)) return;
          const pw = genPassword();
          updateUser(u, { reset_password: pw }, { login: u.username, pw });
        } }, "🔑 Новый пароль"),
        me ? null : h("button", { class: "btn small danger", type: "button", onclick: async () => {
          if (!confirm(`Удалить ${u.full_name}? Отменить нельзя.`)) return;
          try { await api("DELETE", `/api/users/${u.id}`); toast("Удалён"); openUsers(); } catch (e) { err.textContent = e.message; }
        } }, "🗑 Удалить"))));
  }

  async function updateUser(u, patch, creds) {
    err.textContent = "";
    try {
      await api("PUT", `/api/users/${u.id}`, { role: u.role, active: u.active, full_name: u.full_name, ...patch });
      if (u.id === state.user.id && (patch.role || patch.active === false || patch.reset_password)) return logout();
      if (!creds) toast("Сохранено");
      openUsers(creds);
    } catch (e) { err.textContent = e.message; openUsers(); }
  }

  const nu = {
    full_name: h("input", { maxlength: 100 }),
    username: h("input", { maxlength: 32, autocapitalize: "off", spellcheck: "false", placeholder: "латиницей" }),
    role: h("select", {}, roleOptions("editor")),
  };
  const add = h("button", { class: "btn primary", type: "button", onclick: async () => {
    err.textContent = "";
    const pw = genPassword();
    const login = nu.username.value.trim();
    try {
      await api("POST", "/api/users", { full_name: nu.full_name.value, username: login, role: nu.role.value, password: pw });
      openUsers({ login, pw });
    } catch (e) { err.textContent = e.message; }
  } }, "+ Добавить");

  // Данные для входа показываем прямо в окне, с кнопкой «Скопировать»
  let credBox = null;
  if (notice) {
    const text = `Логин: ${notice.login}\nПароль: ${notice.pw}`;
    credBox = h("div", { class: "credbox" },
      h("div", {}, h("b", {}, "Передайте сотруднику:")),
      h("pre", {}, text),
      h("div", { class: "note" }, "Пароль временный, при входе система попросит его сменить. Больше он показан не будет."),
      h("button", { class: "btn small", type: "button", onclick: async () => {
        try { await navigator.clipboard.writeText(text); toast("Скопировано"); } catch { toast("Не удалось скопировать — перепишите вручную", true); }
      } }, "📋 Скопировать"));
  }

  openModal("Сотрудники", [
    credBox,
    list,
    h("h3", { class: "subhead" }, "Новый сотрудник"),
    h("div", { class: "row" },
      h("label", { class: "field" }, "Имя", nu.full_name),
      h("label", { class: "field" }, "Логин", nu.username),
      h("label", { class: "field" }, "Права", nu.role)),
    h("div", {}, add),
    err,
  ], null, true);
}

function genPassword() {
  const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(14));
  let s = [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
  return s.slice(0, 6) + (bytes[0] % 10) + s.slice(6); // гарантированно есть цифра
}

async function openAudit() {
  let rows;
  try { rows = (await api("GET", "/api/audit")).audit; } catch (e) { return toast(e.message, true); }
  const tbody = h("tbody", {});
  for (const r of rows) {
    tbody.append(h("tr", {},
      h("td", {}, new Date(r.at).toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" })),
      h("td", {}, r.username || "—"),
      h("td", {}, ACTIONS[r.action] || r.action),
      h("td", { class: "wrap" }, r.details),
      h("td", { class: "hide-mobile" }, r.ip || "")));
  }
  openModal("Журнал: кто что менял", [
    h("div", { class: "scroll-x" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Когда"), h("th", {}, "Кто"), h("th", {}, "Действие"), h("th", {}, "Подробности"), h("th", { class: "hide-mobile" }, "IP"))),
      tbody)),
  ], null, true);
}

// ---------------------------------------------------------------- автообновление
setInterval(() => { if (state.user && !state.user.must_change_pw && !state.modalOpen && !document.hidden) load(true); }, 30000);
document.addEventListener("visibilitychange", () => { if (!document.hidden && state.user && !state.user.must_change_pw && !state.modalOpen) load(true); });
// поворот экрана / смена размера окна — перерисовать под новый размер
let resizeTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => { if (els.main && !state.modalOpen) { placeToolbar(); renderMain(); } }, 200);
});

boot();
