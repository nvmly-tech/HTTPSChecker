"""Единственная страница веб-интерфейса.

Держим её отдельным модулем, чтобы не мешать разметку с логикой в web.py.
Ни одного внешнего ресурса: стили и скрипт встроены, шрифты системные —
страница работает в изолированном контейнере и в сети без интернета.

Политика безопасности собирается здесь же, по хешам встроенных блоков:
разметка и правило всегда меняются вместе, и разойтись они не могут.
"""

from __future__ import annotations

import base64
import hashlib
import re

PAGE = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HTTPSChecker</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
  :root {
    color-scheme: light dark;
    --bg: #f5f6f8; --panel: #ffffff; --line: #dcdfe4; --text: #1b1d21;
    --muted: #6b7280; --ok: #0a7a28; --fail: #b00020; --warn: #a05a00;
    --accent: #2456c7; --accent-text: #ffffff; --row: #f0f2f5;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #16181d; --panel: #1e2127; --line: #2f333b; --text: #e6e8ec;
      --muted: #9aa1ad; --ok: #46c46a; --fail: #ff6b7f; --warn: #e0a458;
      --accent: #5b8cff; --accent-text: #0d1017; --row: #232730;
    }
  }
  * { box-sizing: border-box; }
  /* Браузерное правило [hidden] { display: none } — часть его таблицы стилей,
     и любое наше правило с display её перебивает. Без этой строки атрибут
     hidden не действовал бы на кнопки: у них ниже задан display: inline-block,
     и «скрытая» кнопка оставалась бы на виду. */
  [hidden] { display: none !important; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 14px/1.45 system-ui, "Segoe UI", Roboto, sans-serif;
  }
  header {
    display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
    padding: 12px 18px; background: var(--panel); border-bottom: 1px solid var(--line);
    position: sticky; top: 0; z-index: 5;
  }
  h1 { font-size: 16px; margin: 0 12px 0 0; font-weight: 650; }
  main { padding: 18px; display: grid; gap: 18px; }
  section { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; }
  .head {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    padding: 10px 14px; border-bottom: 1px solid var(--line);
  }
  .head h2 { font-size: 14px; margin: 0; font-weight: 600; }
  .spacer { flex: 1; }
  .scroll { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums; }
  th, td { padding: 7px 12px; text-align: left; white-space: nowrap; border-bottom: 1px solid var(--line); }
  th { font-weight: 600; color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr.pick { cursor: pointer; }
  tbody tr.pick:hover { background: var(--row); }
  tbody tr.sel { background: var(--row); box-shadow: inset 3px 0 0 var(--accent); }
  td.wide { white-space: normal; min-width: 22ch; }
  .ok { color: var(--ok); } .fail { color: var(--fail); } .warn { color: var(--warn); }
  .off { color: var(--muted); }
  button, .btn {
    font: inherit; padding: 5px 11px; border-radius: 6px; cursor: pointer;
    border: 1px solid var(--line); background: var(--panel); color: var(--text);
    text-decoration: none; display: inline-block;
  }
  button:hover, .btn:hover { border-color: var(--accent); }
  button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
  button.link { border: none; background: none; color: var(--accent); padding: 2px 4px; }
  .pill { padding: 2px 9px; border-radius: 99px; border: 1px solid var(--line); font-size: 12px; }
  .muted { color: var(--muted); }
  .empty { padding: 22px 14px; color: var(--muted); }
  dialog {
    border: 1px solid var(--line); border-radius: 10px; padding: 0;
    background: var(--panel); color: var(--text); width: min(560px, 94vw);
  }
  dialog::backdrop { background: rgba(0,0,0,.45); }
  form.card { display: grid; gap: 12px; padding: 18px; }
  label { display: grid; gap: 4px; font-size: 13px; }
  input[type=text], input[type=number], select {
    font: inherit; padding: 6px 9px; border-radius: 6px;
    border: 1px solid var(--line); background: var(--bg); color: var(--text);
  }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .checks { display: grid; gap: 7px; }
  .checks label { grid-template-columns: auto 1fr; align-items: center; gap: 8px; }
  .row-end { display: flex; gap: 8px; justify-content: flex-end; }
  .row-start { display: flex; gap: 8px; align-items: center; }
  /* Заменяют inline-атрибуты style=: с ними пришлось бы разрешить
     'unsafe-inline' в политике безопасности. */
  label.inline { grid-auto-flow: column; align-items: center; gap: 6px; }
  .card h2 { margin: 0; font-size: 15px; }
  .note { margin: 0; font-size: 13px; }
  #toast {
    position: fixed; left: 50%; bottom: 20px; transform: translateX(-50%);
    background: var(--panel); border: 1px solid var(--line); border-radius: 8px;
    padding: 9px 16px; box-shadow: 0 6px 20px rgba(0,0,0,.18); display: none; max-width: 90vw;
  }
  @media (max-width: 720px) { .grid2 { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <h1>HTTPSChecker</h1>
  <button id="monitor" class="primary">…</button>
  <span id="monitor-state" class="pill muted">…</span>
  <span id="telegram-state" class="pill muted" title="Уведомления в Telegram"></span>
  <span id="auth-state" class="pill muted" title="Вход в интерфейс"></span>
  <div class="spacer"></div>
  <button id="add">Добавить адрес</button>
  <button id="telegram">Уведомления</button>
  <button id="transfer">Перенос</button>
  <button id="auth">Вход</button>
  <button id="settings">Настройки</button>
  <button id="logout" hidden>Выйти</button>
</header>

<main>
  <section>
    <div class="head">
      <h2>Проверяемые адреса</h2>
      <span id="count" class="muted"></span>
      <div class="spacer"></div>
      <span id="db" class="muted"></span>
    </div>
    <div class="scroll">
      <table>
        <thead><tr>
          <th>URL</th><th>Интервал</th><th>Статус</th><th>Код</th><th>Ответ</th>
          <th>Последняя проверка</th><th>Следующая</th><th></th>
        </tr></thead>
        <tbody id="targets"></tbody>
      </table>
    </div>
    <div id="targets-empty" class="empty" hidden>Адресов пока нет — добавьте первый.</div>
  </section>

  <section>
    <div class="head">
      <h2>История проверок</h2>
      <span id="stats" class="muted"></span>
      <div class="spacer"></div>
      <label class="inline">
        <input type="checkbox" id="failures"> только ошибки
      </label>
      <a id="export" class="btn" href="/export.csv">Экспорт CSV</a>
      <button id="clear">Очистить историю</button>
    </div>
    <div class="scroll">
      <table>
        <thead><tr>
          <th>Время</th><th>Итог</th><th>Код</th><th>Ответ</th><th>Сертификат</th><th>Подробности</th>
        </tr></thead>
        <tbody id="history"></tbody>
      </table>
    </div>
    <div id="history-empty" class="empty">Выберите адрес, чтобы увидеть историю.</div>
  </section>
</main>

<dialog id="editor"><form class="card" method="dialog">
  <h2 id="editor-title">Новый адрес</h2>
  <label>URL<input type="text" id="f-url" placeholder="https://example.com" required></label>
  <div class="grid2">
    <label>Интервал, секунд<input type="number" id="f-interval" min="5" value="300"></label>
    <label>Таймаут, секунд<input type="number" id="f-timeout" min="1" max="300" step="1" value="10"></label>
    <label>Метод<select id="f-method"><option>GET</option><option>HEAD</option></select></label>
    <label>Ожидаемый код <span class="muted">(пусто — 2xx/3xx)</span>
      <input type="number" id="f-expected" min="100" max="599" placeholder="—"></label>
  </div>
  <div class="checks">
    <label><input type="checkbox" id="f-verify" checked> Проверять TLS-сертификат</label>
    <label><input type="checkbox" id="f-redirects" checked> Следовать за редиректами</label>
    <label><input type="checkbox" id="f-private"> Разрешать редиректы во внутреннюю сеть</label>
    <label><input type="checkbox" id="f-enabled" checked> Проверка включена</label>
  </div>
  <div class="row-end">
    <button type="button" id="editor-cancel">Отмена</button>
    <button type="button" id="editor-save" class="primary">Сохранить</button>
  </div>
</form></dialog>

<dialog id="tg"><form class="card" method="dialog">
  <h2>Уведомления в Telegram</h2>
  <p class="muted note">
    Сообщение приходит, когда цель перестала отвечать заданное число раз подряд,
    и когда она снова доступна. Токен получают у @BotFather.
  </p>
  <label>Токен бота
    <input type="password" id="tg-token" placeholder="оставьте пустым, чтобы не менять" autocomplete="off">
  </label>
  <label>chat_id<input type="text" id="tg-chat" placeholder="123456789"></label>
  <div class="grid2">
    <label>Порог, неудач подряд<input type="number" id="tg-threshold" min="1" max="100"></label>
    <label>Напоминать раз в, минут <span class="muted">(0 — не напоминать)</span>
      <input type="number" id="tg-repeat" min="0" max="10080"></label>
  </div>
  <div class="checks">
    <label><input type="checkbox" id="tg-enabled"> Уведомления включены</label>
  </div>
  <p id="tg-status" class="muted note"></p>
  <div class="row-end">
    <button type="button" id="tg-reset">Сбросить к переменным окружения</button>
    <button type="button" id="tg-test">Проверить связь</button>
    <button type="button" id="tg-cancel">Закрыть</button>
    <button type="button" id="tg-save" class="primary">Сохранить</button>
  </div>
</form></dialog>

<dialog id="tr"><form class="card" method="dialog">
  <h2>Перенос настроек и адресов</h2>
  <p class="muted note">
    В файл попадают проверяемые адреса и настройки, но не история проверок
    (для неё есть «Экспорт CSV») и не токен бота — его задают отдельно.
  </p>
  <div class="row-start">
    <a class="btn" href="/export.json" download>Скачать файл</a>
    <button type="button" id="tr-pick">Загрузить файл…</button>
    <input type="file" id="tr-file" accept="application/json,.json" hidden>
  </div>
  <div class="checks">
    <label><input type="checkbox" id="tr-replace"> Заменить список целиком</label>
  </div>
  <p class="muted note" id="tr-hint">
    По умолчанию совпавшие по адресу цели обновляются, новые добавляются,
    остальные не трогаются. С заменой цели, которых нет в файле, будут удалены
    вместе со всей их историей.
  </p>
  <p id="tr-status" class="muted note"></p>
  <div class="row-end">
    <button type="button" id="tr-close">Закрыть</button>
  </div>
</form></dialog>

<dialog id="au"><form class="card" method="dialog">
  <h2>Вход в интерфейс</h2>
  <p class="muted note">
    Пока пароль не задан, службой распоряжается любой, кто дотянулся до порта, —
    включая других пользователей этой машины. Пароль закрывает и интерфейс, и API.
  </p>
  <label id="au-current-row">Текущий пароль
    <input type="password" id="au-current" autocomplete="current-password">
  </label>
  <label>Новый пароль <span class="muted">(не короче 8 символов)</span>
    <input type="password" id="au-new" autocomplete="new-password">
  </label>
  <label>Ещё раз<input type="password" id="au-again" autocomplete="new-password"></label>
  <p id="au-status" class="muted note"></p>
  <div class="row-end">
    <button type="button" id="au-reset">Убрать пароль</button>
    <button type="button" id="au-cancel">Закрыть</button>
    <button type="button" id="au-save" class="primary">Сохранить</button>
  </div>
</form></dialog>

<div id="toast"></div>

<script>
const $ = (id) => document.getElementById(id);
let selected = null, editing = null, targets = [];

function toast(text, bad) {
  const el = $("toast");
  el.textContent = text;
  el.style.borderColor = bad ? "var(--fail)" : "var(--line)";
  el.style.display = "block";
  clearTimeout(el._t);
  el._t = setTimeout(() => (el.style.display = "none"), 4000);
}

async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-HTTPSChecker": "1" },
    body: JSON.stringify(body),
  };
  const res = await fetch(path, opts);
  // Сессия истекла или её сбросили сменой пароля: перезагрузка приведёт
  // на страницу входа — её отдаёт тот же адрес «/».
  if (res.status === 401) { location.reload(); throw new Error("Требуется вход"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

const fmtTime = (iso) => {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
};
const fmtNext = (s) => {
  if (s === null || s === undefined) return "—";
  const m = String(Math.floor(s / 60)).padStart(2, "0");
  return m + ":" + String(s % 60).padStart(2, "0");
};
const cell = (text, cls) => {
  const td = document.createElement("td");
  td.textContent = text === null || text === undefined || text === "" ? "—" : text;
  if (cls) td.className = cls;
  return td;
};

function renderTargets(list) {
  targets = list;
  const body = $("targets");
  body.replaceChildren();
  $("targets-empty").hidden = list.length > 0;
  for (const t of list) {
    const tr = document.createElement("tr");
    tr.className = "pick" + (t.id === selected ? " sel" : "");
    tr.onclick = (e) => { if (e.target.tagName !== "BUTTON") select(t.id); };
    tr.append(
      cell(t.url), cell(t.interval_text), cell(t.state, t.tag),
      cell(t.last_status_code), cell(t.last_response_ms ?? null),
      cell(fmtTime(t.last_started_at)), cell(fmtNext(t.next_run_in)),
    );
    const actions = document.createElement("td");
    const mk = (label, fn) => {
      const b = document.createElement("button");
      b.className = "link"; b.textContent = label; b.onclick = fn; return b;
    };
    actions.append(
      mk("проверить", () => act(() => api(`/api/targets/${t.id}/check`, {}), "Проверка запущена")),
      mk(t.enabled ? "выключить" : "включить", () => act(() => api(`/api/targets/${t.id}/toggle`, {}))),
      mk("изменить", () => openEditor(t)),
      mk("удалить", () => {
        if (confirm("Удалить адрес и всю его историю?\\n\\n" + t.url))
          act(() => api(`/api/targets/${t.id}/delete`, {}), "Адрес удалён");
      }),
    );
    tr.append(actions);
    body.append(tr);
  }
}

function renderHistory(data) {
  const body = $("history");
  body.replaceChildren();
  const rows = data ? data.rows : [];
  $("history-empty").hidden = rows.length > 0;
  if (!data) { $("history-empty").textContent = "Выберите адрес, чтобы увидеть историю."; $("stats").textContent = ""; return; }
  $("history-empty").textContent = "Проверок ещё не было.";
  for (const r of rows) {
    const tr = document.createElement("tr");
    tr.append(cell(fmtTime(r.started_at)), cell(r.verdict, r.tag), cell(r.status_code),
              cell(r.response_ms), cell(r.cert));
    const info = cell(r.info); info.className = "wide"; tr.append(info);
    body.append(tr);
  }
  const s = data.stats;
  $("stats").textContent = s.total
    ? `проверок: ${s.total} · успешных: ${s.ok} · доступность: ${s.uptime}% · среднее время: ${s.avg_ms ?? "—"} мс`
    : "";
}

let telegram = null;

function renderTelegram(tg) {
  telegram = tg;
  const el = $("telegram-state");
  if (!tg.configured) { el.textContent = "уведомления не настроены"; el.className = "pill muted"; return; }
  if (tg.last_error) { el.textContent = "уведомления: ошибка отправки"; el.className = "pill fail"; return; }
  if (!tg.enabled) { el.textContent = "уведомления выключены"; el.className = "pill warn"; return; }
  el.textContent = "уведомления включены" + (tg.sent ? ` · отправлено ${tg.sent}` : "");
  el.className = "pill ok";
}

let auth = null;

function renderAuth(a) {
  auth = a;
  const el = $("auth-state");
  $("logout").hidden = !a.enabled;
  if (!a.enabled) {
    // Не украшение: без пароля интерфейс открыт любому, кто дотянулся до порта.
    el.textContent = "вход не настроен";
    el.className = "pill warn";
    return;
  }
  el.textContent = a.password_set ? "вход по паролю" : "вход только по токену";
  el.className = "pill " + (a.password_set ? "ok" : "warn");
}

function select(id) {
  selected = id;
  $("export").href = "/export.csv?target=" + id;
  refresh();
}

async function refresh() {
  try {
    const state = await api("/api/state");
    $("db").textContent = state.db;
    // Про предел лучше узнавать заранее, а не из отказа при добавлении.
    $("count").textContent = `${state.targets.length} из ${state.targets_max}`;
    $("count").className = state.targets.length >= state.targets_max ? "warn" : "muted";
    $("monitor").textContent = state.monitoring ? "Остановить мониторинг" : "Запустить мониторинг";
    $("monitor-state").textContent = state.monitoring ? "работает" : "остановлен";
    $("monitor-state").className = "pill " + (state.monitoring ? "ok" : "muted");
    renderTelegram(state.telegram);
    renderAuth(state.auth);
    if (selected !== null && !state.targets.some((t) => t.id === selected)) selected = null;
    if (selected === null && state.targets.length) selected = state.targets[0].id;
    $("export").href = selected === null ? "/export.csv" : "/export.csv?target=" + selected;
    renderTargets(state.targets);
    renderHistory(selected === null ? null
      : await api(`/api/targets/${selected}/history?failures=${$("failures").checked ? 1 : 0}`));
  } catch (e) {
    toast("Связь с сервером потеряна: " + e.message, true);
  }
}

async function act(fn, okText) {
  try { await fn(); if (okText) toast(okText); await refresh(); }
  catch (e) { toast(e.message, true); }
}

function openEditor(t) {
  editing = t ? t.id : null;
  $("editor-title").textContent = t ? "Изменение адреса" : "Новый адрес";
  $("f-url").value = t ? t.url : "";
  $("f-interval").value = t ? t.interval_seconds : 300;
  $("f-timeout").value = t ? t.timeout_seconds : 10;
  $("f-method").value = t ? t.method : "GET";
  $("f-expected").value = t && t.expected_status !== null ? t.expected_status : "";
  $("f-verify").checked = t ? t.verify_tls : true;
  $("f-redirects").checked = t ? t.follow_redirects : true;
  $("f-private").checked = t ? t.allow_private_redirects : false;
  $("f-enabled").checked = t ? t.enabled : true;
  $("editor").showModal();
}

$("editor-cancel").onclick = () => $("editor").close();
$("editor-save").onclick = async () => {
  const payload = {
    url: $("f-url").value,
    interval_seconds: $("f-interval").value,
    timeout_seconds: $("f-timeout").value,
    method: $("f-method").value,
    expected_status: $("f-expected").value === "" ? null : $("f-expected").value,
    verify_tls: $("f-verify").checked,
    follow_redirects: $("f-redirects").checked,
    allow_private_redirects: $("f-private").checked,
    enabled: $("f-enabled").checked,
  };
  if (!payload.verify_tls && String(payload.url).toLowerCase().startsWith("https://")) {
    if (!confirm("Проверка сертификата отключена.\\n\\nПодлинность сервера и совпадение имени хоста " +
                 "проверяться не будут: подмена соединения останется незамеченной. " +
                 "Такие проверки помечаются в истории как «OK*».\\n\\nПродолжить?")) return;
  }
  try {
    await api(editing === null ? "/api/targets" : "/api/targets/" + editing, payload);
    $("editor").close();
    toast(editing === null ? "Адрес добавлен" : "Изменения сохранены");
    await refresh();
  } catch (e) { toast(e.message, true); }
};

function tgStatusText(tg) {
  if (!tg.configured) return "Не настроено: нужны токен и chat_id.";
  const src = (k) => ({ env: "переменная окружения", "файл": "файл секрета",
                        "настройки": "задано здесь" }[k] || "не задано");
  let text = `Токен: ${src(tg.token_source)} · chat_id: ${src(tg.chat_source)} · отправлено: ${tg.sent}`;
  if (tg.last_error) text += `\\nПоследняя ошибка: ${tg.last_error}`;
  return text;
}

async function openTelegram() {
  const tg = telegram || (await api("/api/state")).telegram;
  $("tg-token").value = "";
  $("tg-token").placeholder = tg.token_set
    ? "задан — оставьте пустым, чтобы не менять" : "укажите токен от @BotFather";
  $("tg-chat").value = tg.chat_id || "";
  $("tg-threshold").value = tg.threshold;
  $("tg-repeat").value = tg.repeat_minutes;
  $("tg-enabled").checked = tg.enabled;
  $("tg-status").textContent = tgStatusText(tg);
  $("tg").showModal();
}

async function saveTelegram(extra) {
  const payload = Object.assign({
    token: $("tg-token").value,
    chat_id: $("tg-chat").value,
    threshold: $("tg-threshold").value,
    repeat_minutes: $("tg-repeat").value,
    enabled: $("tg-enabled").checked,
  }, extra || {});
  const tg = await api("/api/telegram", payload);
  telegram = tg;
  $("tg-token").value = "";
  $("tg-status").textContent = tgStatusText(tg);
  renderTelegram(tg);
  return tg;
}

$("telegram").onclick = () => openTelegram().catch((e) => toast(e.message, true));
$("tg-cancel").onclick = () => $("tg").close();
$("tg-save").onclick = async () => {
  try { await saveTelegram(); toast("Настройки уведомлений сохранены"); }
  catch (e) { toast(e.message, true); }
};
$("tg-reset").onclick = async () => {
  if (!confirm("Убрать токен и chat_id, заданные здесь, и вернуться к переменным окружения?")) return;
  try { await saveTelegram({ reset: true }); await openTelegram(); toast("Переопределения сброшены"); }
  catch (e) { toast(e.message, true); }
};
$("tg-test").onclick = async () => {
  try {
    await saveTelegram();
    await api("/api/telegram/test", {});
    toast("Тестовое сообщение отправлено");
  } catch (e) { toast(e.message, true); $("tg-status").textContent = e.message; }
};

$("transfer").onclick = () => {
  $("tr-replace").checked = false;
  $("tr-status").textContent = "";
  $("tr").showModal();
};
$("tr-close").onclick = () => $("tr").close();
$("tr-pick").onclick = () => $("tr-file").click();
$("tr-file").onchange = async () => {
  const file = $("tr-file").files[0];
  if (!file) return;
  const replace = $("tr-replace").checked;
  if (replace && !confirm("Заменить список целиком?\\n\\nЦели, которых нет в файле, " +
                          "будут удалены вместе со всей их историей.")) {
    $("tr-file").value = ""; return;
  }
  try {
    const payload = JSON.parse(await file.text());
    // Файл мог прийти со стороны. Он способен разрешить цели ходить по
    // редиректам во внутреннюю сеть и отключить проверку сертификата —
    // спрашиваем до применения, а не сообщаем после.
    const list = Array.isArray(payload.targets) ? payload.targets : [];
    const priv = list.filter((t) => t && t.allow_private_redirects === true).length;
    const noTls = list.filter((t) => t && t.verify_tls === false).length;
    if (priv || noTls) {
      const lines = ["В файле есть адреса с ослабленной защитой:", ""];
      if (priv) lines.push(`• ${priv} — разрешены редиректы во внутреннюю сеть`);
      if (noTls) lines.push(`• ${noTls} — отключена проверка TLS-сертификата`);
      lines.push("", "Импортировать как есть?");
      if (!confirm(lines.join("\\n"))) { $("tr-file").value = ""; return; }
    }
    payload.replace = replace;
    const r = await api("/api/import", payload);
    const parts = [`добавлено ${r.added}`, `обновлено ${r.updated}`];
    if (r.removed) parts.push(`удалено ${r.removed}`);
    parts.push(`настроек ${r.settings}`);
    if (r.private_redirects) parts.push(`с редиректами внутрь: ${r.private_redirects}`);
    if (r.unverified_tls) parts.push(`без проверки TLS: ${r.unverified_tls}`);
    $("tr-status").textContent = "Готово: " + parts.join(", ");
    toast("Импорт выполнен: " + parts.join(", "));
    await refresh();
  } catch (e) {
    const text = e instanceof SyntaxError ? "Это не файл JSON" : e.message;
    $("tr-status").textContent = text;
    toast(text, true);
  } finally {
    $("tr-file").value = "";   // иначе повторный выбор того же файла не сработает
  }
};

function authStatusText(a) {
  if (!a.enabled) return "Пароль не задан: вход не спрашивается ни у кого.";
  const src = { env: "переменная окружения", "файл": "файл секрета",
                "настройки": "задан здесь" }[a.password_source] || "не задан";
  const parts = [a.password_set ? `Пароль: ${src}` : "Пароль не задан"];
  if (a.token_set) parts.push("токен для скриптов задан");
  parts.push(`открытых сессий: ${a.sessions}`);
  return parts.join(" · ");
}

async function openAuth() {
  const a = auth || (await api("/api/state")).auth;
  $("au-current").value = "";
  $("au-new").value = "";
  $("au-again").value = "";
  // Текущий пароль спрашиваем, только когда он есть: сервер в этом случае
  // его и не проверяет, а пустое поле сбивало бы с толку.
  $("au-current-row").hidden = !a.password_set;
  $("au-reset").hidden = !(a.password_set && a.password_source === "настройки");
  $("au-status").textContent = authStatusText(a);
  $("au").showModal();
}

async function saveAuth(extra) {
  const payload = Object.assign({ current: $("au-current").value }, extra || {});
  const r = await api("/api/auth", payload);
  $("au-current").value = ""; $("au-new").value = ""; $("au-again").value = "";
  await refresh();
  return r;
}

$("auth").onclick = () => openAuth().catch((e) => toast(e.message, true));
$("au-cancel").onclick = () => $("au").close();
$("au-save").onclick = async () => {
  if ($("au-new").value !== $("au-again").value) {
    $("au-status").textContent = "Пароли не совпадают";
    return;
  }
  try {
    await saveAuth({ password: $("au-new").value });
    $("au").close();
    toast("Пароль сохранён, остальные сессии сброшены");
  } catch (e) { $("au-status").textContent = e.message; toast(e.message, true); }
};
$("au-reset").onclick = async () => {
  if (!confirm("Убрать пароль?\\n\\nПосле этого интерфейсом сможет распоряжаться " +
               "любой, кто дотянется до порта.")) return;
  try {
    await saveAuth({ reset: true });
    $("au").close();
    toast("Пароль убран");
  } catch (e) { $("au-status").textContent = e.message; toast(e.message, true); }
};
$("logout").onclick = async () => {
  try { await api("/api/logout", {}); } catch (e) { /* всё равно уходим */ }
  location.reload();
};

$("add").onclick = () => openEditor(null);
$("monitor").onclick = () => act(async () => {
  const state = await api("/api/state");
  await api("/api/monitoring", { running: !state.monitoring });
});
$("failures").onchange = refresh;
$("clear").onclick = () => {
  if (selected === null) return toast("Сначала выберите адрес", true);
  if (confirm("Удалить историю выбранного адреса?"))
    act(() => api("/api/history/clear", { target_id: selected }), "История очищена");
};
$("settings").onclick = async () => {
  const state = await api("/api/state");
  const value = prompt("Хранить историю, дней (0 — бессрочно):", state.retention_days);
  if (value === null) return;
  act(async () => {
    const r = await api("/api/settings", { retention_days: value });
    toast(`Сохранено. Удалено записей: ${r.removed}`);
  });
};

refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""


LOGIN_PAGE = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Вход · HTTPSChecker</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
  :root {
    color-scheme: light dark;
    --bg: #f5f6f8; --panel: #ffffff; --line: #dcdfe4; --text: #1b1d21;
    --muted: #6b7280; --fail: #b00020; --accent: #2456c7; --accent-text: #ffffff;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #16181d; --panel: #1e2127; --line: #2f333b; --text: #e6e8ec;
      --muted: #9aa1ad; --fail: #ff6b7f; --accent: #5b8cff; --accent-text: #0d1017;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: var(--bg); color: var(--text);
    font: 14px/1.45 system-ui, "Segoe UI", Roboto, sans-serif;
  }
  form {
    display: grid; gap: 14px; padding: 26px; width: min(360px, 92vw);
    background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  }
  h1 { font-size: 17px; margin: 0; font-weight: 650; }
  label { display: grid; gap: 5px; font-size: 13px; }
  input {
    font: inherit; padding: 7px 9px; border-radius: 6px;
    border: 1px solid var(--line); background: var(--bg); color: var(--text);
  }
  button {
    font: inherit; padding: 7px 11px; border-radius: 6px; cursor: pointer;
    background: var(--accent); border: 1px solid var(--accent); color: var(--accent-text);
  }
  button[disabled] { opacity: .6; cursor: progress; }
  .muted { color: var(--muted); margin: 0; font-size: 13px; }
  .err { color: var(--fail); margin: 0; font-size: 13px; }
</style>
</head>
<body>
<form id="form">
  <h1>HTTPSChecker</h1>
  <p class="muted">Служба закрыта паролем.</p>
  <label>Пароль
    <input type="password" id="password" autocomplete="current-password" autofocus required>
  </label>
  <p id="error" class="err" hidden></p>
  <p id="nojs" class="err">Для входа нужен JavaScript — включите его для этой страницы.</p>
  <button type="submit" id="submit">Войти</button>
</form>
<script>
const form = document.getElementById("form");
const error = document.getElementById("error");
const password = document.getElementById("password");
const submit = document.getElementById("submit");

// Скрипт работает — значит предупреждение не нужно. Если его заблокировали
// (отключён JavaScript, разошедшийся хеш в политике), надпись останется на
// месте и объяснит, почему кнопка ничего не делает.
document.getElementById("nojs").hidden = true;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-HTTPSChecker": "1" },
      body: JSON.stringify({ password: password.value }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    location.replace("/");
    return;                        // страница уходит — поле не трогаем
  } catch (e) {
    error.textContent = e.message;
    error.hidden = false;
    password.value = "";
    password.focus();
    submit.disabled = false;
  }
});
</script>
</body>
</html>
"""


# Иконка вкладки. Свой файл, а не data-URI: так в политике достаточно
# img-src 'self' и не приходится разрешать схему data:. Заодно на этот адрес
# отвечает и автоматический запрос браузера за /favicon.ico.
# Галочка на плашке цвета интерфейса; в тёмной теме плашка светлее.
FAVICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <style>
    .tile { fill: #2456c7 }
    @media (prefers-color-scheme: dark) { .tile { fill: #5b8cff } }
  </style>
  <rect class="tile" width="32" height="32" rx="7"/>
  <path d="M9 16.5l4.6 4.6L23 11.7" fill="none" stroke="#fff"
        stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def _hash(content: str) -> str:
    """Хеш содержимого встроенного блока в формате, который понимает браузер."""
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def _block(tag: str, source: str) -> str:
    match = re.search(rf"<{tag}>(.*?)</{tag}>", source, re.S)
    if match is None:  # pragma: no cover — страницы собираются здесь же
        raise RuntimeError(f"на странице нет блока <{tag}>")
    return match.group(1)


def _page_csp(source: str) -> str:
    """Политика для страницы: хеши считаются из неё самой.

    Вместо 'unsafe-inline' — хеши конкретных блоков: если на страницу
    когда-нибудь просочится чужой скрипт, выполнить его браузер откажется.
    Inline-атрибутов style= в разметке нет намеренно — они потребовали бы
    вернуть 'unsafe-inline' обратно. У страницы входа блоки свои, поэтому и
    политика у неё своя: разметка и правило меняются вместе и разойтись не могут.
    """
    return "; ".join(
        (
            "default-src 'none'",
            f"script-src {_hash(_block('script', source))}",
            f"style-src {_hash(_block('style', source))}",
            "connect-src 'self'",   # fetch к своему же API
            "img-src 'self'",       # иконка вкладки; при default-src 'none' без этого не загрузится
            "form-action 'self'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
        )
    )


PAGE_CSP = _page_csp(PAGE)
LOGIN_CSP = _page_csp(LOGIN_PAGE)

# Для JSON и CSV не нужен вообще ни один источник.
DATA_CSP = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
