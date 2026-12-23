"use strict";

(() => {
  const endpoint = "https://tcyzzjhhvilcqzfbuwzk.supabase.co/rest/v1/rpc/connect_guest";
  const publishableKey = "sb_publishable_xXpiODwl5YbgGH0d9DWGgw_G2spsV4l";
  const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
  const token = location.hash.slice(1);
  const el = id => document.getElementById(id);
  const text = (id, value) => { el(id).textContent = value; };
  const show = (id, visible) => { el(id).hidden = !visible; };
  const knownErrors = ["invite_unavailable", "event_closed", "already_checked_in", "invalid_response", "invalid_meal"];

  const preferred = navigator.languages?.length ? navigator.languages : [navigator.language];
  const languageCode = locale => locale.split("-")[0].toLowerCase();
  let lang = preferred.map(languageCode).find(code => Object.hasOwn(messages, code)) || "en";
  let guest;
  let editing = false;
  let busy = false;
  let error = "";
  let notice = "loading";

  function translate() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.title = messages[lang].invitation + " · MelliConnect";
    el("language").value = lang;
    for (const node of document.querySelectorAll("[data-label]")) {
      node.textContent = messages[lang][node.dataset.label];
    }
  }

  function renderNotice() {
    const m = messages[lang];
    const headings = { loading: m.loading, invite_unavailable: m.unavailable, event_closed: m.closed };
    show("invitation", false);
    show("notice", true);
    text("notice-title", headings[notice] || m.offline);
    text("notice-text", notice === "loading" ? "" : m[notice]);
    show("retry", notice === "network");
  }

  function renderDates() {
    const start = new Date(guest.starts_at);
    const end = guest.ends_at ? new Date(guest.ends_at) : null;
    const locale = preferred.find(tag => languageCode(tag) === lang) || lang;
    const day = new Intl.DateTimeFormat(locale, { dateStyle: "full" });
    const clock = new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "2-digit", timeZoneName: "short" });
    if (end && day.format(start) !== day.format(end)) {
      text("date", day.format(start) + " · " + clock.format(start));
      text("time", "– " + day.format(end) + " · " + clock.format(end));
    } else {
      text("date", day.format(start));
      text("time", end ? clock.formatRange(start, end) : clock.format(start));
    }
    text("zone", day.resolvedOptions().timeZone.replaceAll("_", " "));
  }

  function renderDetails() {
    // Older invitations keep their original details and use the Custom presentation.
    const kind = ["Company", "Conference"].includes(guest.kind) ? guest.kind : "Custom";
    document.body.dataset.kind = kind;
    text("kind", messages[lang][kind]);
    for (const field of ["title", "name", "venue", "description"]) text(field, guest[field]);
    show("place", Boolean(guest.venue));
    renderDates();
    const lines = (guest.agenda || "").split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    show("plan", lines.length > 0);
    el("agenda").replaceChildren(...lines.map(line => {
      const row = document.createElement("li");
      const content = document.createElement("span");
      content.dir = "auto";
      content.textContent = line;
      row.append(content);
      return row;
    }));
  }

  function drawPass() {
    if (!uuid.test(guest.pass_token)) return false;
    try {
      // Generate the pass locally. Only the dedicated check-in token goes in the QR.
      const code = qrcode(0, "M");
      code.addData("mc-event:1:" + guest.pass_token);
      code.make();
      const size = code.getModuleCount();
      const cell = 6;
      const canvas = el("qr");
      canvas.width = canvas.height = (size + 8) * cell;
      canvas.setAttribute("aria-label", messages[lang].code);
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#fff";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = "#000";
      for (let y = 0; y < size; y++) {
        for (let x = 0; x < size; x++) {
          if (code.isDark(y, x)) ctx.fillRect((x + 4) * cell, (y + 4) * cell, cell, cell);
        }
      }
      return true;
    } catch {
      return false;
    }
  }

  function renderReply(meal = guest.meal) {
    const m = messages[lang];
    const attending = guest.response === "yes";
    const checked = guest.checked_in;
    const choosing = !checked && (editing || guest.response === "pending");
    show("actions", choosing);
    show("result", !choosing);
    text("error", m[error] || "");
    el("qr").width = 0;
    if (choosing) {
      text("status", busy ? m.saving : m.reply);
      text("reply-title", m.question);
      show("choices", guest.meals.length > 0);
      el("meal").replaceChildren(new Option(m.none, ""), ...guest.meals.map(item => new Option(item, item)));
      el("meal").value = guest.meals.includes(meal) ? meal : "";
      show("cancel", editing);
      return;
    }
    text("status", checked ? m.checked : attending ? m.confirmed : m.saved);
    text("reply-title", checked ? m.welcome : attending ? m.pass : m.declined);
    const issued = attending && !checked && drawPass();
    show("ticket", issued);
    text("instructions", m.show);
    text("summary", checked ? m.used : !attending ? m.update : issued ? "" : m.no_pass);
    show("assigned", attending && guest.seat);
    show("selected", attending && guest.meal);
    text("seat", guest.seat);
    text("choice", guest.meal);
    show("change", !checked);
  }

  function render() {
    if (!guest) return renderNotice();
    show("notice", false);
    show("invitation", true);
    renderDetails();
    renderReply();
  }

  async function request(response = null) {
    if (busy) return;
    if (!uuid.test(token)) {
      notice = "invite_unavailable";
      return renderNotice();
    }
    busy = true;
    error = "";
    const meal = response === null ? null : response === "yes" ? el("meal").value : "";
    if (response) {
      text("status", messages[lang].saving);
      text("error", "");
      for (const control of el("actions").querySelectorAll("button, select")) control.disabled = true;
    } else {
      notice = "loading";
      renderNotice();
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const result = await fetch(endpoint, {
        method: "POST",
        headers: { apikey: publishableKey, "Content-Type": "application/json" },
        credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
        signal: controller.signal,
        body: JSON.stringify({ p_token: token, p_response: response, p_meal: meal })
      });
      const data = await result.json();
      if (!result.ok) throw new Error(knownErrors.includes(data?.message) ? data.message : "network");
      if (!data || !Array.isArray(data.meals) || !["pending", "yes", "no"].includes(data.response)
          || !Number.isFinite(Date.parse(data.starts_at)) || (data.ends_at && !Number.isFinite(Date.parse(data.ends_at)))) {
        throw new Error("network");
      }
      guest = data;
      editing = false;
    } catch (reason) {
      const code = knownErrors.includes(reason.message) ? reason.message : "network";
      if (!guest || code === "invite_unavailable" || code === "event_closed") {
        guest = null;
        notice = code;
      } else if (code === "already_checked_in") {
        guest.checked_in = true;
        guest.pass_token = null;
        error = code;
      } else {
        error = code === "network" ? "uncertain" : code;
      }
    } finally {
      clearTimeout(timer);
      busy = false;
      for (const control of el("actions").querySelectorAll("button, select")) control.disabled = false;
    }
    render();
    if (error && guest && !guest.checked_in) el("meal").value = meal;
    if (response) el(guest ? "reply-title" : "notice-title").focus();
  }

  function edit(value) {
    editing = value;
    error = "";
    renderReply();
    el("reply-title").focus();
  }

  el("language").addEventListener("change", () => {
    lang = el("language").value;
    translate();
    if (!guest) return renderNotice();
    renderDetails();
    renderReply(el("meal").value);
  });
  el("yes").addEventListener("click", () => request("yes"));
  el("no").addEventListener("click", () => request("no"));
  el("change").addEventListener("click", () => edit(true));
  el("cancel").addEventListener("click", () => edit(false));
  el("retry").addEventListener("click", () => request());
  window.addEventListener("hashchange", () => location.reload());
  window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
  translate();
  request();
})();
