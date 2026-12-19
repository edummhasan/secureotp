"use strict";
let token = null;
const $ = (id) => document.getElementById(id);

async function api(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;
  const r = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function showError(e) { $("error").textContent = e ? e.message : ""; }

function render(s) {
  $("status-text").textContent = s.message;
  $("number").textContent = s.number;
  $("help").textContent = s.inPersonHelp;
  const on = s.status === "ACTIVE" || s.status === "LIMITED_AFTER_SIM_CHANGE";
  $("btn-off").hidden = !on && s.status !== "WAITING_FOR_SIM";
  $("btn-lost").hidden = !on;
  $("btn-on").textContent = on ? "Moved to a new SIM on the same number? Set up again" : "Turn on SecureOTP";
  if (s.status === "OFF") $("setup").hidden = true;  // keep the code on screen until the SIM is done
}

async function refresh() {
  try { showError(null); render(await api("GET", "/api/secureotp")); } catch (e) { showError(e); }
}

$("btn-signin").onclick = async () => {
  try {
    showError(null);
    token = (await api("POST", "/api/session", { account: $("account").value.trim() })).token;
    $("signin").hidden = true; $("main").hidden = false;
    await refresh();
  } catch (e) { showError(e); }
};

$("btn-on").onclick = async () => {
  try {
    showError(null);
    const c = await api("POST", "/api/secureotp/turn-on");
    $("code").textContent = c.code;
    $("instructions").textContent = c.instructions;
    $("setup").hidden = false;
    await refresh();
  } catch (e) { showError(e); }
};

$("btn-off").onclick = async () => {
  if (!window.confirm("Turn off SecureOTP? Demo Bank will go back to its usual way of sending codes.")) return;
  try { showError(null); render(await api("POST", "/api/secureotp/turn-off")); } catch (e) { showError(e); }
};

$("btn-lost").onclick = async () => {
  if (!window.confirm("Remove Demo Bank from the lost phone's SIM now?")) return;
  try { showError(null); render(await api("POST", "/api/secureotp/report-lost")); } catch (e) { showError(e); }
};

$("btn-refresh").onclick = refresh;
$("btn-signout").onclick = () => { token = null; $("main").hidden = true; $("signin").hidden = false; };
