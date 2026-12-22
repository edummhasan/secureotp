"use strict";
let token = null;
const $ = (id) => document.getElementById(id);

async function api(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;
  const r = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json();
  if (!r.ok) {
    if (r.status === 401 && token) signedOut();
    const e = new Error(data.error || ("HTTP " + r.status));
    e.codeNeeded = !!data.codeNeeded;
    throw e;
  }
  return data;
}

function signedOut() {
  token = null;
  for (const id of ["main", "setup", "confirm"]) $(id).hidden = true;
  $("code").textContent = "";
  $("signin").hidden = false;
}

/** Runs an action; if the sign-in is too old for it, asks for a new code and runs it again. */
async function act(run) {
  try { showError(null); await run(); } catch (e) {
    showError(e);
    if (!e.codeNeeded) return;
    $("confirm").hidden = false;
    $("otp2").value = "";
    $("otp2").focus();
    $("btn-confirm").onclick = async () => {
      try {
        showError(null);
        await api("POST", "/api/session/confirm", { code: $("otp2").value.trim() });
        $("confirm").hidden = true;
        await act(run);
      } catch (e2) { showError(e2); }
    };
  }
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
    token = (await api("POST", "/api/session", {
      account: $("account").value.trim(), password: $("password").value, code: $("otp").value.trim() })).token;
    $("password").value = $("otp").value = "";
    $("signin").hidden = true; $("main").hidden = false;
    await refresh();
  } catch (e) { showError(e); }
};

$("btn-on").onclick = () => act(async () => {
  const c = await api("POST", "/api/secureotp/turn-on");
  $("code").textContent = c.code;
  $("instructions").textContent = c.instructions;
  $("setup").hidden = false;
  await refresh();
});

$("btn-off").onclick = () => {
  if (!window.confirm("Turn off SecureOTP? Demo Bank will go back to its usual way of sending codes.")) return;
  act(async () => render(await api("POST", "/api/secureotp/turn-off")));
};

$("btn-lost").onclick = () => {
  if (!window.confirm("Remove Demo Bank from the lost phone's SIM now?")) return;
  act(async () => render(await api("POST", "/api/secureotp/report-lost")));
};

$("btn-refresh").onclick = refresh;
$("btn-signout").onclick = async () => {
  try { await api("DELETE", "/api/session"); } catch (e) { /* signed out here in any case */ }
  signedOut();
};
