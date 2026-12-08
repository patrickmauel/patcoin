// patcoin wallet interface. All data is inserted with textContent (never innerHTML),
// so nothing from the node or user input can run as code.
"use strict";

const $ = (id) => document.getElementById(id);
let csrf = null;
let prefix = "";
let pending = null;        // the preview the user is confirming
let refreshTimer = null;
let lastPing = 0;

async function api(path, body) {
  const opts = body === undefined
    ? { credentials: "same-origin" }
    : { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf || "" },
        body: JSON.stringify(body) };
  const res = await fetch(path, opts);
  let data = {};
  try { data = await res.json(); } catch (_) { /* empty */ }
  if (res.status === 401) { showLocked("Wallet locked. Unlock to continue."); throw new Error("locked"); }
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

function toast(msg, ms = 4000) {
  const t = $("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, ms);
}

function setBusy(btn, busy, label) {
  btn.disabled = busy;
  if (label) btn.textContent = label;
}

// ---------- locked / unlocked ----------
let signupOpen = true;
let siteMode = false;      // public website: landing + read-only explorer, no wallet

function setMode(mode) {
  if (!signupOpen) mode = "login";
  const signup = mode === "signup";
  $("signup-form").hidden = !signup;
  $("login-form").hidden = signup;
  $("mode-signup").setAttribute("aria-selected", String(signup));
  $("mode-login").setAttribute("aria-selected", String(!signup));
}

function goToAuth(mode) {
  setMode(mode);
  $("auth").scrollIntoView({ behavior: "smooth", block: "start" });
  setTimeout(() => (mode === "signup" && signupOpen ? $("su-user") : $("login-user")).focus({ preventScroll: true }), 350);
}

document.querySelectorAll("[data-mode]").forEach((a) => a.addEventListener("click", (e) => {
  e.preventDefault();
  goToAuth(a.dataset.mode);
}));
document.querySelectorAll("[data-scroll]").forEach((a) => a.addEventListener("click", (e) => {
  e.preventDefault();
  $(a.dataset.scroll).scrollIntoView({ behavior: "smooth", block: "start" });
}));
$("get-wallet-top").addEventListener("click", (e) => {
  e.preventDefault();
  history.pushState(null, "", "#/");
  showLanding();
  $("start").scrollIntoView({ block: "start" });
});
$("mode-signup").addEventListener("click", () => setMode("signup"));
$("mode-login").addEventListener("click", () => setMode("login"));

function showLocked(message) {
  const wasOpen = !$("app-view").hidden;
  csrf = null;
  pending = null;
  clearInterval(refreshTimer);
  if ($("confirm").open) $("confirm").close();
  $("app-view").hidden = true;
  $("login-view").hidden = false;
  ["login-password", "su-pass", "su-pass2"].forEach((id) => { $(id).value = ""; });
  $("login-error").textContent = message || "";
  if (message || wasOpen) {
    setMode("login");
    $("auth").scrollIntoView({ block: "start" });
    $("login-password").focus({ preventScroll: true });
  }
}

function showApp() {
  if (location.hash && !location.hash.startsWith("#/")) history.replaceState(null, "", "#/");
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  window.scrollTo(0, 0);
  route();
  clearInterval(refreshTimer);
  refreshTimer = setInterval(tick, 10000);
}

function tick() {
  refresh();
  if (currentRoute().page === "explorer" && !currentRoute().before) renderBlocks(null, true);
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("login-btn");
  setBusy(btn, true, "Unlocking…");
  $("login-error").textContent = "";
  try {
    const r = await api("/api/login", { username: $("login-user").value.trim(), password: $("login-password").value });
    csrf = r.csrf;
    $("login-password").value = "";
    showApp();
  } catch (err) {
    $("login-error").textContent = err.message;
  } finally {
    setBusy(btn, false, "Unlock");
  }
});

$("lock-btn").addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch (_) { /* already locked */ }
  showLocked("Wallet locked.");
});

$("signup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("signup-error").textContent = "";
  if ($("su-pass").value !== $("su-pass2").value) {
    $("signup-error").textContent = "The passwords don't match.";
    return;
  }
  const btn = $("signup-btn");
  setBusy(btn, true, "Creating…");
  try {
    const r = await api("/api/signup", { username: $("su-user").value.trim(), password: $("su-pass").value });
    csrf = r.csrf;
    ["su-pass", "su-pass2"].forEach((id) => { $(id).value = ""; });
    // show the key in groups of 4 so it is easier to copy by hand
    $("recovery-key").textContent = r.recovery_key.match(/.{1,4}/g).join(" ");
    $("recovery-ok").checked = false;
    $("recovery-btn").disabled = true;
    $("recovery").showModal();
  } catch (err) {
    $("signup-error").textContent = err.message;
  } finally {
    setBusy(btn, false, "Create wallet");
  }
});

$("recovery-ok").addEventListener("change", () => { $("recovery-btn").disabled = !$("recovery-ok").checked; });
$("recovery").addEventListener("cancel", (e) => e.preventDefault());   // must acknowledge first
$("recovery-form").addEventListener("submit", (e) => {
  e.preventDefault();
  if (!$("recovery-ok").checked) return;
  $("recovery-key").textContent = "";
  $("recovery").close();
  showApp();
  toast("Welcome to patcoin. Share your address to get paid.", 6000);
});

// Real user activity keeps the session alive; background refreshes do not.
["keydown", "pointerdown"].forEach((ev) => document.addEventListener(ev, () => {
  if (!csrf || Date.now() - lastPing < 60000) return;
  lastPing = Date.now();
  api("/api/ping", {}).catch(() => {});
}));

// ---------- overview ----------
function cell(text, cls, attrs) {
  const td = document.createElement("td");
  td.textContent = text;
  if (cls) td.className = cls;
  for (const [k, v] of Object.entries(attrs || {})) td.setAttribute(k, v);
  return td;
}

async function refresh() {
  let d;
  try {
    d = await api("/api/overview");
  } catch (err) {
    if (err.message === "locked") return;
    $("node-status").className = "dot bad";
    $("banner").textContent = err.message;
    $("banner").hidden = false;
    return;
  }
  $("banner").hidden = true;
  $("node-status").className = "dot ok";
  $("node-status").parentElement.title = `connected to your node · block ${d.height.toLocaleString()}`;
  $("height").textContent = `#${d.height.toLocaleString()}`;
  $("whoami").textContent = d.user;
  bigAmount($("spendable"), d.spendable);
  $("total").textContent = d.balance;
  $("maturing").textContent = d.maturing;
  if (d.receive_address) $("recv-address").textContent = d.receive_address;

  const coins = $("coins");
  coins.replaceChildren();
  for (const c of d.coins) {
    const tr = document.createElement("tr");
    const type = document.createElement("td");
    type.append(link(`#/tx/${c.txid}`, c.mining_reward ? "Mining reward" : "Received"));
    tr.append(cell(c.amount, "num"), type, cell(c.confirmations.toLocaleString(), "num", { "data-m": "confirmations" }));
    const st = document.createElement("td");
    const tag = document.createElement("span");
    tag.className = c.spendable ? "tag ok" : "tag";
    tag.textContent = c.spendable ? "Spendable" : "Maturing";
    st.append(tag);
    tr.append(st);
    coins.append(tr);
  }
  $("coins-empty").hidden = d.coins.length > 0;

  const addrs = $("addresses");
  addrs.replaceChildren();
  for (const a of d.addresses) {
    const tr = document.createElement("tr");
    tr.append(cell(a.address.slice(0, 12) + "…" + a.address.slice(-6), "mono"), cell(a.received, "num"));
    tr.title = a.address;
    addrs.append(tr);
  }
}

// "14949.99998350" -> "14,949" in bold plus ".99998350" smaller
function bigAmount(node, amount) {
  const [i, f] = String(amount).split(".");
  const whole = i.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  node.replaceChildren(document.createTextNode(whole), el("span", { cls: "big-dec", text: f ? "." + f : "" }));
}

// ---------- receive ----------
$("copy-btn").addEventListener("click", async () => {
  const addr = $("recv-address").textContent;
  if (!addr) return;
  try {
    await navigator.clipboard.writeText(addr);
    toast("Address copied. Paste it to whoever is paying you.");
  } catch (_) {
    const range = document.createRange();
    range.selectNodeContents($("recv-address"));
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    toast("Press Ctrl+C to copy the selected address.");
  }
});

$("new-addr-btn").addEventListener("click", async () => {
  const btn = $("new-addr-btn");
  setBusy(btn, true);
  try {
    const r = await api("/api/new-address", {});
    $("recv-address").textContent = r.address;
    toast("New address ready.");
    refresh();
  } catch (err) {
    if (err.message !== "locked") toast(err.message);
  } finally {
    setBusy(btn, false);
  }
});

// ---------- send ----------
$("send-all").addEventListener("change", () => {
  const all = $("send-all").checked;
  $("send-amount").disabled = all;
  $("send-amount").required = !all;
  if (all) $("send-amount").value = "";
});

function sendRequest() {
  return {
    to: $("send-to").value.trim(),
    amount: $("send-amount").value.trim(),
    fee_rate: parseInt($("fee-rate").value, 10) || 1,
    send_all: $("send-all").checked,
  };
}

$("send-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("send-error").textContent = "";
  const req = sendRequest();
  if (!req.to.startsWith(prefix + "1")) {
    $("send-error").textContent = `Addresses on this network start with ${prefix}1`;
    return;
  }
  const btn = $("review-btn");
  setBusy(btn, true, "Checking…");
  try {
    const p = await api("/api/preview", req);
    pending = { req, preview: p };
    $("c-to").textContent = p.to;
    $("c-amount").textContent = `${p.amount} PAT`;
    $("c-fee").textContent = `${p.fee} PAT`;
    $("c-total").textContent = `${p.total} PAT`;
    $("c-self").hidden = !p.to_self;
    $("c-password").value = "";
    $("confirm-error").textContent = "";
    $("confirm").showModal();
    $("c-password").focus();
  } catch (err) {
    if (err.message !== "locked") $("send-error").textContent = err.message;
  } finally {
    setBusy(btn, false, "Review");
  }
});

$("cancel-btn").addEventListener("click", () => { pending = null; $("confirm").close(); });
$("confirm").addEventListener("close", () => { $("c-password").value = ""; });

$("confirm-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!pending) return;
  const btn = $("confirm-btn");
  setBusy(btn, true, "Signing…");
  $("confirm-error").textContent = "";
  try {
    const r = await api("/api/send", {
      ...pending.req,
      password: $("c-password").value,
      expect_amount: pending.preview.amount,
      expect_fee: pending.preview.fee,
    });
    $("confirm").close();
    pending = null;
    $("send-form").reset();
    $("send-amount").disabled = false;
    toast(`Sent ${r.amount} PAT. It confirms with the next block.`, 6000);
    refresh();
  } catch (err) {
    if (err.message !== "locked") $("confirm-error").textContent = err.message;
  } finally {
    $("c-password").value = "";
    setBusy(btn, false, "Sign & send");
  }
});

// ---------- explorer ----------

function el(tag, opts = {}, ...kids) {
  const n = document.createElement(tag);
  if (opts.cls) n.className = opts.cls;
  if (opts.text !== undefined) n.textContent = String(opts.text);
  if (opts.title) n.title = opts.title;
  for (const k of kids) if (k) n.append(k);
  return n;
}

// Only ever builds in-page "#/..." links, so data can never become a javascript: URL.
function link(hash, text, cls) {
  const a = el("a", { cls, text });
  a.href = hash.startsWith("#/") ? hash : "#/";
  return a;
}

const short = (h, a = 10, b = 6) => (h.length > a + b + 1 ? `${h.slice(0, a)}…${h.slice(-b)}` : h);

function ago(t) {
  const s = Math.round(Date.now() / 1000 - t);
  if (s < 0) return "just now";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
const when = (t) => new Date(t * 1000).toLocaleString();

function addrLink(addr, mine, full) {
  if (!addr) return el("span", { cls: "muted", text: "unknown" });
  const wrap = el("span", { cls: "addr-cell" }, link(`#/address/${addr}`, full ? addr : short(addr, 14, 6), "mono"));
  wrap.title = addr;
  if (mine) wrap.append(el("span", { cls: "tag ok", text: "you" }));
  return wrap;
}

function kv(rows) {
  const dl = el("dl", { cls: "kv" });
  for (const [k, v] of rows) {
    if (v === null || v === undefined) continue;
    dl.append(el("dt", { text: k }), el("dd", {}, typeof v === "object" ? v : el("span", { text: v })));
  }
  return dl;
}

function currentRoute() {
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "explorer") return { page: "explorer", before: parts[1] === "before" ? parts[2] : null };
  if (["block", "tx", "address"].includes(parts[0]) && parts[1]) return { page: parts[0], id: parts[1] };
  return { page: "wallet" };
}

let renderSeq = 0;
function showLanding() {
  $("app-view").hidden = true;
  $("login-view").hidden = false;
}

async function route() {
  if (!csrf && !siteMode) return;
  const r = currentRoute();
  if (siteMode) {
    if (r.page === "wallet") {
      showLanding();
      if (location.hash === "#start") $("start").scrollIntoView();
      return;
    }
    $("login-view").hidden = true;
    $("app-view").hidden = false;
  }
  const onWallet = r.page === "wallet";
  $("wallet-page").hidden = !onWallet;
  $("explorer-page").hidden = onWallet;
  $("tab-wallet").classList.toggle("active", onWallet);
  $("tab-explorer").classList.toggle("active", !onWallet);
  $("tab-wallet").setAttribute("aria-current", onWallet ? "page" : "false");
  $("tab-explorer").setAttribute("aria-current", onWallet ? "false" : "page");
  $("ex-error").textContent = "";
  if (onWallet) return siteMode ? undefined : refresh();
  window.scrollTo(0, 0);
  if (r.page === "explorer") return renderBlocks(r.before ? parseInt(r.before, 10) : null, false);
  const seq = ++renderSeq;
  $("ex-content").replaceChildren(el("p", { cls: "muted", text: "Loading…" }));
  try {
    const d = await api(`/api/explorer/${r.page === "tx" ? "tx" : r.page}?id=${encodeURIComponent(r.id)}`);
    if (seq !== renderSeq) return;
    const view = r.page === "block" ? blockView(d) : r.page === "tx" ? txView(d) : addressView(d);
    $("ex-content").replaceChildren(...view);
  } catch (err) {
    if (err.message === "locked" || seq !== renderSeq) return;
    $("ex-content").replaceChildren();
    $("ex-error").textContent = err.message;
  }
}
window.addEventListener("hashchange", route);

async function renderBlocks(before, quiet) {
  const seq = quiet ? renderSeq : ++renderSeq;
  if (!quiet) $("ex-content").replaceChildren(el("p", { cls: "muted", text: "Loading…" }));
  let d;
  try {
    d = await api(`/api/explorer/blocks?limit=20${before ? `&before=${before}` : ""}`);
  } catch (err) {
    if (err.message !== "locked" && !quiet) $("ex-error").textContent = err.message;
    return;
  }
  if (seq !== renderSeq || currentRoute().page !== "explorer") return;
  const body = el("tbody");
  for (const b of d.blocks) {
    const tr = el("tr");
    const h = el("td", { cls: "num" }, link(`#/block/${b.height}`, b.height.toLocaleString()));
    const age = el("td", { text: ago(b.time), title: when(b.time) });
    const miner = el("td", {}, addrLink(b.miner, b.miner_mine));
    tr.append(h, age, cell(b.txs, "num", { "data-m": b.txs === 1 ? "tx" : "txs" }),
              cell(b.reward, "num", { "data-m": "PAT" }), miner);
    body.append(tr);
  }
  const table = el("table", { cls: "stack-table" },
    el("thead", {}, el("tr", {}, el("th", { cls: "num", text: "Height" }), el("th", { text: "Age" }),
      el("th", { cls: "num", text: "Txs" }), el("th", { cls: "num", text: "Reward" }), el("th", { text: "Mined by" }))),
    body);
  const top = d.blocks.length ? d.blocks[0].height : 0;
  const bottom = d.blocks.length ? d.blocks[d.blocks.length - 1].height : 0;
  const nav = el("div", { cls: "row between" });
  nav.append(top < d.tip ? link(top + 21 > d.tip ? "#/explorer" : `#/explorer/before/${top + 21}`, "← Newer", "btn ghost")
                         : el("span"),
             bottom > 0 ? link(`#/explorer/before/${bottom}`, "Older →", "btn ghost") : el("span"));
  const card = el("section", { cls: "card" },
    el("div", { cls: "card-head" }, el("h2", { text: "Latest blocks" }),
      el("span", { cls: "muted small", text: `Chain height ${d.tip.toLocaleString()}` })),
    el("div", { cls: "table-wrap" }, table), nav);
  $("ex-content").replaceChildren(card);
}

function ioList(items, kind) {
  const ul = el("ul", { cls: "io" });
  for (const it of items) {
    const li = el("li");
    const left = el("div", { cls: "io-addr" }, addrLink(it.address, it.address_mine));
    if (kind === "in") left.append(el("div", { cls: "muted tiny" }, link(`#/tx/${it.txid}`, `from ${short(it.txid, 8, 4)}:${it.index}`)));
    if (kind === "out" && it.spent !== null && it.spent !== undefined)
      left.append(el("div", { cls: "muted tiny", text: it.spent ? "spent" : "unspent" }));
    li.append(left, el("div", { cls: "num strong-ish", text: it.amount === null ? "?" : `${it.amount}` }));
    ul.append(li);
  }
  return ul;
}

function txCard(t, heading) {
  const head = el("div", { cls: "card-head" },
    heading || link(`#/tx/${t.txid}`, short(t.txid, 16, 8), "mono"),
    t.coinbase ? el("span", { cls: "tag", text: "mining reward" }) : t.fee !== null ? el("span", { cls: "muted small", text: `fee ${t.fee}` }) : null);
  const ins = t.coinbase ? el("p", { cls: "muted small", text: "Newly created coins (block reward + fees)" }) : ioList(t.inputs, "in");
  const flow = el("div", { cls: "flow" },
    el("div", {}, el("div", { cls: "muted tiny label-cap", text: "From" }), ins),
    el("div", { cls: "arrow", text: "→" }),
    el("div", {}, el("div", { cls: "muted tiny label-cap", text: "To" }), ioList(t.outputs, "out")));
  return el("div", { cls: "tx" }, head, flow);
}

function blockView(b) {
  const title = el("div", { cls: "card-head" }, el("h2", { text: `Block ${b.height.toLocaleString()}` }),
    el("div", { cls: "row tight" },
      b.height > 0 ? link(`#/block/${b.height - 1}`, "← Prev", "btn ghost") : null,
      b.next_hash ? link(`#/block/${b.height + 1}`, "Next →", "btn ghost") : null));
  const info = el("section", { cls: "card" }, title, kv([
    ["Hash", el("span", { cls: "mono wrap", text: b.hash })],
    ["Time", `${when(b.time)} (${ago(b.time)})`],
    ["Confirmations", b.confirmations.toLocaleString()],
    ["Transactions", b.txs.toLocaleString()],
    ["Mined by", addrLink(b.miner, b.miner_mine, true)],
    ["Reward", `${b.reward} PAT`],
    ["Fees", `${b.fees} PAT`],
    ["Size", `${b.size.toLocaleString()} bytes`],
    ["Previous block", b.height > 0 ? link(`#/block/${b.prev_hash}`, b.prev_hash, "mono wrap") : "none (genesis)"],
    ["Merkle root", el("span", { cls: "mono wrap", text: b.merkle_root })],
    ["Nonce", b.nonce.toLocaleString()],
    ["Target", el("span", { cls: "mono wrap", text: b.target })],
  ]));
  const txs = el("section", { cls: "card" }, el("h2", { text: `Transactions (${b.txs})` }),
    ...b.transactions.map((t) => txCard(t)));
  if (b.more_txs) txs.append(el("p", { cls: "muted small", text: `…and ${b.more_txs} more` }));
  return [info, txs];
}

function txView(t) {
  const status = t.status === "confirmed"
    ? `Confirmed (${t.confirmations.toLocaleString()} confirmations)` : "Pending: waiting for the next block";
  const info = el("section", { cls: "card" }, el("h2", { text: "Transaction" }), kv([
    ["Id", el("span", { cls: "mono wrap", text: t.txid })],
    ["Status", el("span", { cls: t.status === "confirmed" ? "ok-text" : "warn-text", text: status })],
    ["Block", t.height !== undefined ? link(`#/block/${t.height}`, t.height.toLocaleString()) : null],
    ["Time", t.time ? `${when(t.time)} (${ago(t.time)})` : null],
    ["Total sent", `${t.total_out} PAT`],
    ["Fee", t.fee !== null ? `${t.fee} PAT` : null],
    ["Size", `${t.size.toLocaleString()} bytes`],
  ]));
  return [info, el("section", { cls: "card" }, txCard(t, el("h2", { text: "Inputs and outputs" })))];
}

function addressView(a) {
  const head = el("div", { cls: "card-head" }, el("h2", { text: "Address" }),
    a.address_mine ? el("span", { cls: "tag ok", text: "in your wallet" }) : null);
  const info = el("section", { cls: "card" }, head,
    el("div", { cls: "address", text: a.address }),
    kv([["Balance", `${a.balance} PAT`], ["Unspent outputs", a.count.toLocaleString()]]));
  const body = el("tbody");
  for (const u of a.unspent) {
    body.append(el("tr", {}, el("td", { cls: "num", text: u.amount }),
      el("td", {}, link(`#/tx/${u.txid}`, short(u.txid, 10, 6), "mono")),
      el("td", { cls: "num" }, link(`#/block/${u.height}`, `#${u.height.toLocaleString()}`)),
      el("td", { text: u.coinbase ? "Mining reward" : "Payment" })));
  }
  const list = el("section", { cls: "card" }, el("h2", { text: "Unspent coins at this address" }),
    a.unspent.length
      ? el("div", { cls: "table-wrap" }, el("table", { cls: "stack-table" },
          el("thead", {}, el("tr", {}, el("th", { cls: "num", text: "Amount" }), el("th", { text: "Transaction" }),
            el("th", { cls: "num", text: "Block" }), el("th", { text: "Type" }))), body))
      : el("p", { cls: "muted small", text: "Nothing unspent here." }));
  if (a.count > a.unspent.length) list.append(el("p", { cls: "muted small", text: `Showing the newest ${a.unspent.length}.` }));
  if (a.empty) list.append(el("p", { cls: "muted small", text: `Plus ${a.empty.toLocaleString()} empty (0 PAT) mining rewards, not listed.` }));
  return [info, list];
}

$("ex-search").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = $("ex-query").value.trim();
  if (!q) return;
  $("ex-error").textContent = "";
  try {
    const r = await api(`/api/explorer/search?id=${encodeURIComponent(q)}`);
    $("ex-query").value = "";
    location.hash = `#/${r.type}/${encodeURIComponent(r.id)}`;
  } catch (err) {
    if (err.message !== "locked") $("ex-error").textContent = err.message;
  }
});

// ---------- start ----------
(async function init() {
  try {
    const s = await api("/api/status");
    prefix = s.prefix;
    const isMain = s.network.endsWith("main");
    document.querySelectorAll(".net-badge, .net-badge-text").forEach((b) => {
      b.textContent = isMain ? "mainnet" : s.network.replace("patcoin-", "") + " · test coins";
      if (isMain) b.classList.add("main");
    });
    if (s.mode === "site") {
      siteMode = true;
      document.body.classList.add("mode-site");
      document.title = "patcoin: post-quantum money";
      $("tab-wallet").textContent = "Home";
      $("cmd-clone").textContent = s.repo ? `git clone ${s.repo}\ncd ${s.repo.replace(/\/$/, "").split("/").pop().replace(/\.git$/, "")}`
                                          : "(download link coming soon)";
      $("cmd-node").textContent = `python3 -m patcoin node --peer ${s.peer || "<seed node URL>"}`;
      setInterval(() => {
        const r = currentRoute();
        if (r.page === "explorer" && !r.before && !$("app-view").hidden) renderBlocks(null, true);
      }, 15000);
      return route();
    }
    signupOpen = s.signup;
    if (!signupOpen) $("mode-signup").hidden = true;
    setMode(signupOpen ? "signup" : "login");
    $("send-to").placeholder = `${prefix}1…`;
    // A page reload loses the CSRF token, so always ask for the password again.
    if (s.unlocked) { try { await api("/api/logout", {}); } catch (_) { /* fine */ } }
    showLocked("");
  } catch (err) {
    showLocked("Cannot reach the wallet service.");
  }
})();
