// Status page grouping and End all (page and dialog): the real code cut from app.js on stub nodes. No mock backend ships in the app.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync(require.resolve("../ui/app.js"), "utf8");
const cut = (from, to) => source.slice(source.indexOf(from), source.indexOf(to, source.indexOf(from)));
const line = (from) => cut(from, "\n");
const plain = (v) => (v === undefined ? v : JSON.parse(JSON.stringify(v)));
const treeText = (node) => !node ? "" : typeof node === "string" ? node : [node.textContent || "", ...(node.children || []).map(treeText)].join(" ");
const walk = (node, out = []) => { out.push(node); for (const c of node.children || []) if (c && typeof c === "object") walk(c, out); return out; };

const PI = { type: "kind", value: "pi" }, CLAUDE = { type: "kind", value: "claude" };
const lease = (name, over = {}) => ({ name, to: PI, to_label: "pi agents", granted: 1000, expires: 5000, remaining: 3600, scope: {}, uses: 0, ...over });
const yoloRow = (name, over = {}) => lease(name, { yolo: true, expires: 5500, ...over });
// pi: three secrets from one grant, one from a later grant, one with other limits, one folder YOLO. claude: one secret.
const LEASES = () => [lease("a/c"), lease("a/a"), lease("a/b"), lease("a/d", { expires: 6000 }), lease("a/e", { scope: { max_uses: 3 } }), yoloRow("stripe/"), lease("a/a", { to: CLAUDE, to_label: "claude agents" })];

function scene(leases, { confirm = true, fail = null } = {}) {
  const nodes = new Map(), calls = [], toasts = [], confirms = [], reloads = [];
  const node = (id) => { if (!nodes.has(id)) nodes.set(id, { id, textContent: "", children: [], replaceChildren(...c) { this.children = c; } }); return nodes.get(id); };
  const make = (tag, props = {}, ...children) => {
    const n = { tag, ...props, children: children.filter((c) => c != null), listeners: {} };
    n.addEventListener = (type, fn) => { n.listeners[type] = fn; };
    n.setAttribute = (k, v) => { n[k] = v; };
    n.click = () => n.listeners.click();
    return n;
  };
  const context = vm.createContext({
    $: node, el: make, secrets: [], toast: (...a) => toasts.push(a), levelGlyph: () => ({ tag: "svg" }), clockGlyph: () => ({ tag: "svg" }),
    accessOf: () => "agents-touch", durShort: () => "1h", endsAt: (ts) => `ends time:${ts}`,
    call: async (cmd, args, ctl) => { calls.push({ cmd, args: plain(args), ctl }); if (fail === cmd) throw new Error("refused"); return []; },
    confirmDialog: async (...a) => { confirms.push(plain(a)); return confirm; },
    loadSecrets: async () => { reloads.push("secrets"); }, loadStatusPage: () => { reloads.push("page"); },
  });
  for (const part of [
    line("const plural ="), cut("// Option value the Give-access select uses", "// Agent types offered in every"),
    cut("const scopeFolders =", "// Details dialog target"), line("const tildePath ="),
    cut("function leaseScopeLine(", '// "ends '), cut('// Status page: "Show names"', "// Read-only view of cfg.policy"),
  ]) vm.runInContext(part, context);
  vm.runInContext(`renderLeases(${JSON.stringify(leases)})`, context);
  const rows = () => node("status-leases").children;
  const find = (label) => walk({ children: rows() }).find((n) => n["aria-label"] === label);
  const redraw = () => vm.runInContext(`renderLeases(${JSON.stringify(leases)})`, context);
  return { node, calls, toasts, confirms, reloads, rows, find, redraw, run: (expr) => plain(vm.runInContext(expr, context)) };
}

test("groupLeaseSets: one entry per agent by name; one set per grant; a YOLO row is its own set; sets by end", () => {
  const s = scene([]);
  const groups = s.run(`groupLeaseSets(${JSON.stringify(LEASES())})`);
  assert.deepEqual(groups.map((g) => g.who), ["claude", "pi"]);
  assert.deepEqual(groups.map((g) => g.key), ["claude", "pi"]);
  assert.deepEqual(groups[1].sets.map((x) => [x.id, x.yolo, x.items.map((l) => l.name)]), [
    ["5000|Any folder", false, ["a/a", "a/b", "a/c"]],
    ["5000|Any folder · 3 uses max", false, ["a/e"]], // the same end, other limits: its own set
    ["yolo:stripe/", true, ["stripe/"]],
    ["6000|Any folder", false, ["a/d"]],
  ]);
  assert.deepEqual(groups[1].sets.map((x) => x.expires), [5000, 5000, 5500, 6000]);
  assert.deepEqual(groups[0].sets.map((x) => x.items.length), [1]);
  assert.deepEqual(s.run("groupLeaseSets([])"), []);
  // The three-set case of the plan: three secrets of one grant, one of another grant, one YOLO row.
  const three = s.run(`groupLeaseSets(${JSON.stringify([lease("a/x"), lease("a/y"), lease("a/z"), lease("a/w", { expires: 9000 }), yoloRow("f/")])})`);
  assert.equal(three.length, 1);
  assert.deepEqual(three[0].sets.map((x) => x.items.length), [3, 1, 1]);
});

test("renderLeases: the count names agents and different items; no rows gives the empty row", () => {
  const s = scene(LEASES());
  assert.equal(s.node("status-leases-count").textContent, "2 agents · 6 items");
  const none = scene([]);
  assert.equal(none.node("status-leases-count").textContent, "");
  assert.equal(none.rows().length, 1);
  assert.equal(none.rows()[0].class, "lrow empty");
  assert.equal(none.rows()[0].textContent, "No temporary access right now.");
  assert.equal(scene([lease("a/a")]).node("status-leases-count").textContent, "1 agent · 1 item");
});

test("renderLeases: a head row with End all only for an agent with more than one row", () => {
  const s = scene(LEASES());
  const heads = s.rows().filter((r) => r.class === "lrow lhead");
  assert.equal(heads.length, 1);
  assert.match(treeText(heads[0]), /pi/);
  assert.match(treeText(heads[0]), /4 grants · 6 items/);
  const end = heads[0].children[1];
  assert.equal(end.textContent, "End all");
  assert.equal(end.class, "btn sm danger-ghost");
  assert.equal(end["aria-label"], "End all temporary access for pi");
  assert.equal(s.find("End all temporary access for claude"), undefined);
  // One agent with one set of two items also gets a head row.
  const two = scene([lease("a/a"), lease("a/b")]);
  assert.equal(two.rows().filter((r) => r.class === "lrow lhead").length, 1);
  assert.match(treeText(two.rows()[0]), /1 grant · 2 items/);
  // One row: no head row.
  assert.equal(scene([lease("a/a")]).rows().filter((r) => r.class === "lrow lhead").length, 0);
});

test("renderLeases: a single row keeps its text, glyph, left time and End label", async () => {
  const s = scene(LEASES());
  const row = s.rows().find((r) => treeText(r).includes("a/e"));
  assert.match(treeText(row), /pi · Any folder · 3 uses max · used 0× · ends time:5000/);
  assert.match(treeText(row), /1h left/);
  assert.equal(row.children[0]["aria-hidden"], "true");
  const yolo = s.rows().find((r) => treeText(r).includes("stripe/") && !treeText(r).includes("a/"));
  assert.match(treeText(yolo), /YOLO/);
  assert.match(treeText(yolo), /pi · No prompt · ends time:5500/);
  const end = s.find("End YOLO for pi to stripe/");
  await end.click();
  assert.deepEqual(s.calls.map((c) => [c.cmd, c.args]), [["yolo_end", { path: "stripe", to: PI }]]);
  assert.deepEqual(s.toasts, [["YOLO ended"]]);
  assert.deepEqual(s.reloads, ["secrets", "page"]);
  const one = scene(LEASES());
  await one.find("End temporary access for pi to a/e").click();
  assert.deepEqual(one.calls.map((c) => [c.cmd, c.args]), [["lease_revoke", { names: ["a/e"], to: PI }]]);
  assert.deepEqual(one.toasts, [["Temporary access ended"]]);
});

test("renderLeases: a set of several items has Show names, a hidden list, and the toggle opens it without a rebuild", () => {
  const s = scene(LEASES());
  const row = s.rows().find((r) => treeText(r).includes("3 items"));
  assert.ok(row);
  // "3 items" is the title of the row; the text under it does not say it again
  assert.match(treeText(row), /pi · Any folder · used 0× · ends time:5000/);
  assert.equal(treeText(row).split("3 items").length - 1, 1);
  const toggle = row.children.find((c) => c.textContent === "Show names");
  assert.ok(toggle);
  assert.equal(toggle.type, "button");
  assert.equal(toggle["aria-expanded"], "false");
  const list = s.rows()[s.rows().indexOf(row) + 1];
  assert.equal(list.tag, "ul");
  assert.equal(list.class, "request-secrets lset-names");
  assert.equal(list.hidden, true);
  assert.equal(toggle["aria-controls"], list.id);
  assert.match(list.id, /^lset-\d+$/);
  assert.deepEqual(list.children.map(treeText).map((t) => t.trim()), ["a/a", "a/b", "a/c"]);
  const before = s.rows().length;
  toggle.click();
  assert.equal(list.hidden, false);
  assert.equal(toggle["aria-expanded"], "true");
  assert.equal(toggle.textContent, "Hide names");
  assert.equal(s.rows().length, before);
  // A refresh keeps it open; the ids are unique in one draw.
  s.redraw();
  const again = s.rows().find((r) => treeText(r).includes("3 items"));
  assert.equal(again.children.find((c) => c["aria-controls"]).textContent, "Hide names");
  assert.equal(s.rows()[s.rows().indexOf(again) + 1].hidden, false);
  const ids = s.rows().filter((r) => r.tag === "ul").map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
  // Hiding forgets it; a set that left the page is dropped from the memory.
  again.children.find((c) => c["aria-controls"]).click();
  assert.equal(s.run("openLeaseSets.size"), 0);
  s.rows().find((r) => treeText(r).includes("3 items")).children.find((c) => c["aria-controls"]).click();
  assert.equal(s.run("openLeaseSets.size"), 1);
  s.run(`renderLeases(${JSON.stringify([lease("a/z", { expires: 9000 })])})`);
  assert.equal(s.run("openLeaseSets.size"), 0);
});

test("renderLeases: End on a set sends one lease_revoke with exactly its names and that agent", async () => {
  const s = scene(LEASES());
  const end = s.find("End temporary access for pi to 3 items");
  assert.equal(end.textContent, "End");
  await end.click();
  assert.deepEqual(s.calls.map((c) => [c.cmd, c.args]), [["lease_revoke", { names: ["a/a", "a/b", "a/c"], to: PI }]]);
  assert.deepEqual(s.toasts, [["Ended temporary access to 3 items"]]);
  assert.deepEqual(s.reloads, ["secrets", "page"]);
  // A refusal stops: no toast of success and no reload (call() already showed why).
  const bad = scene(LEASES(), { fail: "lease_revoke" });
  await bad.find("End temporary access for pi to 3 items").click();
  assert.deepEqual(bad.toasts, []);
  assert.deepEqual(bad.reloads, []);
});

test("renderLeases: End all for an agent asks first, sends nothing on no", async () => {
  const s = scene(LEASES(), { confirm: false });
  await s.find("End all temporary access for pi").click();
  assert.equal(s.confirms.length, 1);
  assert.equal(s.confirms[0][0], "End all temporary access for pi?");
  assert.deepEqual(s.confirms[0][1], ["pi loses temporary access to 6 items now.", "This also ends YOLO for pi on stripe/."]);
  assert.equal(s.confirms[0][2], "End all");
  assert.deepEqual(s.calls, []);
  assert.deepEqual(s.reloads, []);
});

test("renderLeases: End all for an agent on yes sends one lease_revoke with all ordinary names, then one yolo_end per YOLO row", async () => {
  const s = scene([...LEASES(), yoloRow("other/")]);
  await s.find("End all temporary access for pi").click();
  assert.deepEqual(s.calls.map((c) => [c.cmd, c.args]), [
    ["lease_revoke", { names: ["a/a", "a/b", "a/c", "a/e", "a/d"], to: PI }],
    ["yolo_end", { path: "other", to: PI }], // YOLO rows are sets with the same end: by id
    ["yolo_end", { path: "stripe", to: PI }],
  ]);
  assert.match(s.confirms[0][1][1], /^This also ends YOLO for pi on other\/, stripe\/\.$/);
  assert.deepEqual(s.toasts, [["Temporary access ended"]]);
  assert.deepEqual(s.reloads, ["secrets", "page"]);
  // Without YOLO rows: one line, one call.
  const plainOnly = scene([lease("a/a"), lease("a/b", { expires: 7000 })]);
  await plainOnly.find("End all temporary access for pi").click();
  assert.equal(plainOnly.confirms[0][1].length, 1);
  assert.deepEqual(plainOnly.calls.map((c) => c.cmd), ["lease_revoke"]);
});

test("renderLeases: End all stops at the first failure and still reloads", async () => {
  const s = scene(LEASES(), { fail: "lease_revoke" });
  await s.find("End all temporary access for pi").click();
  assert.deepEqual(s.calls.map((c) => c.cmd), ["lease_revoke"]); // the YOLO row is not ended after a failure
  assert.deepEqual(s.toasts, []);
  assert.deepEqual(s.reloads, ["secrets", "page"]);
  const late = scene(LEASES(), { fail: "yolo_end" });
  await late.find("End all temporary access for pi").click();
  assert.deepEqual(late.calls.map((c) => c.cmd), ["lease_revoke", "yolo_end"]);
  assert.deepEqual(late.toasts, []);
  assert.deepEqual(late.reloads, ["secrets", "page"]);
});

test("the Status page code has no inline style, and every shown text avoids the word lease", async () => {
  const code = cut('// Status page: "Show names"', "// Read-only view of cfg.policy");
  assert.doesNotMatch(code, /innerHTML|style:|\.style\.|insertAdjacentHTML/);
  assert.doesNotMatch(code, /(?:"|`)[^"`\n]*(?:\u2026|\.\.\.)(?:"|`)/);
  const s = scene([...LEASES(), yoloRow("other/")]);
  for (const label of ["End all temporary access for pi", "End temporary access for pi to 3 items", "End YOLO for pi to stripe/", "End temporary access for claude to a/a"]) await s.find(label).click();
  const shown = walk({ children: s.rows() }).flatMap((n) => [n.textContent, n["aria-label"], n.title]).filter(Boolean);
  const said = [...s.toasts.flat(), ...s.confirms.flat(2), s.node("status-leases-count").textContent];
  for (const t of [...shown, ...said]) assert.doesNotMatch(String(t), /lease/i, String(t));
  assert.ok(shown.length > 10 && said.length > 4);
});

// ---------- End all in the dialog ----------
function dialogScene({ detail = { kind: "secret", name: "stripe/key" }, confirm = true, yolos = {}, yoloError = "", patterns = ["stripe/key"], during = null } = {}) {
  const nodes = new Map(), ended = [], confirms = [];
  const node = (id) => { if (!nodes.has(id)) nodes.set(id, { id }); return nodes.get(id); };
  const context = vm.createContext({
    $: node, detail, grantBusy: false, yolos, yoloError, Date,
    folderYolos: (path) => (yolos[path] || []).filter((y) => y.expires > Date.now() / 1000),
    detailEndPatterns: () => patterns,
    confirmDialog: async (...a) => { confirms.push(plain(a)); if (during) during(); return confirm; },
    endLeases: (...a) => ended.push(a),
  });
  for (const part of [cut("function endAllYolosFor(", "function yoloAccessRow("), cut("async function endAllInDialog()", "// ---------- grant sets: picker and review ----------")]) vm.runInContext(part, context);
  return { node, ended, confirms, run: (expr) => vm.runInContext(expr, context) };
}
const soon = () => Date.now() / 1000 + 3600;

test("endAllInDialog: a no sends nothing; a yes calls endLeases with the end patterns and a null agent", async () => {
  const no = dialogScene({ confirm: false });
  await no.run("endAllInDialog()");
  assert.equal(no.confirms.length, 1);
  assert.equal(no.confirms[0][0], "End all temporary access here?");
  assert.deepEqual(no.confirms[0][1], ["Every agent loses its temporary access to stripe/key now."]);
  assert.equal(no.confirms[0][2], "End all");
  assert.deepEqual(no.ended, []);
  const yes = dialogScene({ patterns: ["stripe/a", "stripe/b"] });
  await yes.run("endAllInDialog()");
  assert.equal(yes.ended.length, 1);
  assert.deepEqual(plain(yes.ended[0][0]), ["stripe/a", "stripe/b"]);
  assert.equal(yes.ended[0][1], null);
  assert.equal(yes.ended[0][2], yes.node("lease-end-all"));
});

test("endAllInDialog: the text names the portal or the folder, and adds the YOLO sentence when a folder YOLO ends", async () => {
  const y = { path: "stripe", expires: soon(), to: PI };
  const folder = dialogScene({ detail: { kind: "set", scope: "folder", name: "stripe" }, yolos: { stripe: [y] }, patterns: ["stripe/key", "stripe/"] });
  await folder.run("endAllInDialog()");
  assert.deepEqual(folder.confirms[0][1], ["Every agent loses its temporary access to stripe/ now.", "This also ends YOLO on stripe/ for every key in that folder."]);
  const portal = dialogScene({ detail: { kind: "set", scope: "portal", name: "main" }, patterns: ["aws/a"] });
  await portal.run("endAllInDialog()");
  assert.deepEqual(portal.confirms[0][1], ["Every agent loses its temporary access to the profiles of main now."]);
  const unknown = dialogScene({ yoloError: "YOLO status unknown: offline" });
  await unknown.run("endAllInDialog()");
  assert.equal(unknown.confirms[0][1].length, 2);
  assert.match(unknown.confirms[0][1][1], /^Folder YOLO scope is unknown\. This also ends any matching folder YOLO/);
  assert.equal(unknown.ended.length, 1);
});

test("endAllInDialog: nothing while a grant is pending, without a dialog target, or when the target changed during the question", async () => {
  const busy = dialogScene();
  busy.run("grantBusy = true");
  await busy.run("endAllInDialog()");
  assert.equal(busy.confirms.length, 0);
  assert.deepEqual(busy.ended, []);
  const none = dialogScene({ detail: null });
  await none.run("endAllInDialog()");
  assert.equal(none.confirms.length, 0);
  const moved = dialogScene({ during: () => moved.run("detail = { kind: 'secret', name: 'other/key' }") }); // another target while the question is open
  await moved.run("endAllInDialog()");
  assert.equal(moved.confirms.length, 1);
  assert.deepEqual(moved.ended, []);
});

test("the dialog End all button still starts with the listener prefix that the tests cut on, in order", () => {
  const a = source.indexOf('$("leases-end-all").addEventListener("click"'), b = source.indexOf('$("lease-end-all").addEventListener("click"');
  assert.ok(a > 0 && b > a);
  assert.equal(line('$("lease-end-all").addEventListener("click"'), '$("lease-end-all").addEventListener("click", endAllInDialog);');
});
