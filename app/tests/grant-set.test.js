// Rules of the temporary access dialog: pure helpers cut from app.js. No mock backend ships in the app.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync(require.resolve("../ui/app.js"), "utf8");
const cut = (from, to) => source.slice(source.indexOf(from), source.indexOf(to, source.indexOf(from)));
const line = (from) => cut(from, "\n");
// Real helpers from app.js; `el` and `endsAt` are small stubs.
function helpers() {
  const context = vm.createContext({ el: (tag, attrs = {}) => ({ tag, ...attrs }), endsAt: (ts) => `ends time:${ts}` });
  for (const part of [
    cut("function friendlyError(", "// IPC with the triggering control disabled"),
    line("const tildePath ="), line("const hoursLabel ="),
    cut("const scopeFolders =", "// Details dialog target"),
    cut("function leaseScopeLine(", '// "ends '),
    cut("// Agent types offered in every", "function leaseTag("),
  ]) vm.runInContext(part, context);
  // Plain copies, so deepEqual does not see the vm realm.
  return (expression) => { const v = vm.runInContext(expression, context); return v === undefined ? v : JSON.parse(JSON.stringify(v)); };
}
const run = helpers();
const fe = (text) => run(`friendlyError(${JSON.stringify(text)})`);

test("friendlyError maps each daemon error to one fixed sentence", () => {
  assert.equal(fe("too many secrets for one prompt (max 8)"), "The names do not fit in one Touch ID prompt. Select fewer secrets.");
  assert.equal(fe("nothing to lease"), "There is nothing to give: every selected item is Public.");
  assert.equal(fe("invalid lease hours: 0"), "Choose a duration of 7 days or less.");
  assert.equal(fe("lease length must be between 1 and 168 hours"), "Choose a duration of 7 days or less.");
  assert.equal(fe("lease scope too long for one prompt"), "The limits do not fit in one Touch ID prompt. Use fewer folders or programs.");
  assert.equal(fe("request limits too long for one prompt"), "The limits do not fit in one Touch ID prompt. Use fewer folders or programs.");
  assert.equal(fe("invalid lease scope"), "The limits are not valid. Check the number of uses.");
  assert.equal(fe("--cwd /nope/here: no such directory"), "This folder does not exist: /nope/here");
  assert.equal(fe("invalid scope directory"), "One of the folders does not exist.");
});

test("friendlyError rewords lease outside backticks and keeps backtick text", () => {
  assert.equal(fe("the lease ended; 2 leases left"), "the temporary access ended; 2 temporary accesses left");
  assert.equal(fe("Lease is gone"), "temporary access is gone");
  assert.equal(fe("run `karambit lease grant` for a lease"), "run `karambit lease grant` for a temporary access");
  assert.equal(fe("Error: boom"), "boom");
  assert.equal(run('friendlyError(new Error("Error: a lease failed"))'), "a temporary access failed");
  for (const text of ["lease", "leases and lease", "x `lease` lease y", "Error: lease"]) {
    assert.doesNotMatch(fe(text).replace(/`[^`]*`/g, ""), /\blease/i);
  }
});

test("scopeFolders reads cwds, then cwd, then nothing", () => {
  assert.deepEqual(run('scopeFolders({ cwd: "/a" })'), ["/a"]);
  assert.deepEqual(run('scopeFolders({ cwds: ["/a", "/b"] })'), ["/a", "/b"]);
  assert.deepEqual(run("scopeFolders({})"), []);
  assert.deepEqual(run("scopeFolders(undefined)"), []);
});

test("scopeLabel joins programs with a comma and lists several folders", () => {
  assert.equal(run('scopeLabel({ cmds: ["/bin/a", { path: "/bin/b" }] })'), "only /bin/a, /bin/b");
  assert.equal(run('scopeLabel({ cwds: ["/srv/a", "/srv/b"], max_uses: 3 })'), "only in /srv/a, /srv/b, 3 uses max");
  assert.equal(run('scopeLabel({ cwd: "/srv/a" })'), "only in /srv/a");
  assert.equal(run("scopeLabel({})"), "");
  assert.equal(run("scopeLabel(undefined)"), "");
});

test("leaseScopeLine says Any folder, one folder, several folders and program names", () => {
  assert.equal(run("leaseScopeLine({})"), "Any folder");
  assert.equal(run("leaseScopeLine()"), "Any folder");
  assert.equal(run('leaseScopeLine({ cwd: "/srv/app" })'), "Only in /srv/app");
  assert.equal(run('leaseScopeLine({ cwds: ["/srv/a", "/opt/b"] })'), "Only in /srv/a, /opt/b");
  assert.equal(run('leaseScopeLine({ cmds: [{ path: "/usr/bin/git" }, "/bin/ls"], max_uses: 2 })'), "Any folder · only git, ls · 2 uses max");
});

test("leaseText gives one text for every temporary access row", () => {
  const a = '{ expires: 200, uses: 2, scope: { cwd: "/srv/app" } }', b = '{ expires: 100, uses: 1, scope: { cwd: "/srv/app" } }', c = "{ expires: 100, uses: 1 }";
  assert.equal(run(`leaseText([${a}])`), "Only in /srv/app · used 2× · ends time:200");
  assert.equal(run(`leaseText([${a}, ${b}])`), "2 items · Only in /srv/app · used 3× · ends time:100");
  assert.equal(run(`leaseText([${a}, ${c}])`), "2 items · Limits differ · used 3× · ends time:100");
  assert.equal(run(`leaseText([${c}])`), "Any folder · used 1× · ends time:100");
  assert.equal(run('leaseText([{ expires: 300 }], { yolo: true })'), "No prompt · ends time:300");
  assert.equal(run('leaseText([{ expires: 300 }], { who: "pi", yolo: true })'), "pi · No prompt · ends time:300");
  assert.equal(run(`leaseText([${a}], { who: "pi" })`), "pi · Only in /srv/app · used 2× · ends time:200");
});

test("agentChoices and hoursChoices build the shared selects", () => {
  const choices = run('agentChoices(["aider", "pi"])');
  assert.deepEqual(choices.map(([v]) => v), ["any", "pi", "claude", "codex", "kiro", "cursor", "aider"]);
  assert.deepEqual(choices[0], ["any", "Any agent"]);
  assert.deepEqual(choices.at(-1), ["aider", "Any aider agent"]);
  assert.equal(run("agentChoices().length"), 6);
  const hours = run("hoursChoices(LEASE_HOURS)");
  assert.deepEqual(hours.find(([v]) => v === "2"), ["2", "2 hours"]);
  assert.deepEqual(hours.find(([v]) => v === "72"), ["72", "3 days"]);
  assert.deepEqual(hours.find(([v]) => v === "168"), ["168", "7 days (most)"]);
  assert.deepEqual(run("hoursChoices(YOLO_HOURS)").map(([v]) => v), ["1", "6", "24", "72", "168"]);
});

test("fillSelect fills options and chooses the value", () => {
  run('var sel = { replaceChildren(...o) { this.options = o; } }; fillSelect(sel, [["a", "A"], ["b", "B"]], "b")');
  assert.deepEqual(run("sel.options.map((o) => [o.value, o.textContent])"), [["a", "A"], ["b", "B"]]);
  assert.equal(run("sel.value"), "b");
});

// ---------- grant set rules: the block between the two markers, with small stubs ----------
const setRun = (() => {
  const context = vm.createContext({ leasesOf: (s) => s.leases || [], granteeValue: (to) => to.value, MAX_LEASES_PER_SECRET: 8 });
  vm.runInContext(line("const scopeFolders ="), context);
  vm.runInContext(cut("// ---------- grant sets: rules", "// ---------- end of grant set rules ----------"), context);
  return (expression) => { const v = vm.runInContext(expression, context); return v === undefined ? v : JSON.parse(JSON.stringify(v)); };
})();
const J = JSON.stringify;
const row = (name, group = "111111111111", state = "new") => ({ name, group, state });
const ZW = String.fromCharCode(0x200b), EMOJI = String.fromCodePoint(0x1f600);
const fits = (text) => setRun(`promptFieldFits(${J(text)})`);
const namesText = (names) => setRun(`approvalNamesText(${J(names)})`);
const choose = (scope, portalCall, rows, picked) => setRun(`chooseGrantCall({ scope: ${J(scope)}, portalCall: ${portalCall}, rows: ${J(rows)}, picked: new Set(${J(picked)}) })`);

test("the 120-character mirror of the daemon names text", () => {
  assert.equal(namesText(["a/x"]), "1 secret: a/x");
  assert.equal(namesText(["a/x", "b/y", "c/z"]), "3 secrets: a/x, b/y, c/z");
  const twelve = Array.from({ length: 12 }, (_, i) => `proj/key-${String(i).padStart(3, "0")}`);
  assert.equal(fits(namesText(twelve)), false);
  assert.equal(fits(namesText(twelve.slice(0, 5))), true);
  assert.equal(fits(namesText(["x".repeat(115)])), false);
  assert.equal(fits(namesText(["x".repeat(110)])), true);
  assert.equal("1 secret: ".length + 110, 120);
  assert.equal(fits("a".repeat(120)), true);
  assert.equal(fits("a".repeat(121)), false);
  assert.equal(fits("a\nb"), false);
  assert.equal(fits(`a${ZW}b`), false);
  assert.equal(fits(EMOJI.repeat(120)), true);
  assert.equal(fits(EMOJI.repeat(121)), false);
  assert.equal(fits(`a${EMOJI}`), true);
});

test("grantRowState tells public, new, replace and full", () => {
  const lease = (value) => ({ to: { value } });
  const state = (s) => setRun(`grantRowState(${J(s)}, "claude")`);
  assert.equal(state({ public: true, leases: [lease("claude")] }), "public");
  assert.equal(state({}), "new");
  assert.equal(state({ leases: [lease("pi")] }), "new");
  assert.equal(state({ leases: [lease("claude")] }), "replace");
  const eight = Array.from({ length: 7 }, (_, i) => lease(`a${i}`));
  assert.equal(state({ leases: [...eight, lease("claude")] }), "replace");
  assert.equal(state({ leases: [...eight, lease("a7")] }), "full");
  assert.equal(state({ leases: eight }), "new");
});

test("select all, clear and per-group pick work on selectable rows only", () => {
  const rows = [row("a/1", "A"), row("a/2", "A", "replace"), row("b/1", "B"), row("b/2", "B", "full"), row("c/1", "C", "public")];
  const run2 = (code) => setRun(`(() => { const picked = new Set(); const rows = ${J(rows)}; ${code} })()`);
  assert.deepEqual(run2("grantPick(picked, rows, true); return [...picked].sort();"), ["a/1", "a/2", "b/1"]);
  assert.deepEqual(run2("grantPick(picked, rows, true); grantPick(picked, rows, false); return [...picked];"), []);
  assert.deepEqual(run2('grantPick(picked, rows.filter((r) => r.group === "B"), true); return [...picked];'), ["b/1"]);
  assert.deepEqual(run2('grantPick(picked, rows, true); grantPick(picked, rows.filter((r) => r.group === "A"), false); return [...picked];'), ["b/1"]);
  assert.deepEqual(run2("return grantPick(picked, rows, true) === picked;"), true);
  assert.deepEqual(run2('grantPick(picked, rows.filter((r) => r.state === "full" || r.state === "public"), true); return [...picked];'), []);
});

test("grantGroupState counts none, some, all and disabled groups", () => {
  const rows = [row("a/1"), row("a/2", "111111111111", "replace"), row("a/3", "111111111111", "full")];
  const st = (picked, list = rows) => setRun(`grantGroupState(${J(list)}, new Set(${J(picked)}))`);
  assert.deepEqual(st([]), { total: 2, on: 0, checked: false, indeterminate: false, disabled: false });
  assert.deepEqual(st(["a/1"]), { total: 2, on: 1, checked: false, indeterminate: true, disabled: false });
  assert.deepEqual(st(["a/1", "a/2"]), { total: 2, on: 2, checked: true, indeterminate: false, disabled: false });
  assert.deepEqual(st(["a/1", "a/2", "a/3"]), { total: 2, on: 2, checked: true, indeterminate: false, disabled: false });
  assert.deepEqual(st(["x"], [row("p", "?", "public"), row("f", "?", "full")]), { total: 0, on: 0, checked: false, indeterminate: false, disabled: true });
  assert.deepEqual(st([], []), { total: 0, on: 0, checked: false, indeterminate: false, disabled: true });
});

test("grantPrune drops names that are gone, full or Public and returns them sorted", () => {
  const rows = [row("a/1"), row("a/2", "A", "full"), row("a/3", "A", "public"), row("a/4", "A", "replace")];
  const out = setRun(`(() => { const picked = new Set(["z/gone", "a/3", "a/1", "a/2", "a/4"]); const gone = grantPrune(picked, ${J(rows)}); return { gone, left: [...picked].sort() }; })()`);
  assert.deepEqual(out, { gone: ["a/2", "a/3", "z/gone"], left: ["a/1", "a/4"] });
  assert.deepEqual(setRun(`grantPrune(new Set(["a/1"]), ${J(rows)})`), []);
});

test("grantCountText shows the count and how many replace the access of the agent", () => {
  const rows = [row("a"), row("b"), row("c", "1", "replace"), row("d", "1", "replace"), row("e", "1", "replace"), row("f", "1", "full"), row("g", "1", "public")];
  const text = (picked) => setRun(`grantCountText(${J(rows)}, new Set(${J(picked)}), "claude")`);
  assert.equal(text([]), "0 of 5 selected");
  assert.equal(text(["a", "b"]), "2 of 5 selected");
  assert.equal(text(["a", "c"]), "2 of 5 selected · 1 replaces claude's access");
  assert.equal(text(["a", "c", "d", "e"]), "4 of 5 selected · 3 replace claude's access");
  assert.equal(text(["f", "g", "nope"]), "0 of 5 selected");
});

test("chooseGrantCall chooses the portal call, the names call or blocks", () => {
  const A = "111111111111", B = "222222222222", C = "333333333333";
  const portal = [row("aws/a1", A), row("aws/a2", A), row("aws/b1", B), row("aws/b2", B), row("aws/p", C, "public")];
  // (a) whole portal, with a public row left out
  assert.deepEqual(choose("portal", true, portal, ["aws/a1", "aws/a2", "aws/b1", "aws/b2"]), { call: "portal_grant", accounts: null, names: ["aws/a1", "aws/a2", "aws/b1", "aws/b2"] });
  // (b) whole accounts only
  assert.deepEqual(choose("portal", true, portal, ["aws/b2", "aws/b1"]), { call: "portal_grant", accounts: [B], names: ["aws/b1", "aws/b2"] });
  const three = [...portal, row("aws/c1", C)];
  assert.deepEqual(choose("portal", true, three, ["aws/b1", "aws/b2", "aws/c1"]), { call: "portal_grant", accounts: [B, C], names: ["aws/b1", "aws/b2", "aws/c1"] });
  // (c) one account partly picked, short names
  assert.deepEqual(choose("portal", true, portal, ["aws/b2", "aws/a1"]), { call: "lease_grant", names: ["aws/a1", "aws/b2"], prompt: "2 secrets: aws/a1, aws/b2" });
  assert.deepEqual(choose("portal", true, portal, ["aws/a2", "aws/b1", "aws/b2"]), { call: "lease_grant", names: ["aws/a2", "aws/b1", "aws/b2"], prompt: "3 secrets: aws/a2, aws/b1, aws/b2" });
  // (d) partly picked and too long
  const long = Array.from({ length: 12 }, (_, i) => row(`aws/profile-name-${String(i).padStart(2, "0")}`, i < 6 ? A : B));
  assert.deepEqual(choose("portal", true, long, long.slice(0, 5).concat(long.slice(6, 11)).map((r) => r.name)), { blocked: "The names do not fit in one Touch ID prompt. Select whole accounts, or fewer profiles." });
  assert.deepEqual(choose("portal", false, long, long.slice(0, 5).concat(long.slice(6, 11)).map((r) => r.name)), { blocked: "The names do not fit in one Touch ID prompt. Select fewer profiles." });
  // (e) a full row blocks the whole-portal call and its account
  const withFull = [row("aws/a1", A), row("aws/a2", A, "full"), row("aws/b1", B)];
  assert.deepEqual(choose("portal", true, withFull, ["aws/a1", "aws/b1"]), { call: "lease_grant", names: ["aws/a1", "aws/b1"], prompt: "2 secrets: aws/a1, aws/b1" });
  assert.deepEqual(choose("portal", true, withFull, ["aws/b1"]), { call: "portal_grant", accounts: [B], names: ["aws/b1"] });
  assert.deepEqual(choose("portal", true, withFull, ["aws/a1"]), { call: "lease_grant", names: ["aws/a1"], prompt: "1 secret: aws/a1" });
  assert.deepEqual(choose("portal", true, [row("aws/a1", A), row("aws/a2", A, "full")], ["aws/a1"]).call, "lease_grant");
  // a "replace" row counts as selectable
  assert.deepEqual(choose("portal", true, [row("aws/a1", A), row("aws/a2", A, "replace")], ["aws/a1", "aws/a2"]), { call: "portal_grant", accounts: null, names: ["aws/a1", "aws/a2"] });
  // (f) no portal call: never portal_grant
  assert.deepEqual(choose("portal", false, portal, ["aws/a1", "aws/a2", "aws/b1", "aws/b2"]).call, "lease_grant");
  assert.deepEqual(choose("portal", false, portal, ["aws/b1", "aws/b2"]).call, "lease_grant");
  // (g) unknown account "?" is never sent in accounts; whole portal still works
  const unknown = [row("aws/u1", "?"), row("aws/u2", "?"), row("aws/a1", A)];
  assert.deepEqual(choose("portal", true, unknown, ["aws/u1", "aws/u2"]), { call: "lease_grant", names: ["aws/u1", "aws/u2"], prompt: "2 secrets: aws/u1, aws/u2" });
  assert.deepEqual(choose("portal", true, unknown, ["aws/u1", "aws/u2", "aws/a1"]), { call: "portal_grant", accounts: null, names: ["aws/a1", "aws/u1", "aws/u2"] });
  assert.deepEqual(choose("portal", true, unknown, ["aws/a1"]), { call: "portal_grant", accounts: [A], names: ["aws/a1"] });
  assert.deepEqual(choose("portal", true, [row("aws/s", "12345678901"), row("aws/t", A)], ["aws/s"]).call, "lease_grant");
  assert.deepEqual(choose("portal", true, [row("aws/s", "123456789012x"), row("aws/t", A)], ["aws/s"]).call, "lease_grant");
  // (h) folder scope
  const folder = [row("proj/a", "proj"), row("proj/b", "proj"), row("proj/c", "proj", "public")];
  assert.deepEqual(choose("folder", true, folder, ["proj/b", "proj/a"]), { call: "lease_grant", names: ["proj/a", "proj/b"], prompt: "2 secrets: proj/a, proj/b" });
  const many = Array.from({ length: 12 }, (_, i) => row(`proj/key-${String(i).padStart(3, "0")}`, "proj"));
  assert.deepEqual(choose("folder", false, many, many.map((r) => r.name)), { blocked: "The names do not fit in one Touch ID prompt. Select fewer secrets." });
  // (i) nothing picked
  assert.deepEqual(choose("portal", true, portal, []), { blocked: "Select at least one profile." });
  assert.deepEqual(choose("folder", false, folder, []), { blocked: "Select at least one secret." });
  // (j) a picked name whose row is not selectable is never in names
  assert.deepEqual(choose("folder", false, folder, ["proj/a", "proj/c", "missing"]), { call: "lease_grant", names: ["proj/a"], prompt: "1 secret: proj/a" });
  assert.deepEqual(choose("portal", true, portal, ["aws/p", "aws/zzz"]), { blocked: "Select at least one profile." });
});

test("previewProblem checks the shape, the folders and the names of a preview", () => {
  const good = () => ({ portal: "https://x.awsapps.com/start", accounts: ["111111111111"], profiles: [{ name: "aws/a", account: "111111111111", role: "Dev", tier: "x", agent_allowed: true }, { name: "aws/b", account: "111111111111", role: "Ops" }],
    skipped_public: ["aws/p"], grantee_label: "claude", hours: 2, scope: { cwd: "/private/tmp/a" }, scope_label: "only in /private/tmp/a", expires: 1700000000, prompt: "Give claude access", names_in_prompt: false, digest: "abc123" });
  const check = (mutate, names = ["aws/b", "aws/a"], folders = ["/tmp/a"]) => { const v = good(); mutate(v); return setRun(`previewProblem(${J(v)}, ${J(names)}, ${J(folders)})`); };
  assert.equal(check(() => {}), null);
  assert.equal(check((v) => { v.digest = ""; }), "shape");
  assert.equal(check((v) => { delete v.digest; }), "shape");
  assert.equal(check((v) => { v.profiles = []; }), "shape");
  assert.equal(check((v) => { v.profiles[0].role = 5; }), "shape");
  assert.equal(check((v) => { v.names_in_prompt = "no"; }), "shape");
  assert.equal(check((v) => { v.hours = "soon"; }), "shape");
  assert.equal(check((v) => { v.skipped_public = [1]; }), "shape");
  assert.equal(check((v) => { v.scope_label = null; }), "shape");
  assert.equal(setRun(`previewProblem(null, ["a"], [])`), "shape");
  assert.equal(setRun(`previewProblem("x", ["a"], [])`), "shape");
  assert.equal(check(() => {}, ["aws/a"]), "names");
  assert.equal(check(() => {}, ["aws/a", "aws/b", "aws/c"]), "names");
  assert.equal(check(() => {}, ["aws/a", "aws/c"]), "names");
  assert.equal(check((v) => { v.scope = {}; }, undefined, ["/tmp/a", "/tmp/b"]), "folders");
  assert.equal(check((v) => { v.scope = {}; }, undefined, ["/tmp/a"]), "folders");
  assert.equal(check((v) => { v.scope = { cwds: ["/private/tmp/a", "/private/tmp/b"] }; }, undefined, ["/tmp/a", "/tmp/b"]), null);
  assert.equal(check((v) => { v.scope = {}; }, undefined, []), null);
  // two asked and one kept (the daemon removed a nested folder) is not a fault; two asked and none kept, or one asked and two kept, is
  assert.equal(check((v) => { v.scope = { cwd: "/private/tmp/a" }; }, undefined, ["/tmp/a", "/tmp/a/b"]), null);
  assert.equal(check((v) => { v.scope = {}; }, undefined, ["/tmp/a", "/tmp/a/b"]), "folders");
  assert.equal(check((v) => { v.scope = { cwds: ["/private/tmp/a", "/private/tmp/b"] }; }, undefined, ["/tmp/a"]), "folders");
});

test("chooseGrantCall: the whole-folder call is chosen only for a whole folder with folderCall", () => {
  const folderRows = [row("proj/a", "proj"), row("proj/b", "proj"), row("proj/c", "proj", "public")];
  const f = (folderCall, rows, picked, scope = "folder", portalCall = false) => setRun(`chooseGrantCall({ scope: ${J(scope)}, portalCall: ${portalCall}, folderCall: ${folderCall}, rows: ${J(rows)}, picked: new Set(${J(picked)}) })`);
  // the whole folder, with a Public row left out
  assert.deepEqual(f(true, folderRows, ["proj/b", "proj/a"]), { call: "folder_grant", names: ["proj/a", "proj/b"] });
  // a Public row in the picked list is never in names, and does not stop the call
  assert.deepEqual(f(true, folderRows, ["proj/a", "proj/b", "proj/c"]), { call: "folder_grant", names: ["proj/a", "proj/b"] });
  // a "replace" row counts as selectable
  assert.equal(f(true, [row("proj/a", "proj"), row("proj/b", "proj", "replace")], ["proj/a", "proj/b"]).call, "folder_grant");
  // a subset goes by names
  assert.deepEqual(f(true, folderRows, ["proj/a"]), { call: "lease_grant", names: ["proj/a"], prompt: "1 secret: proj/a" });
  // a "full" row: never the folder call, even when every other row is picked
  const full = [row("proj/a", "proj"), row("proj/b", "proj", "full")];
  assert.deepEqual(f(true, full, ["proj/a"]), { call: "lease_grant", names: ["proj/a"], prompt: "1 secret: proj/a" });
  // folderCall false: never the folder call
  assert.equal(f(false, folderRows, ["proj/a", "proj/b"]).call, "lease_grant");
  // a portal scope never gives the folder call
  assert.equal(f(true, folderRows, ["proj/a", "proj/b"], "portal").call, "lease_grant");
  assert.equal(f(true, folderRows, ["proj/a", "proj/b"], "portal", true).call, "portal_grant");
  // nothing picked
  assert.deepEqual(f(true, folderRows, []), { blocked: "Select at least one secret." });
  // too long by names: a subset is blocked with the "whole folder" hint when the folder call exists, else with "fewer secrets"
  const many = Array.from({ length: 12 }, (_, i) => row(`proj/key-${String(i).padStart(3, "0")}`, "proj"));
  assert.deepEqual(f(true, many, many.slice(0, 11).map((r) => r.name)), { blocked: "The names do not fit in one Touch ID prompt. Select the whole folder, or fewer secrets." });
  assert.deepEqual(f(false, many, many.slice(0, 11).map((r) => r.name)), { blocked: "The names do not fit in one Touch ID prompt. Select fewer secrets." });
  // the whole long folder still works through the folder call: its names are not in the prompt
  assert.equal(f(true, many, many.map((r) => r.name)).call, "folder_grant");
});

test("previewProblem with kind folder reads secrets and prefix, not profiles and portal", () => {
  const good = () => ({ prefix: "proj", secrets: [{ name: "proj/a", tier: "bio", agent_allowed: true }, { name: "proj/b", tier: "bio", agent_allowed: false }],
    skipped_public: ["proj/p"], grantee_label: "claude", hours: 2, scope: { cwd: "/private/tmp/a" }, scope_label: "only in /private/tmp/a", expires: 1700000000, prompt: "Give claude proj/", names_in_prompt: false, digest: "abc123" });
  const check = (mutate, names = ["proj/b", "proj/a"], folders = ["/tmp/a"]) => { const v = good(); mutate(v); return setRun(`previewProblem(${J(v)}, ${J(names)}, ${J(folders)}, "folder")`); };
  assert.equal(check(() => {}), null);
  assert.equal(check((v) => { delete v.secrets; }), "shape");
  assert.equal(check((v) => { v.secrets = []; }), "shape");
  assert.equal(check((v) => { v.secrets = [{ name: 5 }]; }), "shape");
  assert.equal(check((v) => { v.secrets = ["proj/a"]; }), "shape");
  assert.equal(check((v) => { delete v.prefix; }), "shape");
  assert.equal(check((v) => { v.digest = ""; }), "shape");
  assert.equal(check((v) => { v.prompt = null; }), "shape");
  // a portal answer is not a folder answer, and a folder answer is not a portal answer
  assert.equal(check((v) => { v.profiles = v.secrets; delete v.secrets; }), "shape");
  assert.equal(setRun(`previewProblem(${J(good())}, ["proj/a", "proj/b"], ["~/a"])`), "shape");
  // one more secret than picked, or one fewer
  assert.equal(check(() => {}, ["proj/a"]), "names");
  assert.equal(check((v) => { v.secrets.push({ name: "proj/c" }); }), "names");
  // two asked folders and none kept
  assert.equal(check((v) => { v.scope = {}; }, undefined, ["/tmp/a", "/tmp/b"]), "folders");
  assert.equal(check((v) => { v.scope = { cwds: ["/private/tmp/a", "/private/tmp/b"] }; }, undefined, ["/tmp/a", "/tmp/b"]), null);
  assert.equal(check((v) => { v.scope = { cwd: "/private/tmp/a" }; }, undefined, ["/tmp/a", "/tmp/a/b"]), null);
  assert.equal(check((v) => { v.scope = {}; }, undefined, ["/tmp/a", "/tmp/a/b"]), "folders");
  assert.equal(check((v) => { v.scope = { cwds: ["/private/tmp/a", "/private/tmp/b"] }; }, undefined, ["/tmp/a"]), "folders");
});

test("folderArgs and cleanFolders", () => {
  assert.deepEqual(setRun("folderArgs([])"), { cwd: null });
  assert.deepEqual(setRun('folderArgs(["/a"])'), { cwd: "/a" });
  assert.deepEqual(setRun('folderArgs(["/a", "/b"])'), { cwds: ["/a", "/b"] });
  assert.equal("cwd" in setRun('folderArgs(["/a", "/b"])'), false);
  assert.equal("cwds" in setRun('folderArgs(["/a"])'), false);
  assert.deepEqual(setRun('cleanFolders(["  ~/a ", "", "   ", "~/b", "~/a", "~/b/"])'), ["~/a", "~/b", "~/b/"]);
  assert.deepEqual(setRun("cleanFolders([])"), []);
});

test("folderLimitProblem finds a grant that is wider or different than asked", () => {
  const view = (scope) => ({ scope });
  const check = (asked, views, expected) => setRun(`folderLimitProblem(${J(asked)}, ${J(views)}${expected === undefined ? "" : `, ${J(expected)}`})`);
  assert.equal(check(["/tmp/a", "/tmp/b"], [view({}), view({})]), "none");
  assert.equal(check(["/tmp/a"], [view({ cwd: "/private/tmp/a" })]), null);
  assert.equal(check(["/tmp/a", "/tmp/b"], [view({ cwds: ["/private/tmp/a", "/private/tmp/b"] })]), null);
  // a daemon that removes a duplicate or nested folder returns fewer than asked: that is not wider, so it is no fault
  assert.equal(check(["/tmp/a", "/tmp/b"], [view({ cwd: "/private/tmp/a" })]), null);
  assert.equal(check(["/a", "/a/b"], [view({ cwd: "/a" })]), null);
  assert.equal(check(["/tmp/a"], [view({ cwds: ["/private/tmp/a", "/private/tmp/b"] })]), "more");
  assert.equal(check([], [view({})]), null);
  assert.equal(check([], [view({ cwd: "/private/tmp/a" })]), "more");
  assert.equal(check(["/tmp/a", "/tmp/b"], [view({ cwds: ["/private/tmp/a", "/private/tmp/b"] })], ["/private/tmp/b", "/private/tmp/a"]), null);
  assert.equal(check(["/tmp/a", "/tmp/b"], [view({ cwds: ["/private/tmp/a", "/private/tmp/c"] })], ["/private/tmp/a", "/private/tmp/b"]), "different");
  assert.equal(check(["/tmp/a"], [view({ cwd: "/private/tmp/a" })], ["/private/tmp/a"]), null);
  const ok = view({ cwd: "/private/tmp/a" });
  assert.equal(check(["/tmp/a"], [ok, ok, view({}), ok]), "none");
  assert.equal(check(["/tmp/a"], [ok, view({ cwds: ["/private/tmp/a", "/private/tmp/b"] })]), "more");
  assert.equal(check(["/tmp/a"], [], ["/private/tmp/a"]), null);
  assert.equal(setRun('folderLimitProblem(["~/a"], undefined)'), null);
  assert.equal(setRun('folderLimitProblem(["~/a"], null)'), null);
  assert.equal(setRun('folderLimitProblem(["~/a"], "x")'), null);
  assert.equal(setRun('folderLimitProblem(["~/a"], [null])'), "none");
});

// ---------- grant dialog: the real grantLease and its helpers on stub nodes ----------
function grantFixture({ grant, revoke, folders = ["/a"], stubs = {}, parts = [] } = {}) {
  const nodes = new Map(), extra = [], calls = [], toasts = [], focused = [];
  let renders = 0, loads = 0;
  const make = (id) => ({
    id, value: "", textContent: "", disabled: false, attributes: {},
    setAttribute(k, v) { this.attributes[k] = String(v); }, removeAttribute(k) { delete this.attributes[k]; },
    focus() { focused.push(id); },
  });
  const node = (id) => {
    if (!nodes.has(id)) nodes.set(id, make(id));
    return nodes.get(id);
  };
  const form = { inert: false }, closeX = { disabled: false }, toggled = [];
  Object.assign(node("detail-dialog"), {
    open: true, closed: 0, close() { this.open = false; this.closed++; },
    classList: { toggle: (name, on) => toggled.push([name, on]) },
    querySelector: (sel) => (sel === "form" ? form : sel === ":scope > .dialog-close" ? closeX : null),
  });
  node("lease-cwd-more").querySelectorAll = () => extra;
  node("lease-form").querySelectorAll = () => [...nodes.values(), ...extra].filter((n) => "aria-invalid" in n.attributes);
  node("lease-uses").reportValidity = () => true;
  Object.assign(node("lease-to"), { value: "claude" }); node("lease-hours").value = "2"; node("lease-cmds").value = "";
  node("lease-cwd").value = folders[0];
  for (const [i, value] of folders.slice(1).entries()) extra.push(Object.assign(make(`lease-cwd-${i + 1}`), { value }));
  const d = { kind: "secret", name: "a/x" };
  const context = vm.createContext({
    $: node, detail: d, detailTargets: () => [{ name: "a/x" }, { name: "a/y", public: true }, { name: "a/z" }],
    leasesOf: (s) => s.leases || [], granteeValue: (to) => to.value, MAX_LEASES_PER_SECRET: 8,
    plural: (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`, durShort: () => "2h",
    syncLeaseControls: () => {}, renderDetail: () => { renders++; },
    loadSecrets: async () => { loads++; },
    toast: (...args) => toasts.push(args),
    call: async (cmd, args, ctl, opts) => {
      calls.push({ cmd, args: JSON.parse(JSON.stringify(args)), ctl, opts });
      return (cmd === "lease_revoke" ? revoke : grant)(args);
    },
    ...stubs,
  });
  for (const part of [
    ...parts,
    cut("function friendlyError(", "// IPC with the triggering control disabled"),
    line("const scopeFolders ="),
    cut("// ---------- grant sets: rules", "// ---------- end of grant set rules ----------"),
    cut("// ---------- grant dialog:", "// ---------- AWS profiles ----------"),
    cut("async function grantLease()", '// "Agents · no prompt"'),
  ]) vm.runInContext(part, context);
  return { nodes, extra, calls, toasts, focused, form, closeX, toggled, d, node, run: (expr) => vm.runInContext(expr, context), counts: () => ({ renders, loads }) };
}
const view = (name, scope = {}) => ({ name, to: { type: "kind", value: "claude" }, scope, to_label: "claude", remaining: 7200 });
const wide = async () => [view("a/x"), view("a/z")];
const errorText = (f) => f.node("lease-error").textContent;

test("one folder goes as cwd, several as cwds without cwd", async () => {
  const one = grantFixture({ grant: async () => [view("a/x", { cwd: "/a" })] });
  await one.run("grantLease()");
  assert.deepEqual(Object.keys(one.calls[0].args), ["names", "to", "hours", "cwd", "cmds", "maxUses"]);
  assert.equal(one.calls[0].args.cwd, "/a");
  assert.deepEqual(one.calls[0].args.names, ["a/x", "a/z"]);
  const two = grantFixture({ folders: ["/a", "/b"], grant: async () => [view("a/x", { cwds: ["/a", "/b"] })] });
  await two.run("grantLease()");
  assert.deepEqual(two.calls[0].args.cwds, ["/a", "/b"]);
  assert.equal("cwd" in two.calls[0].args, false);
  assert.equal(two.calls[0].opts.quiet, true);
  assert.equal(two.calls[0].ctl, null);
});

test("folder-limit safety check: a grant without the folder limits is ended at once", async () => {
  const f = grantFixture({ folders: ["/a", "/b"], grant: wide, revoke: async () => [] });
  await f.run("grantLease()");
  const revokes = f.calls.filter((c) => c.cmd === "lease_revoke");
  assert.equal(revokes.length, 1);
  assert.deepEqual(revokes[0].args, { names: ["a/x", "a/z"], to: { type: "kind", value: "claude" } });
  assert.match(errorText(f), /wider than you asked/);
  assert.match(errorText(f), /ended it at once/);
  assert.equal(f.toasts.length, 0);
  assert.equal(f.run("grantBusy"), false);
  assert.equal(f.form.inert, false);
  assert.deepEqual(f.counts(), { renders: 1, loads: 1 });
});

test("folder-limit safety check: the message follows the kind of problem", async () => {
  const more = grantFixture({ grant: async () => [view("a/x", { cwds: ["/a", "/b"] })], revoke: async () => [] });
  await more.run("grantLease()");
  assert.match(errorText(more), /^This access had more folders than you asked/);
});

test("a daemon that removed a nested folder gives fewer folders than asked: nothing is ended and the success path runs", async () => {
  const f = grantFixture({ folders: ["/a", "/a/b"], grant: async () => [view("a/x", { cwd: "/a" })], revoke: async () => assert.fail("no end call") });
  await f.run("grantLease()");
  assert.equal(f.calls.filter((c) => c.cmd === "lease_revoke").length, 0);
  assert.deepEqual(f.toasts, [["Temporary access to 1 item for claude: 2h"]]);
  assert.equal(errorText(f), "");
  assert.equal(f.node("lease-cwd-error").textContent, "");
  assert.deepEqual(f.counts(), { renders: 1, loads: 1 });
  assert.equal(f.run("grantBusy"), false);
});

test("folder-limit safety check: when the end call fails the user is told to end it on the Status page", async () => {
  const f = grantFixture({ folders: ["/a", "/b"], grant: wide, revoke: async () => { throw new Error("daemon is busy"); } });
  await f.run("grantLease()");
  assert.match(errorText(f), /could not end it: daemon is busy/);
  assert.match(errorText(f), /Status page/);
  assert.doesNotMatch(errorText(f), /ended it at once/);
  assert.equal(f.toasts.length, 0);
  assert.equal(f.run("grantBusy"), false);
});

test("a grant with the asked folders shows the success toast and ends nothing", async () => {
  const f = grantFixture({ folders: ["/a", "/b"], grant: async () => [view("a/x", { cwds: ["/a", "/b"] }), view("a/z", { cwds: ["/a", "/b"] })], revoke: async () => assert.fail("no end call") });
  await f.run("grantLease()");
  assert.equal(f.calls.filter((c) => c.cmd === "lease_revoke").length, 0);
  assert.deepEqual(f.toasts, [["Temporary access to 2 items for claude: 2h"]]);
  assert.equal(errorText(f), "");
  assert.deepEqual(f.counts(), { renders: 1, loads: 1 });
  assert.equal(f.run("grantBusy"), false);
});

test("a refused grant shows the error in the form, not in a toast, and keeps the folders", async () => {
  const f = grantFixture({ folders: ["/a", "/b"], grant: async () => { throw new Error("too many secrets for one prompt; grant fewer or use a narrower pattern"); } });
  await f.run("grantLease()");
  assert.equal(errorText(f), "The names do not fit in one Touch ID prompt. Select fewer secrets.");
  assert.equal(f.toasts.length, 0);
  assert.equal(f.run("grantBusy"), false);
  assert.equal(f.node("lease-cwd").value, "/a");
  assert.equal(f.extra[0].value, "/b");
  assert.equal(f.counts().renders, 0);
  assert.deepEqual(f.focused, ["lease-grant"]);
  // typing in the form is wired by the boot code; the helper itself clears the error and the marks
  f.run('setLeaseError("")');
  assert.equal(errorText(f), "");
});

test("a missing folder marks the input that holds it", async () => {
  const f = grantFixture({ folders: ["/a", "/nope"], grant: async () => { throw new Error("--cwd /nope: no such directory"); } });
  await f.run("grantLease()");
  assert.equal(f.node("lease-cwd-error").textContent, "This folder does not exist: /nope");
  assert.equal(errorText(f), "");
  assert.equal(f.extra[0].attributes["aria-invalid"], "true");
  assert.equal(f.extra[0].attributes["aria-describedby"], "lease-cwd-error");
  assert.equal("aria-invalid" in f.node("lease-cwd").attributes, false);
  assert.deepEqual(f.focused, ["lease-cwd-1"]);
  f.run('setLeaseError("")');
  assert.deepEqual(f.extra[0].attributes, {});
  assert.equal(f.node("lease-cwd-error").textContent, "");
  // an error about another control goes to #lease-error and clears the folder error
  f.run('setLeaseError("This folder does not exist: /nope", leaseFolderInputs()[1])');
  f.run('setLeaseError("Choose a duration of 7 days or less.", $("lease-hours"))');
  assert.equal(f.node("lease-cwd-error").textContent, "");
  assert.equal(errorText(f), "Choose a duration of 7 days or less.");
  assert.equal(f.node("lease-hours").attributes["aria-describedby"], "lease-error");
  assert.equal(f.node("grant-review-error").textContent, "");
});

test("leaseErrorField maps known errors to controls", () => {
  const f = grantFixture({ folders: ["/a", " /b "] });
  const id = (text) => f.run(`leaseErrorField(${JSON.stringify(text)})`)?.id ?? null;
  assert.equal(id("This folder does not exist: /b"), "lease-cwd-1");
  assert.equal(id("This folder does not exist: /other"), "lease-cwd");
  assert.equal(id("One of the folders does not exist."), "lease-cwd");
  assert.equal(id("the running karambit daemon did not keep the folder limit: it kept 1 of 2 folders"), "lease-cwd");
  assert.equal(id("Choose a duration of 7 days or less."), "lease-hours");
  assert.equal(id("The limits are not valid. Check the number of uses."), "lease-uses");
  // With several folders the "limits do not fit" text marks the first folder input; with one folder it marks nothing.
  assert.equal(id("The limits do not fit in one Touch ID prompt. Use fewer folders or programs."), "lease-cwd");
  assert.equal(grantFixture({ folders: ["/a"] }).run('leaseErrorField("The limits do not fit in one Touch ID prompt. Use fewer folders or programs.")'), null);
  assert.equal(id("boom"), null);
});

test("busy state: a second grant is ignored while the Touch ID prompt is pending", async () => {
  let release;
  const f = grantFixture({ grant: () => new Promise((resolve) => { release = resolve; }) });
  const first = f.run("grantLease()");
  assert.equal(f.run("grantBusy"), true);
  assert.equal(f.form.inert, true);
  assert.equal(f.closeX.disabled, true);
  assert.deepEqual(f.toggled.at(-1), ["busy", true]);
  assert.equal(f.node("detail-dialog").attributes["aria-busy"], "true");
  await f.run("grantLease()");
  assert.equal(f.calls.length, 1);
  release([view("a/x", { cwd: "/a" })]);
  await first;
  assert.equal(f.run("grantBusy"), false);
  assert.equal(f.form.inert, false);
  assert.equal(f.closeX.disabled, false);
  assert.deepEqual(f.toggled.at(-1), ["busy", false]);
  assert.equal(f.node("detail-dialog").attributes["aria-busy"], "false");
});

test("onDetailCancel blocks the cancel event only while a grant is pending", () => {
  const f = grantFixture();
  let prevented = 0;
  const event = { preventDefault() { prevented++; } };
  f.run("onDetailCancel").call(null, event);
  assert.equal(prevented, 0);
  f.run("grantBusy = true");
  f.run("onDetailCancel").call(null, event);
  assert.equal(prevented, 1);
});

test("an error that arrives after the dialog closed or changed target goes to a toast", async () => {
  const closed = grantFixture({ grant: async () => { throw new Error("offline"); } });
  const pending = closed.run("grantLease()");
  closed.node("detail-dialog").open = false;
  await pending;
  assert.deepEqual(closed.toasts, [["offline", true, "Couldn't give temporary access"]]);
  assert.equal(errorText(closed), "");
  const other = grantFixture({ grant: async () => { throw new Error("offline"); } });
  const second = other.run("grantLease()");
  other.run('detail = { kind: "secret", name: "a" }');
  await second;
  assert.deepEqual(other.toasts, [["offline", true, "Couldn't give temporary access"]]);
  assert.equal(errorText(other), "");
});

// ---------- grant sets: targets, filter, picker, Review and the reviewed grant ----------
const plain = (v) => (v === undefined ? v : JSON.parse(JSON.stringify(v)));
const treeText = (n) => (!n ? "" : typeof n === "string" ? n : [n.textContent || "", ...(n.children || []).map(treeText)].join(" "));

test("targets: a set gives the picked secrets, ends the whole scope, and a folder adds its prefix", () => {
  const ctx = vm.createContext({ grantPortalOf: (s) => s.portal || null, secrets: [
    { name: "stripe/a" }, { name: "stripe/b" }, { name: "stripe/pub", public: true }, { name: "other/x" },
    { name: "aws/p1", portal: "main" }, { name: "aws/p2", portal: "main", public: true }, { name: "aws/q1", portal: "side" }] });
  vm.runInContext(cut("function detailTargets()", "// One secret holds at most"), ctx);
  const get = (expr) => plain(vm.runInContext(expr, ctx));
  vm.runInContext('detail = { kind: "set", scope: "folder", name: "stripe", picked: new Set(["stripe/a"]), all: false }', ctx);
  assert.deepEqual(get("detailTargets().map((s) => s.name)"), ["stripe/a"]);
  assert.deepEqual(get("detailScopeItems().map((s) => s.name)"), ["stripe/a", "stripe/b", "stripe/pub"]);
  assert.deepEqual(get("detailEndPatterns()"), ["stripe/a", "stripe/b", "stripe/"]);
  vm.runInContext('detail = { kind: "set", scope: "portal", name: "main", picked: new Set(["aws/p1"]), all: false }', ctx);
  assert.deepEqual(get("detailTargets().map((s) => s.name)"), ["aws/p1"]);
  assert.deepEqual(get("detailScopeItems().map((s) => s.name)"), ["aws/p1", "aws/p2"]);
  assert.deepEqual(get("detailEndPatterns()"), ["aws/p1"]);
  vm.runInContext('detail = { kind: "secret", name: "other/x" }', ctx);
  assert.deepEqual(get("detailTargets().map((s) => s.name)"), ["other/x"]);
  assert.deepEqual(get("detailEndPatterns()"), ["other/x"]);
  vm.runInContext("detail = null", ctx);
  assert.deepEqual(get("detailTargets()"), []);
});

test("grantRowMatches looks at name, role, account text and group", () => {
  const ctx = vm.createContext({});
  vm.runInContext(line("const grantRowMatches ="), ctx);
  const row = { label: "app-admin", role: "AdministratorAccess", groupLabel: "Prod · 1111 2222 3333", group: "111122223333" };
  const m = (text) => vm.runInContext(`grantRowMatches(${J(row)}, ${J(text)})`, ctx);
  assert.equal(m(""), true);
  assert.equal(m("admin"), true);
  assert.equal(m("administrator"), true);
  assert.equal(m("prod"), true);
  assert.equal(m("111122223333"), true);
  assert.equal(m("1111 2222"), true);
  assert.equal(m("nope"), false);
  assert.equal(m("admin prod"), false); // the text is one phrase, not a list of words
});

// A set in the dialog: real section code on stub nodes, recording stubs for the daemon calls.
const prof = (n, account, role) => ({ name: `aws/${n}`, account, role });
const PORTAL_ITEMS = [prof("a-admin", "111111111111", "Admin"), prof("a-ro", "111111111111", "ReadOnly"), prof("b-dev", "222222222222", "Dev")];
const FOLDER_ITEMS = [{ name: "stripe/a" }, { name: "stripe/b" }, { name: "stripe/sub/c" }];
const previewOf = (items, over = {}) => ({ portal: "main", profiles: items.map((p) => ({ name: p.name, account: p.account, role: p.role, tier: "bio", agent_allowed: true })),
  skipped_public: [], grantee_label: "claude agents", hours: 2, scope: {}, scope_label: "", expires: 1700000000, prompt: "Give claude 3 profiles", names_in_prompt: true, digest: "d1", ...over });
// `folderCall` false (default): the whole-folder call is switched off, so a folder set gives by names, as before step 4b.
function setScene({ scope = "portal", items = scope === "portal" ? PORTAL_ITEMS : FOLDER_ITEMS, picked = items.map((p) => p.name), signedIn = true, folders = [""],
  name = scope === "portal" ? "main" : "stripe", folderCall = false, preview = async () => { throw new Error("no preview expected"); }, grant = async () => [], revoke = async () => [] } = {}) {
  const invoked = [], loadsAtPreview = [], timers = [], count = { sso: 0, drawn: 0 };
  const f = grantFixture({ grant, revoke, folders, stubs: {
    invoke: async (cmd, args) => { invoked.push({ cmd, args: plain(args) }); loadsAtPreview.push(f.counts().loads); return preview(args); },
    invalidateSecretMetadata: () => {}, loadSsoStatus: () => { count.sso++; },
    detailScopeItems: () => items, awsPlace: (s) => ({ kind: "sso", portal: "main", account: s.account, role: s.role }),
    awsAccountText: (portal, id) => `Acct ${id}`, splitName: (n) => { const i = n.lastIndexOf("/"); return i < 0 ? ["", n] : [n.slice(0, i), n.slice(i + 1)]; },
    ssoPortals: [{ portal: "main", logged_in: signedIn }], chosenGrantee: () => ({ type: "kind", value: "claude" }), granteeName: (to) => to.value,
    accessOf: () => "agents-touch", levelBadge: (s) => ({ tag: "span", textContent: `badge ${s.name}` }),
    hoursLabel: (h) => `${h} hours`, endsAt: (ts) => `ends ${ts}`, leaseScopeLine: (sc) => `scope ${JSON.stringify(sc)}`, durShort: () => "2h",
    AGENT_KINDS: ["pi", "claude"], agentChoices: (extra = []) => [["any", "Any agent"], ["claude", "Any claude agent"], ...extra.map((k) => [k, `Any ${k} agent`])],
    signInButton: (portal) => ({ tag: "button", textContent: `Sign in ${portal}` }), openSsoImport: () => {},
    el: (tag, attrs = {}, ...children) => ({ tag, ...attrs, children: children.filter((c) => c != null), dataset: {}, addEventListener() {} }),
    document: { activeElement: null }, setTimeout: (fn, delay) => { timers.push({ fn, delay }); return timers.length; }, clearTimeout: () => {},
    renderLeaseRows: () => {}, syncDetailPrimary: () => {},
  } });
  f.run("syncLeaseControls = () => syncGrantSet()"); // the set branch of the real function
  for (const id of ["grant-list", "grant-note"]) {
    const n = f.node(id);
    n.draws = 0;
    n.replaceChildren = (...c) => { n.children = c; n.draws++; };
  }
  f.node("grant-list").contains = () => false;
  f.node("grant-filter").value = "";
  f.node("lease-to").selectedOptions = [{ textContent: "Any claude agent" }];
  f.node("grant-review-body").replaceChildren = (...children) => { f.node("grant-review-body").children = children; count.drawn++; };
  f.run(`detail = { kind: "set", scope: ${J(scope)}, name: ${J(name)}, picked: new Set(${J(picked)}), all: false }; grantRowsNow = grantSetRows()`);
  if (!folderCall) f.run("folderGrantUnsupported = true");
  return { ...f, invoked, loadsAtPreview, timers, count, get: (expr) => plain(f.run(expr)), err: () => f.node("lease-error").textContent, reviewErr: () => f.node("grant-review-error").textContent };
}
const reviewed = async (over = {}) => { const s = setScene(over); await s.run("reviewGrant()"); return s; };
const PREVIEW_ARGS = { portal: "main", accounts: null, to: "claude", hours: 2, cwd: null, cmds: [], maxUses: null };

test("reviewGrant: a whole portal picked reads the preview and plans the portal call with its digest", async () => {
  const s = setScene({ preview: async () => previewOf(PORTAL_ITEMS) });
  await s.run("reviewGrant()");
  assert.deepEqual(s.invoked, [{ cmd: "portal_grant_preview", args: PREVIEW_ARGS }]);
  assert.equal(s.get("grantPlan.call"), "portal_grant");
  assert.equal(s.get("grantPlan.args.digest"), "d1");
  assert.deepEqual(s.get("grantPlan.args"), { ...PREVIEW_ARGS, digest: "d1" });
  assert.equal(s.get("grantStep"), "review");
  assert.equal(s.node("grant-review").hidden, false);
  assert.equal(s.node("grant-choose").hidden, true);
  assert.equal(s.get("grantReviewing"), false);
  assert.equal(s.calls.length, 0); // reading a preview gives nothing
});

test("reviewGrant: whole accounts send their ids", async () => {
  const a = PORTAL_ITEMS.slice(0, 2);
  const s = setScene({ picked: a.map((p) => p.name), preview: async () => previewOf(a) });
  await s.run("reviewGrant()");
  assert.deepEqual(s.invoked[0].args.accounts, ["111111111111"]);
  assert.equal(s.get("grantPlan.call"), "portal_grant");
  assert.deepEqual(s.get("grantPlan.args.accounts"), ["111111111111"]);
});

test("reviewGrant: a preview with one more profile than picked never becomes a portal grant", async () => {
  const a = PORTAL_ITEMS.slice(0, 2);
  const s = setScene({ picked: a.map((p) => p.name), preview: async () => previewOf(PORTAL_ITEMS) });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.deepEqual(s.get("grantPlan.names"), ["aws/a-admin", "aws/a-ro"]);
  assert.deepEqual(s.get("grantPlan.args.names"), ["aws/a-admin", "aws/a-ro"]);
  assert.equal("digest" in s.get("grantPlan.args"), false);
  assert.equal(s.get("grantStep"), "review");
});

test("reviewGrant: a different list whose names do not fit gives no plan and says why", async () => {
  const many = Array.from({ length: 12 }, (_, i) => prof(`profile-name-${String(i).padStart(2, "0")}`, "111111111111", "Admin"));
  const s = setScene({ items: many, preview: async () => previewOf([...many, prof("extra", "111111111111", "Admin")]) });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.get("grantStep"), "choose");
  assert.match(s.err(), /different from this selection/);
  assert.match(s.err(), /do not fit in one Touch ID prompt/);
  assert.equal(s.calls.length, 0);
});

test("reviewGrant: a preview without the folder limits blocks before Review", async () => {
  const s = setScene({ folders: ["/a", "/b"], preview: async () => previewOf(PORTAL_ITEMS, { scope: {} }) });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.get("grantStep"), "choose");
  assert.match(s.err(), /did not keep the folder limits: you gave 2, it kept 0/);
  assert.deepEqual(s.invoked[0].args.cwds, ["/a", "/b"]);
  assert.equal("cwd" in s.invoked[0].args, false);
});

test("reviewGrant: an unreadable preview and a daemon error stop before Review", async () => {
  const shape = setScene({ preview: async () => ({ profiles: [] }) });
  await shape.run("reviewGrant()");
  assert.equal(shape.get("grantPlan"), null);
  assert.match(shape.err(), /answer this app can't read/);
  const refused = setScene({ preview: async () => { throw new Error("too many secrets for one prompt"); } });
  await refused.run("reviewGrant()");
  assert.equal(refused.get("grantPlan"), null);
  assert.equal(refused.err(), "The names do not fit in one Touch ID prompt. Select fewer secrets.");
});

test("reviewGrant: an older daemon (bad request) falls back to a grant by names", async () => {
  const s = setScene({ preview: async () => { throw new Error("bad request: unknown command"); } });
  await s.run("reviewGrant()");
  assert.equal(s.get("portalGrantUnsupported"), true);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.deepEqual(s.get("grantPlan.names"), ["aws/a-admin", "aws/a-ro", "aws/b-dev"]);
  assert.equal(s.get("grantStep"), "review");
  // the next review does not ask the preview again
  s.run("grantBack()");
  await s.run("reviewGrant()");
  assert.equal(s.invoked.length, 1);
});

test("reviewGrant: an answer that arrives after Back sets no plan", async () => {
  let release;
  const s = setScene({ preview: () => new Promise((resolve) => { release = resolve; }) });
  const pending = s.run("reviewGrant()");
  assert.equal(s.get("grantReviewing"), true);
  assert.equal(s.node("lease-grant").disabled, true);
  s.run("grantBack()");
  assert.equal(s.get("grantReviewing"), false);
  release(previewOf(PORTAL_ITEMS));
  await pending;
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.get("grantStep"), "choose");
  // an edit in the form while the preview runs drops the answer too
  const edit = setScene({ preview: () => new Promise((resolve) => { release = resolve; }) });
  const second = edit.run("reviewGrant()");
  edit.run("onLeaseFormInput()");
  release(previewOf(PORTAL_ITEMS));
  await second;
  assert.equal(edit.get("grantPlan"), null);
  assert.equal(edit.get("grantReviewing"), false);
});

test("reviewGrant: a folder set never reads a portal preview and gives by names", async () => {
  const s = setScene({ scope: "folder" });
  await s.run("reviewGrant()");
  assert.deepEqual(s.invoked, []);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.deepEqual(s.get("grantPlan.names"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.equal(s.get("grantPlan.prompt"), "3 secrets: stripe/a, stripe/b, stripe/sub/c");
});

test("reviewGrant: nothing picked, or a name list that cannot fit, gives no plan", async () => {
  const none = setScene({ picked: [] });
  await none.run("reviewGrant()");
  assert.equal(none.get("grantPlan"), null);
  assert.equal(none.err(), "Select at least one profile.");
  const long = Array.from({ length: 12 }, (_, i) => ({ name: `stripe/key-${String(i).padStart(3, "0")}` }));
  const wide = setScene({ scope: "folder", items: long });
  await wide.run("reviewGrant()");
  assert.equal(wide.get("grantPlan"), null);
  assert.equal(wide.err(), "The names do not fit in one Touch ID prompt. Select fewer secrets.");
});

test("reviewGrant: a re-review (hold) keeps the confirm button off until the timer runs", async () => {
  const s = setScene({ scope: "folder" });
  await s.run("reviewGrant({ hold: true })");
  assert.equal(s.get("grantStep"), "review");
  assert.equal(s.node("grant-confirm").disabled, true);
  assert.equal(s.timers.length, 1);
  assert.equal(s.timers[0].delay, 1500);
  assert.equal(s.focused.includes("grant-review-title"), false);
  s.timers[0].fn();
  assert.equal(s.node("grant-confirm").disabled, false);
  // a first review is not held and moves focus to the Review title
  const plain1 = await reviewed({ scope: "folder" });
  assert.equal(plain1.node("grant-confirm").disabled, false);
  assert.equal(plain1.focused.at(-1), "grant-review-title");
});

test("a re-review keeps the error on screen, a first review clears it", async () => {
  const s = setScene({ scope: "folder" });
  s.run('setLeaseError("old error")');
  await s.run("reviewGrant({ hold: true })");
  assert.equal(s.err(), "old error");
  s.run('grantBack()');
  await s.run("reviewGrant()");
  assert.equal(s.err(), "");
});

test("grantSetLease: a portal plan sends exactly one portal_grant call with the reviewed digest", async () => {
  const s = setScene({ preview: async () => previewOf(PORTAL_ITEMS), grant: async () => PORTAL_ITEMS.map((p) => view(p.name)) });
  await s.run("reviewGrant()");
  await s.run("grantLease()");
  assert.equal(s.calls.length, 1);
  assert.equal(s.calls[0].cmd, "portal_grant");
  assert.deepEqual(s.calls[0].args, { ...PREVIEW_ARGS, digest: "d1" });
  assert.deepEqual(plain(s.calls[0].opts), { quiet: true });
  assert.equal(s.calls[0].ctl, null);
  assert.equal(s.node("detail-dialog").closed, 1);
  assert.deepEqual(s.toasts, [["Temporary access to 3 profiles for claude: 2h"]]);
  assert.deepEqual(s.counts(), { renders: 0, loads: 1 });
  assert.equal(s.count.sso, 1);
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.form.inert, false);
});

test("grantSetLease: a plan by names sends exactly its args", async () => {
  const s = setScene({ scope: "folder", grant: async () => [view("stripe/a"), view("stripe/b"), view("stripe/sub/c")] });
  await s.run("reviewGrant()");
  const args = s.get("grantPlan.args");
  await s.run("grantLease()");
  assert.equal(s.calls.length, 1);
  assert.equal(s.calls[0].cmd, "lease_grant");
  assert.deepEqual(s.calls[0].args, args);
  assert.deepEqual(Object.keys(s.calls[0].args), ["names", "to", "hours", "cwd", "cmds", "maxUses"]);
  assert.deepEqual(s.toasts, [["Temporary access to 3 secrets for claude: 2h"]]);
  assert.equal(s.count.sso, 0);
});

test("grantSetLease: a selection that changed after Review sends nothing and goes back to Choose", async () => {
  const a = PORTAL_ITEMS.slice(0, 2);
  const s = setScene({ picked: a.map((p) => p.name), preview: async () => previewOf(PORTAL_ITEMS) });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  s.run('detail.picked.add("aws/b-dev")');
  await s.run("grantLease()");
  assert.equal(s.calls.length, 0);
  assert.equal(s.get("grantStep"), "choose");
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.err(), "The selection changed. Review it again.");
  // a row that stopped being selectable counts as a change too
  const t = setScene({ scope: "folder" });
  await t.run("reviewGrant()");
  t.run('grantRowsNow = grantRowsNow; detailScopeItems = () => [{ name: "stripe/a" }, { name: "stripe/b" }, { name: "stripe/sub/c", public: true }]');
  await t.run("grantLease()");
  assert.equal(t.calls.length, 0);
  assert.equal(t.get("grantStep"), "choose");
});

test("grantSetLease: nothing is sent during the hold, without a plan, or while a preview runs", async () => {
  const held = setScene({ scope: "folder" });
  await held.run("reviewGrant({ hold: true })");
  await held.run("grantLease()");
  assert.equal(held.calls.length, 0);
  assert.equal(held.get("grantStep"), "review");
  held.timers[0].fn();
  await held.run("grantLease()");
  assert.equal(held.calls.length, 1);
  const none = setScene({ scope: "folder" });
  await none.run("grantLease()");
  await none.run("grantSetLease()");
  assert.equal(none.calls.length, 0);
  const running = setScene({ scope: "folder" });
  await running.run("reviewGrant()");
  running.run("grantReviewing = true");
  await running.run("grantLease()");
  assert.equal(running.calls.length, 0);
});

const CHANGED = "portal main changed since the list was shown (profiles, access levels or limits); nothing was given. Run it again to see the current list";
const CHANGED_TEXT = "The list changed after you reviewed it. Nothing was given. Go back and review it again.";
test("grantSetLease: a daemon refusal keeps the selection and the Review step and shows the text under the list", async () => {
  // A plan by names has no preview to read again: the refusal text shows under the list, as the daemon said it.
  const s = setScene({ scope: "folder", grant: async () => { throw new Error(CHANGED); } });
  await s.run("reviewGrant()");
  await s.run("grantLease()");
  assert.equal(s.invoked.length, 0);
  assert.equal(s.reviewErr(), CHANGED_TEXT);
  assert.equal(s.err(), "");
  assert.equal(s.get("grantStep"), "review");
  assert.deepEqual(s.get("[...detail.picked].sort()"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.equal(s.node("detail-dialog").closed, 0);
  assert.equal(s.toasts.length, 0);
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.focused.at(-1), "grant-confirm");
  // the same text for "changed during approval"
  assert.equal(run('friendlyError("daemon: the list changed during approval")'), "The list changed after you reviewed it. Nothing was given. Go back and review it again.");
});

test("grantSetLease: the folder-limit safety check ends a grant that lost its folders", async () => {
  const s = setScene({ folders: ["/a", "/b"], preview: async () => previewOf(PORTAL_ITEMS, { scope: { cwds: ["/a", "/b"] } }),
    grant: async () => PORTAL_ITEMS.slice(0, 2).map((p) => view(p.name)), revoke: async () => [] });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan.call"), "portal_grant");
  assert.deepEqual(s.get("grantPlan.expectFolders"), ["/a", "/b"]);
  await s.run("grantLease()");
  const revokes = s.calls.filter((c) => c.cmd === "lease_revoke");
  assert.equal(revokes.length, 1);
  assert.deepEqual(revokes[0].args, { names: ["aws/a-admin", "aws/a-ro"], to: { type: "kind", value: "claude" } });
  assert.match(s.reviewErr(), /wider than you asked/);
  assert.equal(s.toasts.length, 0);
  assert.equal(s.node("detail-dialog").closed, 0);
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.form.inert, false);
});

test("grantSetLease: a second click while Touch ID is pending sends nothing", async () => {
  let release;
  const s = setScene({ scope: "folder", grant: () => new Promise((resolve) => { release = resolve; }) });
  await s.run("reviewGrant()");
  const first = s.run("grantLease()");
  assert.equal(s.get("grantBusy"), true);
  assert.equal(s.form.inert, true);
  assert.equal(s.node("grant-confirm").disabled, true);
  assert.equal(s.node("grant-confirm").textContent, "Waiting for Touch ID…");
  await s.run("grantLease()");
  await s.run("grantSetLease()");
  assert.equal(s.calls.length, 1);
  release([view("stripe/a"), view("stripe/b"), view("stripe/sub/c")]);
  await first;
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.form.inert, false);
});

test("grantBusy ends false when the call throws before or after the daemon answers", async () => {
  const s = setScene({ scope: "folder", grant: async () => { throw new Error("offline"); } });
  await s.run("reviewGrant()");
  await s.run("grantLease()");
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.reviewErr(), "offline");
  // an answer that is not a list: the grant still ends in a known state
  const odd = setScene({ scope: "folder", grant: async () => "ok" });
  await odd.run("reviewGrant()");
  await odd.run("grantLease()");
  assert.equal(odd.get("grantBusy"), false);
  assert.deepEqual(odd.toasts, [["Temporary access given"]]);
});

test("onDetailCancel: busy blocks it, Review goes back, the close button still closes", async () => {
  const cancel = (s, trusted) => { let prevented = 0; s.run("onDetailCancel").call(null, { isTrusted: trusted, preventDefault() { prevented++; } }); return prevented; };
  const s = setScene({ scope: "folder" });
  assert.equal(cancel(s, true), 0); // Choose: the dialog closes
  await s.run("reviewGrant()");
  assert.equal(cancel(s, false), 0); // the close button sends an untrusted event: it closes
  assert.equal(s.get("grantStep"), "review");
  assert.equal(cancel(s, true), 1); // Esc in Review: back to Choose
  assert.equal(s.get("grantStep"), "choose");
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.node("grant-review").hidden, true);
  await s.run("reviewGrant()");
  s.run("grantBusy = true");
  assert.equal(cancel(s, true), 1); // busy: stays, and does not go back
  assert.equal(cancel(s, false), 1);
  assert.equal(s.get("grantStep"), "review");
});

test("drawGrantReview for a portal plan shows only what the daemon preview says", async () => {
  const s = setScene({ preview: async () => previewOf(PORTAL_ITEMS.slice(0, 2), { skipped_public: ["aws/pub"], names_in_prompt: false, prompt: "Give claude 2 profiles" }), picked: PORTAL_ITEMS.slice(0, 2).map((p) => p.name) });
  // The picker rows hold a profile that the preview does not list, and a role the preview does not have.
  s.run('grantRowsNow = [...grantRowsNow, { s: { name: "aws/not-in-preview" }, name: "aws/not-in-preview", label: "not-in-preview", role: "Hidden", group: "999999999999", groupLabel: "Acct 999999999999", state: "new" }]');
  await s.run("reviewGrant()");
  const text = treeText({ children: s.node("grant-review-body").children });
  assert.equal(s.get("grantPlan.call"), "portal_grant");
  for (const name of ["aws/a-admin", "aws/a-ro"]) assert.ok(text.includes(name), name);
  assert.ok(text.includes("Acct 111111111111"));
  assert.ok(text.includes("Admin") && text.includes("ReadOnly"));
  assert.equal(text.includes("aws/not-in-preview"), false);
  assert.equal(text.includes("Hidden"), false);
  assert.equal(text.includes("aws/b-dev"), false);
  assert.ok(text.includes("Touch ID will show: “Give claude 2 profiles” for “claude agents”"));
  assert.ok(text.includes("The Touch ID prompt does not list the names."));
  assert.ok(text.includes("Not included (Public, no access is needed): aws/pub"));
  assert.ok(text.includes("For claude agents · 2 hours · scope {} · ends 1700000000"));
  assert.ok(text.includes("Covers these profiles now, not ones imported later."));
  assert.equal(s.node("grant-review-title").textContent, "Review · 2 profiles");
  // names_in_prompt true: no warning
  const t = await reviewed({ preview: async () => previewOf(PORTAL_ITEMS) });
  assert.equal(treeText({ children: t.node("grant-review-body").children }).includes("does not list the names"), false);
});

test("drawGrantReview for a plan by names shows the picker rows with New and Replace marks", async () => {
  const s = setScene({ scope: "folder" });
  s.run('grantRowsNow = grantRowsNow.map((row) => (row.name === "stripe/b" ? { ...row, state: "replace" } : row))');
  await s.run("reviewGrant()");
  const text = treeText({ children: s.node("grant-review-body").children });
  assert.ok(text.includes("stripe/a") && text.includes("stripe/sub/c"));
  assert.ok(text.includes("Touch ID will show: “3 secrets: stripe/a, stripe/b, stripe/sub/c”"));
  assert.ok(text.includes("Replace") && text.includes("New"));
  assert.ok(text.includes("Covers these secrets now, not ones added later."));
  assert.ok(text.includes("For Any claude agent · 2 hours · scope"));
  assert.equal(s.node("grant-review-title").textContent, "Review · 3 secrets");
});

test("renderGrantPicker rebuilds the list only when the rows change, and reports names that left", () => {
  const items = [...PORTAL_ITEMS];
  const s = setScene({ items, picked: [] });
  const draws = () => s.node("grant-list").draws;
  s.run("detail.all = true");
  assert.equal(s.run("renderGrantPicker()"), true); // first draw: picks everything, builds the list
  assert.deepEqual(s.get("[...detail.picked].sort()"), ["aws/a-admin", "aws/a-ro", "aws/b-dev"]);
  assert.equal(draws(), 1);
  assert.equal(s.get("detail.all"), false);
  assert.equal(s.node("grant-count").textContent, "3 of 3 selected");
  assert.equal(s.node("grant-all-text").textContent, "Select all (3)");
  assert.equal(s.run("renderGrantPicker()"), false); // nothing changed: the nodes stay
  assert.equal(draws(), 1);
  items.pop(); // aws/b-dev is gone
  assert.equal(s.run("renderGrantPicker()"), true);
  assert.equal(draws(), 2);
  assert.deepEqual(s.get("grantGone"), ["aws/b-dev"]);
  assert.deepEqual(s.get("[...detail.picked].sort()"), ["aws/a-admin", "aws/a-ro"]);
  assert.match(s.node("grant-note").children[0].textContent, /^No longer in the list: aws\/b-dev\.$/);
  assert.equal(s.node("grant-note").hidden, false);
  // a pick changes the check boxes and counts, never the list nodes
  s.run('detail.picked.delete("aws/a-ro")');
  assert.equal(s.run("renderGrantPicker()"), false);
  assert.equal(draws(), 2);
  assert.equal(s.node("grant-count").textContent, "1 of 2 selected");
  // the filter hides rows and limits Select all to the visible rows
  s.node("grant-filter").value = "readonly";
  s.run("onGrantFilter()");
  assert.equal(draws(), 2);
  assert.equal(s.node("grant-all-text").textContent, "Select all shown (1)");
});

test("grant note: a signed-out portal offers Sign in, an empty portal offers Import roles", () => {
  const out = setScene({ signedIn: false });
  out.run("renderGrantPicker()");
  assert.deepEqual(out.get("grantRowsNow.map((r) => r.state)"), ["out", "out", "out"]);
  assert.deepEqual(out.get("[...detail.picked]"), []);
  assert.match(out.node("grant-note").children[0].textContent, /^Portal main is signed out\. Sign in, then select profiles\.$/);
  assert.equal(out.node("grant-note").children[1].textContent, "Sign in main");
  const empty = setScene({ items: [], picked: [] });
  empty.run("renderGrantPicker()");
  assert.equal(empty.node("grant-note").children[0].textContent, "Import roles");
  assert.equal(empty.node("grant-list").children[0].textContent, "No AWS profiles yet.");
});

// ---------- step 4b: the daemon-resolved folder grant ----------
const FOLDER_LIMIT = { cwd: "/a" }, FOLDER_PREVIEW_ARGS = { prefix: "stripe", to: "claude", hours: 2, cwd: "/a", cmds: [], maxUses: null };
const folderPreviewOf = (items, over = {}) => ({ prefix: "stripe", secrets: items.map((p) => ({ name: p.name, tier: "bio", agent_allowed: true })),
  skipped_public: [], grantee_label: "claude agents", hours: 2, scope: FOLDER_LIMIT, scope_label: "only in /a", expires: 1700000000, prompt: "Give claude stripe/", names_in_prompt: false, digest: "f1", ...over });
const folderScene = (over = {}) => setScene({ scope: "folder", folderCall: true, folders: ["/a"], preview: async () => folderPreviewOf(FOLDER_ITEMS), ...over });
const folderViews = () => FOLDER_ITEMS.map((p) => view(p.name, FOLDER_LIMIT));

test("reviewGrant: a whole folder picked reads folder_grant_preview and plans folder_grant with its digest", async () => {
  const s = folderScene();
  await s.run("reviewGrant()");
  assert.deepEqual(s.invoked, [{ cmd: "folder_grant_preview", args: FOLDER_PREVIEW_ARGS }]);
  assert.equal(s.get("grantPlan.call"), "folder_grant");
  assert.deepEqual(s.get("grantPlan.args"), { ...FOLDER_PREVIEW_ARGS, digest: "f1" });
  assert.equal(s.get("grantPlan.args.prefix"), "stripe");
  assert.equal(s.get("grantPlan.view.prefix"), "stripe"); // the daemon answers with no trailing slash
  assert.deepEqual(s.get("grantPlan.names"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.deepEqual(s.get("grantPlan.expectFolders"), ["/a"]);
  assert.equal(s.get("grantStep"), "review");
  assert.equal(s.get("folderGrantUnsupported"), false);
  assert.equal(s.calls.length, 0); // reading a preview gives nothing
  // several folders go as cwds
  const two = folderScene({ folders: ["/a", "/b"], preview: async () => folderPreviewOf(FOLDER_ITEMS, { scope: { cwds: ["/a", "/b"] } }) });
  await two.run("reviewGrant()");
  assert.deepEqual(two.invoked[0].args.cwds, ["/a", "/b"]);
  assert.equal("cwd" in two.invoked[0].args, false);
  assert.equal(two.get("grantPlan.call"), "folder_grant");
});

test("reviewGrant: a folder preview that is missing in the app falls back to a grant by names, without an error", async () => {
  const s = folderScene({ preview: async () => { throw new Error("Command folder_grant_preview not found"); } });
  await s.run("reviewGrant()");
  assert.equal(s.get("folderGrantUnsupported"), true);
  assert.equal(s.get("portalGrantUnsupported"), false);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.deepEqual(s.get("grantPlan.args.names"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.equal(s.get("grantStep"), "review");
  assert.equal(s.err(), "");
  assert.equal(s.reviewErr(), "");
  // a plain string rejection (what Tauri sends) works the same; the next review does not ask again
  const plainReject = folderScene({ preview: () => Promise.reject("Command folder_grant_preview not found") });
  await plainReject.run("reviewGrant()");
  assert.equal(plainReject.get("grantPlan.call"), "lease_grant");
  s.run("grantBack()");
  await s.run("reviewGrant()");
  assert.equal(s.invoked.length, 1);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
});

test("reviewGrant: a folder preview that the names cannot replace blocks with one message and no older-daemon sentence", async () => {
  const long = Array.from({ length: 12 }, (_, i) => ({ name: `stripe/key-${String(i).padStart(3, "0")}` }));
  const s = folderScene({ items: long, preview: async () => { throw new Error("Command folder_grant_preview not found"); } });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.get("grantStep"), "choose");
  assert.equal(s.err(), "The names do not fit in one Touch ID prompt. Select fewer secrets.");
  assert.equal(s.err().includes("older"), false);
  assert.equal(s.calls.length, 0);
  // a different list from the daemon, and the names do not fit
  const diff = folderScene({ items: long, preview: async () => folderPreviewOf([...long, { name: "stripe/extra" }]) });
  await diff.run("reviewGrant()");
  assert.equal(diff.get("grantPlan"), null);
  assert.equal(diff.err(), "The secret list in Karambit is different from this selection, and the names do not fit in one Touch ID prompt. Select fewer secrets.");
});

test("reviewGrant: an older daemon that says it is older than the command falls back quietly; the several-folders text is an error", async () => {
  const older = "the running karambit daemon is older than this command; restart it with `karambit daemon stop`, or reinstall karambit";
  const s = folderScene({ preview: async () => { throw new Error(older); } });
  await s.run("reviewGrant()");
  assert.equal(s.get("folderGrantUnsupported"), true);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.equal(s.err(), "");
  const portal = setScene({ preview: async () => { throw new Error(older); } });
  await portal.run("reviewGrant()");
  assert.equal(portal.get("portalGrantUnsupported"), true);
  assert.equal(portal.get("grantPlan.call"), "lease_grant");
  // the other text is a real error: it is shown and sets no "unsupported" flag
  const real = "the running karambit daemon is older than this command and cannot limit an access to several folders; restart it with `karambit daemon stop`, or reinstall karambit";
  const e = folderScene({ preview: async () => { throw new Error(real); } });
  await e.run("reviewGrant()");
  assert.equal(e.get("folderGrantUnsupported"), false);
  assert.equal(e.get("grantPlan"), null);
  assert.equal(e.get("grantStep"), "choose");
  assert.equal(e.err(), real);
});

test("reviewGrant: bad request on a folder preview falls back like a missing command", async () => {
  const s = folderScene({ preview: async () => { throw new Error("bad request: unknown command"); } });
  await s.run("reviewGrant()");
  assert.equal(s.get("folderGrantUnsupported"), true);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.equal(s.err(), "");
  // any other preview error is shown, and it does not switch the folder call off
  const other = folderScene({ preview: async () => { throw new Error("too many secrets for one prompt"); } });
  await other.run("reviewGrant()");
  assert.equal(other.get("folderGrantUnsupported"), false);
  assert.equal(other.get("grantPlan"), null);
  assert.equal(other.err(), "The names do not fit in one Touch ID prompt. Select fewer secrets.");
  // an answer that is not a folder preview, and one without the folder limits
  const shape = folderScene({ preview: async () => ({ prefix: "stripe", secrets: [] }) });
  await shape.run("reviewGrant()");
  assert.match(shape.err(), /answer this app can't read/);
  const lost = folderScene({ folders: ["/a", "/b"], preview: async () => folderPreviewOf(FOLDER_ITEMS, { scope: {} }) });
  await lost.run("reviewGrant()");
  assert.equal(lost.get("grantPlan"), null);
  assert.match(lost.err(), /did not keep the folder limits: you gave 2, it kept 0/);
});

test("reviewGrant: a folder preview with one more secret than picked never becomes a folder grant", async () => {
  const s = folderScene({ preview: async () => folderPreviewOf([...FOLDER_ITEMS, { name: "stripe/new" }]) });
  await s.run("reviewGrant()");
  assert.equal(s.invoked.length, 1);
  assert.equal(s.get("grantPlan.call"), "lease_grant");
  assert.deepEqual(s.get("grantPlan.names"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.deepEqual(s.get("grantPlan.args.names"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.equal("digest" in s.get("grantPlan.args"), false);
  assert.equal(s.get("folderGrantUnsupported"), false);
  assert.equal(s.err(), "");
  assert.equal(s.get("grantStep"), "review");
});

test("reviewGrant: a subset, and the folders aws and sources, never read a folder preview", async () => {
  const subset = folderScene({ picked: ["stripe/a", "stripe/b"] });
  await subset.run("reviewGrant()");
  assert.deepEqual(subset.invoked, []);
  assert.equal(subset.get("grantPlan.call"), "lease_grant");
  assert.deepEqual(subset.get("grantPlan.names"), ["stripe/a", "stripe/b"]);
  for (const [name, items] of [["aws", [{ name: "aws/a" }, { name: "aws/b" }]], ["sources/x", [{ name: "sources/x/a" }]], ["sources", [{ name: "sources/a" }]]]) {
    const s = folderScene({ name, items });
    await s.run("reviewGrant()");
    assert.deepEqual(s.invoked, [], name);
    assert.equal(s.get("grantPlan.call"), "lease_grant", name);
  }
  // a folder with a similar name is a normal folder
  const near = folderScene({ name: "awsome", items: [{ name: "awsome/a" }], preview: async () => folderPreviewOf([{ name: "awsome/a" }], { prefix: "awsome" }) });
  await near.run("reviewGrant()");
  assert.equal(near.invoked[0].cmd, "folder_grant_preview");
});

test("drawGrantReview for a folder_grant plan shows only what the daemon preview says", async () => {
  const shown = FOLDER_ITEMS.slice(0, 2);
  const s = folderScene({ items: shown, preview: async () => folderPreviewOf(shown, { skipped_public: ["stripe/pub"], prompt: "Give claude stripe/" }) });
  // The picker rows hold a Public secret that the preview does not list (a Public row never stops the whole-folder call).
  s.run('grantRowsNow = [...grantRowsNow, { s: { name: "stripe/not-in-preview", public: true }, name: "stripe/not-in-preview", label: "not-in-preview", role: "", group: "stripe", groupLabel: "stripe/", state: "public" }]');
  await s.run("reviewGrant()");
  const text = treeText({ children: s.node("grant-review-body").children });
  assert.equal(s.get("grantPlan.call"), "folder_grant");
  assert.ok(text.includes("stripe/a") && text.includes("stripe/b"));
  assert.equal(text.includes("not-in-preview"), false);
  assert.equal(text.includes("stripe/sub/c"), false);
  assert.ok(text.includes("badge stripe/a"));
  assert.ok(text.includes("Touch ID will show: “Give claude stripe/” for “claude agents”"));
  assert.ok(text.includes("The Touch ID prompt does not list the names."));
  assert.ok(text.includes("Not included (Public, no access is needed): stripe/pub"));
  assert.ok(text.includes("For claude agents · 2 hours · scope {\"cwd\":\"/a\"} · ends 1700000000"));
  assert.ok(text.includes("Covers these secrets now, not ones added later."));
  assert.equal(s.node("grant-review-title").textContent, "Review · 2 secrets");
  // a grouped folder: the group is the parent folder of each name
  const nested = folderScene({ preview: async () => folderPreviewOf(FOLDER_ITEMS) });
  await nested.run("reviewGrant()");
  const nestedText = treeText({ children: nested.node("grant-review-body").children });
  assert.ok(nestedText.includes("stripe/") && nestedText.includes("stripe/sub/"));
});

test("grantSetLease: a folder_grant plan sends exactly its args once", async () => {
  const s = folderScene({ grant: async () => folderViews() });
  await s.run("reviewGrant()");
  const args = s.get("grantPlan.args");
  await s.run("grantLease()");
  assert.equal(s.calls.length, 1);
  assert.equal(s.calls[0].cmd, "folder_grant");
  assert.deepEqual(s.calls[0].args, args);
  assert.deepEqual(s.calls[0].args, { ...FOLDER_PREVIEW_ARGS, digest: "f1" });
  assert.deepEqual(plain(s.calls[0].opts), { quiet: true });
  assert.equal(s.calls[0].ctl, null);
  assert.equal(s.invoked.length, 1); // one preview, no second read
  assert.deepEqual(s.toasts, [["Temporary access to 3 secrets for claude: 2h"]]);
  assert.equal(s.node("detail-dialog").closed, 1);
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.count.sso, 0);
});

test("grantSetLease: the folder-limit safety check also ends a folder grant that lost its folders", async () => {
  const s = folderScene({ grant: async () => FOLDER_ITEMS.map((p) => view(p.name)), revoke: async () => [] });
  await s.run("reviewGrant()");
  await s.run("grantLease()");
  const revokes = s.calls.filter((c) => c.cmd === "lease_revoke");
  assert.equal(revokes.length, 1);
  assert.match(s.reviewErr(), /wider than you asked/);
  assert.equal(s.get("grantBusy"), false);
});

test("grantSetLease: a list-changed refusal of a folder grant reads a new preview and shows the new list", async () => {
  let previews = 0;
  const NEW = [...FOLDER_ITEMS];
  const s = folderScene({ preview: async () => folderPreviewOf(NEW, { digest: `f${++previews}` }), grant: async () => { throw new Error("folder stripe changed since the list was shown; nothing was given. Run it again to see the current list"); } });
  await s.run("reviewGrant()");
  assert.equal(s.get("grantPlan.args.digest"), "f1");
  await s.run("grantLease()");
  assert.equal(s.invoked.length, 2); // a NEW preview
  assert.deepEqual(s.invoked.map((c) => c.cmd), ["folder_grant_preview", "folder_grant_preview"]);
  assert.deepEqual(s.loadsAtPreview, [0, 1]); // the secrets are read again before the new preview
  assert.equal(s.calls.length, 1); // the grant is not sent again
  assert.equal(s.get("grantStep"), "review");
  assert.equal(s.get("grantPlan.args.digest"), "f2");
  assert.equal(s.reviewErr(), "The list changed after you reviewed it. Nothing was given. This is the new list: check it, then give access again.");
  assert.equal(s.err(), "");
  assert.equal(s.node("grant-confirm").disabled, true); // held for 1.5 s
  assert.equal(s.timers.at(-1).delay, 1500);
  assert.equal(s.focused.at(-1), "grant-review-title");
  assert.deepEqual(s.get("[...detail.picked].sort()"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
  assert.equal(s.node("detail-dialog").closed, 0);
  assert.equal(s.toasts.length, 0);
  assert.equal(s.get("grantBusy"), false);
  assert.equal(s.form.inert, false);
  // during the hold a click sends nothing; after the hold it sends the NEW digest
  await s.run("grantLease()");
  assert.equal(s.calls.length, 1);
  s.timers.at(-1).fn();
  assert.equal(s.node("grant-confirm").disabled, false);
});

test("grantSetLease: a list-changed refusal of a portal grant also reads a new preview", async () => {
  let previews = 0;
  const s = setScene({ preview: async () => previewOf(PORTAL_ITEMS, { digest: `p${++previews}` }), grant: async () => { throw new Error(CHANGED); } });
  await s.run("reviewGrant()");
  await s.run("grantLease()");
  assert.deepEqual(s.invoked.map((c) => c.cmd), ["portal_grant_preview", "portal_grant_preview"]);
  assert.equal(s.get("grantPlan.args.digest"), "p2");
  assert.match(s.reviewErr(), /This is the new list/);
  assert.equal(s.get("grantBusy"), false);
});

test("grantSetLease: a failing secrets read still reads the new preview", async () => {
  let previews = 0;
  const s = folderScene({ preview: async () => folderPreviewOf(FOLDER_ITEMS, { digest: `f${++previews}` }), grant: async () => { throw new Error("folder stripe changed since the list was shown; nothing was given"); } });
  await s.run("reviewGrant()");
  s.run("loadSecrets = async () => { throw new Error('offline'); }");
  await s.run("grantLease()");
  assert.equal(s.invoked.length, 2);
  assert.equal(s.get("grantPlan.args.digest"), "f2");
  assert.equal(s.get("grantStep"), "review");
});

test("grantSetLease: when the secrets read sends the dialog back to Choose, no new preview is read and the error shows there", async () => {
  const s = folderScene({ preview: async () => folderPreviewOf(FOLDER_ITEMS), grant: async () => { throw new Error("folder stripe changed since the list was shown; nothing was given"); } });
  await s.run("reviewGrant()");
  s.run("loadSecrets = async () => { grantStep = 'choose'; }"); // a redraw went back to Choose
  await s.run("grantLease()");
  assert.equal(s.invoked.length, 1);
  assert.equal(s.err(), CHANGED_TEXT);
  assert.equal(s.toasts.length, 0);
  assert.equal(s.get("grantBusy"), false);
});

test("grantSetLease: when the new preview fails, the dialog goes back to Choose with that failure", async () => {
  let previews = 0;
  const s = folderScene({ preview: async () => { if (++previews > 1) throw new Error("offline"); return folderPreviewOf(FOLDER_ITEMS); },
    grant: async () => { throw new Error("folder stripe changed since the list was shown; nothing was given"); } });
  await s.run("reviewGrant()");
  await s.run("grantLease()");
  assert.equal(s.invoked.length, 2);
  assert.equal(s.get("grantStep"), "choose");
  assert.equal(s.get("grantPlan"), null);
  assert.equal(s.err(), "offline");
  assert.equal(s.reviewErr(), "");
  assert.equal(s.calls.length, 1);
  assert.equal(s.node("detail-dialog").closed, 0);
  assert.equal(s.get("grantBusy"), false);
  assert.deepEqual(s.get("[...detail.picked].sort()"), ["stripe/a", "stripe/b", "stripe/sub/c"]);
});

test("grantSetLease: a list-changed refusal after the dialog closed or changed target is a toast and reads nothing", async () => {
  const refuse = async () => { throw new Error("folder stripe changed since the list was shown; nothing was given"); };
  const closed = folderScene({ grant: refuse });
  await closed.run("reviewGrant()");
  const pending = closed.run("grantLease()");
  closed.node("detail-dialog").open = false;
  await pending;
  assert.equal(closed.invoked.length, 1);
  assert.deepEqual(closed.toasts, [[CHANGED_TEXT, true, "Couldn't give temporary access"]]);
  assert.equal(closed.get("grantBusy"), false);
  const moved = folderScene({ grant: refuse });
  await moved.run("reviewGrant()");
  const away = moved.run("grantLease()");
  moved.run("detail = { ...detail }"); // another target object: the dialog no longer shows the one that asked
  await away;
  assert.equal(moved.invoked.length, 1);
  assert.equal(moved.toasts.length, 1);
  assert.equal(moved.get("grantBusy"), false);
});

test("the folder hint shows from two folder inputs on", () => {
  const one = grantFixture({ folders: ["/a"] });
  one.run("syncLeaseFolders()");
  assert.equal(one.node("lease-cwd-hint").hidden, true);
  const two = grantFixture({ folders: ["/a", "/b"] });
  two.run("syncLeaseFolders()");
  assert.equal(two.node("lease-cwd-hint").hidden, false);
  assert.equal(two.node("lease-cwd-add").disabled, false);
  // the hint text is in the page, hidden at load
  const html = fs.readFileSync(require.resolve("../ui/index.html"), "utf8");
  assert.match(html, /<p id="lease-cwd-hint" class="hint lease-cwd-hint" hidden>Long folder paths may not fit one Touch ID prompt\.<\/p>/);
});
