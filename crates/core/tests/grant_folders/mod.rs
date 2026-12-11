//! One temporary access limited to several folders: the folder list, the wire shapes, and the use check.
use super::*;
use super::lease_proof_tests::{grant_fixture, grantee_lease, software_ecdh};
use crate::helper;
use std::{cell::Cell, fs, rc::Rc};

/// A scratch tree under the temp dir (canonical path), removed on drop even when a test fails.
struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("karambit-gfdirs-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }
    /// A directory (made now) under the scratch root; returns its canonical path as text.
    fn dir(&self, rel: &str) -> String {
        let d = self.0.join(rel);
        fs::create_dir_all(&d).unwrap();
        d.to_str().unwrap().to_string()
    }
}
impl Drop for Scratch {
    // Best effort: a leftover scratch folder must not hide the real test failure.
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn strings(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }
fn scope_of(folders: &[&str]) -> Scope {
    let mut s = Scope::default();
    s.set_folders(strings(folders));
    s
}
fn human() -> agent::Peer { agent::Peer { pid: std::process::id() as i32, ..Default::default() } }
/// An agent whose kernel working directory is this test process's own.
fn agent_peer() -> agent::Peer {
    agent::Peer { pid: std::process::id() as i32, caller: agent::Caller { agent: Some("synthetic".into()), ..Default::default() }, ..Default::default() }
}
fn here() -> String { canon_dir(&agent::proc_cwd(std::process::id() as i32).unwrap()) }
fn send(p: &Paths, st: &Ctx, peer: agent::Peer, req: Req) -> Result<Value> { handle_as(p, st, peer, req, 0, None, Ok) }
fn forbid_prompts() {
    helper::AUTH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|| panic!("no prompt may be shown"))));
    helper::ECDH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|_| panic!("no unwrap may run"))));
}
fn clear_hooks() {
    helper::AUTH_HOOK.with(|h| { h.borrow_mut().take(); });
    helper::ECDH_HOOK.with(|h| { h.borrow_mut().take(); });
}
fn lease_count(st: &Ctx) -> usize { st.lock().unwrap().leases.all().count() }
fn error_of(r: Result<Value>) -> String { format!("{:#}", r.unwrap_err()) }
fn grant_req(name: &str, scope: Scope) -> Req { Req::GrantLease { names: vec![name.into()], grantee: Grantee::Any, hours: 1.0, scope } }
/// A grant by the human, with one software unwrap.
fn grant(p: &Paths, st: &Ctx, name: &str, scope: Scope) -> Result<Value> {
    software_ecdh(Rc::new(Cell::new(0)));
    let r = send(p, st, human(), grant_req(name, scope));
    clear_hooks();
    r
}
fn held_scope(st: &Ctx) -> Scope { st.lock().unwrap().leases.all().next().unwrap().scope.clone() }
fn use_key(p: &Paths, st: &Ctx, name: &str) -> Value {
    handle_effect(p, st, agent_peer(), Req::Use { names: vec![name.into()], cmd: None }, 0).unwrap()
}

#[test]
fn scope_folders_makes_one_canonical_list() {
    let s = Scratch::new("canon");
    let (a, b, inner) = (s.dir("a"), s.dir("b"), s.dir("a/inner"));
    let out = |v: &[&str]| scope_folders(&strings(v));
    let err = |v: &[&str]| format!("{:#}", out(v).unwrap_err());
    // Duplicates go; the result is sorted and does not depend on the input order.
    assert_eq!(out(&[&b, &a, &a]).unwrap(), strings(&[&a, &b]));
    assert_eq!(out(&[&a, &b]).unwrap(), out(&[&b, &a, &b]).unwrap());
    // A folder inside another listed folder goes; the outer one stays.
    assert_eq!(out(&[&inner, &a]).unwrap(), strings(&[&a]));
    assert_eq!(out(&[&a, &inner, &b]).unwrap(), strings(&[&a, &b]));
    // A symlink to a listed folder is its target.
    let link = s.0.join("link");
    std::os::unix::fs::symlink(&a, &link).unwrap();
    let link = link.to_str().unwrap().to_string();
    assert_eq!(out(&[&link, &b]).unwrap(), strings(&[&a, &b]));
    assert_eq!(out(&[&link, &a]).unwrap(), strings(&[&a]));
    // A missing folder, and a file, are refused.
    let missing = s.0.join("missing").to_str().unwrap().to_string();
    assert!(err(&[&a, &missing]).contains("invalid scope directory"));
    fs::write(s.0.join("file"), "x").unwrap();
    assert!(err(&[&a, s.0.join("file").to_str().unwrap()]).contains("invalid scope directory"));
    // A sibling that only shares a name prefix is not nested.
    let (x_a, x_ab) = (s.dir("x/a"), s.dir("x/ab"));
    assert_eq!(out(&[&x_ab, &x_a]).unwrap(), strings(&[&x_a, &x_ab]));
    // Eight pass, nine are refused.
    let many: Vec<String> = (0..9).map(|i| s.dir(&format!("n/{i}"))).collect();
    assert_eq!(scope_folders(&many[..8]).unwrap().len(), MAX_SCOPE_FOLDERS);
    assert!(format!("{:#}", scope_folders(&many).unwrap_err()).contains("too many folders"));
    // A comma in a path is fine alone, and refused in a list (the prompt separates folders with commas).
    let comma = s.dir("c,omma");
    let e = err(&[&a, &comma]);
    assert!(e.contains("comma") && !e.contains("c,omma"), "{e}");
    assert_eq!(out(&[&comma]).unwrap(), strings(&[&comma]));
}

#[test]
fn label_lists_every_folder_and_one_folder_is_unchanged() {
    assert_eq!(scope_of(&["/a"]).label(), "in /a");
    assert_eq!(scope_of(&["/a", "/b"]).label(), "in 2 folders: /a, /b");
    assert_eq!(scope_of(&["/a", "/b", "/c"]).label(), "in 3 folders: /a, /b, /c");
    assert_eq!(scope_of(&[]).label(), "");
    let mut two = scope_of(&["/a", "/b"]);
    two.cmds = vec!["curl".into()];
    two.max_uses = Some(3);
    assert_eq!(two.label(), "in 2 folders: /a, /b, only curl, 3 uses");
    let mut one = scope_of(&["/a"]);
    one.cmds = vec!["curl".into()];
    one.max_uses = Some(3);
    assert_eq!(one.label(), "in /a, only curl, 3 uses");
    // The held shapes: none, one in `cwd`, several in `cwds`.
    assert_eq!((scope_of(&[]).cwd, scope_of(&[]).cwds), (None, vec![]));
    assert_eq!((scope_of(&["/a"]).cwd, scope_of(&["/a"]).cwds), (Some("/a".to_string()), vec![]));
    assert_eq!((scope_of(&["/a", "/b"]).cwd, scope_of(&["/a", "/b"]).cwds), (None, strings(&["/a", "/b"])));
    assert!(!scope_of(&["/a", "/b"]).is_empty());
    assert!(scope_of(&[]).is_empty());
}

#[test]
fn use_passes_under_any_listed_folder() {
    let (p, st) = grant_fixture("gf-use", &["proj/key".into()]);
    // The limits text of a grant is at most 120 characters, so two long temp paths do not fit: the folder that holds
    // the caller is the top folder of the test process's own working directory, and the others are short system folders.
    let here = here();
    let top = Path::new(&here).ancestors().find(|a| a.parent().is_some_and(|p| p.parent().is_none())).unwrap().to_str().unwrap().to_string();
    let (other, other2) = ("/usr/bin".to_string(), "/usr/sbin".to_string());
    assert!(!here.starts_with("/usr/"), "{here}");
    let here = top;
    let mut want = vec![here.clone(), other.clone()];
    want.sort();
    assert_eq!(scope_folders(&want).unwrap(), want, "the folders are not nested");
    // The caller is under one of the two folders.
    grant(&p, &st, "proj/key", scope_of(&[&here, &other])).unwrap();
    let held = held_scope(&st);
    assert_eq!((held.cwd.clone(), held.cwds.clone()), (None, want.clone()));
    assert!(use_key(&p, &st, "proj/key")["deks"]["proj/key"].is_string());
    // The other order holds the same scope.
    grant(&p, &st, "proj/key", scope_of(&[&other, &here])).unwrap();
    assert_eq!(held_scope(&st), held);
    assert_eq!(lease_count(&st), 1);
    // The caller is under neither folder.
    grant(&p, &st, "proj/key", scope_of(&[&other, &other2])).unwrap();
    let used = use_key(&p, &st, "proj/key");
    assert!(used["deks"]["proj/key"].is_null(), "{used}");
    let denied = used["denied"]["proj/key"].as_str().unwrap();
    assert!(denied.contains("only valid under one of") && denied.contains(&other) && denied.contains(&other2), "{denied}");
    // One folder keeps its own refusal text.
    grant(&p, &st, "proj/key", scope_of(&[&other])).unwrap();
    assert_eq!(use_key(&p, &st, "proj/key")["denied"]["proj/key"], format!("lease only valid under {other}").as_str());
    assert!(held_scope(&st).cwds.is_empty());
    fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_grant_with_a_missing_folder_or_a_text_that_does_not_fit_is_refused_before_any_prompt() {
    let (p, st) = grant_fixture("gf-refuse", &["proj/key".into()]);
    let s = Scratch::new("refuse");
    let here = here();
    forbid_prompts();
    let missing = s.0.join("missing").to_str().unwrap().to_string();
    let e = error_of(send(&p, &st, human(), grant_req("proj/key", scope_of(&[&here, &missing]))));
    assert!(e.contains("invalid scope directory"), "{e}");
    assert_eq!(lease_count(&st), 0);
    // Real folders with names so long that the limits text is longer than 120 characters.
    let long: Vec<String> = (0..3).map(|i| s.dir(&format!("{i}-{}", "d".repeat(40)))).collect();
    let long_refs: Vec<&str> = long.iter().map(String::as_str).collect();
    let held = scope_of(&long_refs);
    let count = held.label().chars().count();
    assert!(count > 120);
    let e = error_of(send(&p, &st, human(), grant_req("proj/key", held.clone())));
    assert!(e.contains("too long for one prompt") && e.contains("at most 120") && e.contains(&format!("the limits are {count} characters")), "{e}");
    assert_eq!(lease_count(&st), 0);
    // The same check in the portal path and in the helper itself.
    let e = prompt_scope_label("any agent", &held).unwrap_err().to_string();
    assert!(e.contains("at most 120"), "{e}");
    clear_hooks();
    // A label of exactly 120 characters fits; one more does not.
    let two = |n: usize| scope_of(&[&format!("/{}", "a".repeat(51)), &format!("/{}", "b".repeat(n))]);
    assert_eq!(two(51).label().chars().count(), 120);
    assert_eq!(prompt_scope_label("any agent", &two(51)).unwrap(), two(51).label());
    assert!(prompt_scope_label("any agent", &two(52)).unwrap_err().to_string().contains("the limits are 121 characters"));
    // A folder the prompt would change is refused as an invalid directory.
    let e = prompt_scope_label("any agent", &scope_of(&[&format!("/{}", "a".repeat(80)), "/b\nc"])).unwrap_err().to_string();
    assert!(e.contains("invalid scope directory"), "{e}");
    // One folder keeps the old text.
    let e = prompt_scope_label("any agent", &scope_of(&[&format!("/{}", "a".repeat(130))])).unwrap_err().to_string();
    assert_eq!(e, "lease scope too long for one prompt; grant fewer scripts or commands");
    fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn one_folder_keeps_the_wire_shape_and_the_view_shape() {
    let scope = Scope { cwd: Some("/tmp/x".into()), cmds: vec!["/usr/bin/true".into()], max_uses: Some(3), ..Default::default() };
    let req = Req::GrantLease { names: vec!["a/b".into()], grantee: Grantee::Any, hours: 1.0, scope: scope.clone() };
    assert_eq!(serde_json::to_string(&req).unwrap(), r#"{"op":"grant_lease","names":["a/b"],"grantee":{"type":"any"},"hours":1.0,"scope":{"cwd":"/tmp/x","cmds":["/usr/bin/true"],"max_uses":3}}"#);
    assert_eq!(serde_json::to_string(&scope).unwrap(), r#"{"cwd":"/tmp/x","cmds":["/usr/bin/true"],"max_uses":3}"#);
    // No folder: neither key, in both shapes.
    let none = Scope { max_uses: Some(1), ..Default::default() };
    assert_eq!(serde_json::to_string(&none).unwrap(), r#"{"max_uses":1}"#);
    assert_eq!(serde_json::to_string(&Req::GrantLease { names: vec![], grantee: Grantee::Any, hours: 1.0, scope: none }).unwrap(), r#"{"op":"grant_lease","names":[],"grantee":{"type":"any"},"hours":1.0,"scope":{"max_uses":1}}"#);
    assert_eq!(serde_json::to_string(&Scope::default()).unwrap(), "{}");
    // The view shape of several folders is `cwds`; the request shape is a `cwd` array.
    let two = scope_of(&["/a", "/b"]);
    assert_eq!(serde_json::to_string(&two).unwrap(), r#"{"cwds":["/a","/b"]}"#);
    let req = Req::GrantLease { names: vec![], grantee: Grantee::Any, hours: 1.0, scope: two };
    assert!(serde_json::to_string(&req).unwrap().ends_with(r#""scope":{"cwd":["/a","/b"]}}"#));
}

#[derive(Deserialize, Debug, Default)]
struct OldScope { #[serde(default)] cwd: Option<String>, #[serde(default)] cmds: Vec<CommandBinding>, #[serde(default)] max_uses: Option<u32> }
/// The request types of a daemon that knows one folder only. The fields are kept so the parse is as strict as the old one.
#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
enum OldReq {
    GrantLease { names: Vec<String>, grantee: Grantee, hours: f64, scope: OldScope },
    AccessRequest { names: Vec<String>, hours: f64, #[serde(default)] scope: OldScope },
    PortalGrantPreview { portal: String, #[serde(default)] accounts: Vec<String>, grantee: Grantee, hours: f64, #[serde(default)] scope: OldScope },
    PortalGrant { portal: String, #[serde(default)] accounts: Vec<String>, grantee: Grantee, hours: f64, #[serde(default)] scope: OldScope, expect: String },
}

#[test]
fn an_older_daemon_refuses_several_folders() {
    let requests = |scope: Scope| vec![
        ("grant_lease", Req::GrantLease { names: vec!["a/b".into()], grantee: Grantee::Any, hours: 1.0, scope: scope.clone() }),
        ("access_request", Req::AccessRequest { names: vec!["a/b".into()], hours: 1.0, scope: scope.clone() }),
        ("portal_grant_preview", Req::PortalGrantPreview { portal: "main".into(), accounts: vec![], grantee: Grantee::Any, hours: 1.0, scope: scope.clone() }),
        ("portal_grant", Req::PortalGrant { portal: "main".into(), accounts: vec![], grantee: Grantee::Any, hours: 1.0, scope, expect: "d".into() }),
    ];
    let old_cwd = |r: &OldReq| match r {
        OldReq::GrantLease { scope, .. } | OldReq::AccessRequest { scope, .. } | OldReq::PortalGrantPreview { scope, .. } | OldReq::PortalGrant { scope, .. } => scope.cwd.clone(),
    };
    // Several folders: the old parse fails, so nothing is granted; the new shape carries both folders in `cwd`.
    for (op, req) in requests(scope_of(&["/a", "/b"])) {
        let line = super::encode_request(&req, None).unwrap();
        let old = serde_json::from_slice::<OldReq>(&line);
        assert!(old.is_err(), "{op}: an older daemon parsed {old:?}");
        let sent: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(sent["scope"]["cwd"], json!(["/a", "/b"]), "{op}");
        assert!(sent["scope"].get("cwds").is_none(), "{op}");
    }
    // One folder: the older daemon reads it as before.
    for (op, req) in requests(scope_of(&["/a"])) {
        let line = super::encode_request(&req, None).unwrap();
        let old = serde_json::from_slice::<OldReq>(&line).unwrap_or_else(|e| panic!("{op}: {e}"));
        assert_eq!(old_cwd(&old), Some("/a".to_string()), "{op}");
    }
    // The trap this avoids: the view shape parses into the old scope with NO folder. A request must never use it.
    let trap: OldScope = serde_json::from_str(r#"{"cwds":["/a","/b"]}"#).unwrap();
    assert_eq!((trap.cwd, trap.cmds.len(), trap.max_uses), (None, 0, None));
}

#[test]
fn a_newer_daemon_reads_an_older_client_and_both_folder_shapes() {
    let parse = |scope: &str| serde_json::from_str::<Scope>(scope);
    let request = |scope: &str| match serde_json::from_str::<Req>(&format!(r#"{{"op":"grant_lease","names":["a/b"],"grantee":{{"type":"any"}},"hours":1.0,"scope":{scope}}}"#)).unwrap() {
        Req::GrantLease { scope, .. } => scope,
        other => panic!("{other:?}"),
    };
    // The literal line an older client sends.
    let old = request(r#"{"cwd":"/tmp/x"}"#);
    assert_eq!((old.cwd.as_deref(), old.cwds.is_empty()), (Some("/tmp/x"), true));
    // Several folders as a `cwd` array (request shape) and as `cwds` (view shape).
    for text in [r#"{"cwd":["/a","/b"]}"#, r#"{"cwds":["/a","/b"]}"#] {
        let s = parse(text).unwrap();
        assert_eq!((s.cwd.clone(), s.cwds.clone()), (None, strings(&["/a", "/b"])), "{text}");
    }
    let s = request(r#"{"cwd":["/a","/b"]}"#);
    assert_eq!((s.cwd, s.cwds), (None, strings(&["/a", "/b"])));
    assert_eq!(parse(r#"{"cwd":["/a"]}"#).unwrap().cwds, strings(&["/a"]));
    assert_eq!(parse(r#"{"cwd":null}"#).unwrap(), Scope::default());
    assert_eq!(parse(r#"{"unknown":1}"#).unwrap(), Scope::default());
    // Both keys, or an empty list, are refused.
    for text in [r#"{"cwd":"/a","cwds":["/b"]}"#, r#"{"cwd":["/a"],"cwds":["/b"]}"#, r#"{"cwd":[]}"#] {
        assert!(parse(text).is_err(), "{text}");
    }
    // A request survives encode and parse.
    let two = scope_of(&["/a", "/b"]);
    let line = super::encode_request(&Req::GrantLease { names: vec!["a/b".into()], grantee: Grantee::Any, hours: 1.0, scope: two.clone() }, None).unwrap();
    match serde_json::from_slice::<Req>(&line).unwrap() {
        Req::GrantLease { scope, .. } => assert_eq!(scope, two),
        other => panic!("{other:?}"),
    }
    // A lease view: one folder is `cwd`, several are `cwds`.
    let view = |scope: Scope| serde_json::to_value(LeaseView { info: grantee_lease("a/b", Grantee::Any, 60, scope.clone()).info, scope, uses: 0, yolo: false }).unwrap();
    let v = view(two.clone());
    assert_eq!(v["scope"]["cwds"], json!(["/a", "/b"]));
    assert!(v["scope"].get("cwd").is_none());
    let back: LeaseView = serde_json::from_value(v).unwrap();
    assert_eq!(back.scope, two);
    let v = view(scope_of(&["/a"]));
    assert_eq!(v["scope"]["cwd"], "/a");
    assert!(v["scope"].get("cwds").is_none());
}

#[test]
fn launch_and_explain_rule() {
    assert!(Scope::default().allows_dir("/anywhere"));
    let s = scope_of(&["/x/a", "/x/b"]);
    for (dir, ok) in [("/x/a", true), ("/x/a/deep", true), ("/x/b", true), ("/x/b/c/d", true), ("/x/c", false), ("/x/ab", false), ("/x", false), ("/y/x/a", false)] {
        assert_eq!(s.allows_dir(dir), ok, "{dir}");
    }
    let one = scope_of(&["/x/a"]);
    assert!(one.allows_dir("/x/a") && one.allows_dir("/x/a/b") && !one.allows_dir("/x/ab"));
}
