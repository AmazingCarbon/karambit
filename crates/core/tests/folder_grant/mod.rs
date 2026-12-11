//! Folder-wide temporary access: the daemon lists the secrets under one folder; the request cannot carry names.
use super::*;
use super::lease_proof_tests::{grant_fixture, grantee_lease, software_ecdh};
use crate::{audit, crypto, fence, helper, Karambit};
use std::{cell::Cell, rc::Rc};

const BIO: store::Tier = store::Tier::Bio;
const OPEN: store::Tier = store::Tier::Open;

fn human() -> agent::Peer { agent::Peer { pid: std::process::id() as i32, ..Default::default() } }
fn agent_peer() -> agent::Peer {
    agent::Peer { pid: std::process::id() as i32, caller: agent::Caller { agent: Some("synthetic".into()), ..Default::default() }, ..Default::default() }
}
fn send(p: &Paths, st: &Ctx, peer: agent::Peer, req: Req) -> Result<Value> { handle_as(p, st, peer, req, 0, None, Ok) }
fn forbid_prompts() {
    helper::AUTH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|| panic!("no prompt may be shown"))));
    helper::ECDH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|_| panic!("no unwrap may run"))));
}
fn clear_hooks() {
    helper::AUTH_HOOK.with(|h| { h.borrow_mut().take(); });
    helper::ECDH_HOOK.with(|h| { h.borrow_mut().take(); });
}
fn count_auth() -> Rc<Cell<usize>> {
    let n = Rc::new(Cell::new(0));
    let c = n.clone();
    helper::AUTH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(move || { c.set(c.get() + 1); Ok(()) })));
    n
}
/// The software-key unwrap of `software_ecdh`, for a hook that also does something else.
fn unwrap_all(reqs: &[(store::KeyId, &str)]) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let sk = p256::SecretKey::from_slice(&[7; 32]).unwrap();
    reqs.iter().map(|(_, eph)| {
        let pk = p256::PublicKey::from_sec1_bytes(&B64.decode(eph)?)?;
        Ok(Zeroizing::new(p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine()).raw_secret_bytes().to_vec()))
    }).collect()
}
fn events(p: &Paths, action: &str) -> Vec<Value> {
    audit::read(p, usize::MAX).unwrap().into_iter().filter(|e| e["action"] == action).collect()
}
fn lease_count(st: &Ctx) -> usize { st.lock().unwrap().leases.all().count() }
fn names(n: &[&str]) -> Vec<String> { n.iter().map(|s| s.to_string()).collect() }
fn error_of(r: Result<Value>) -> String { format!("{:#}", r.unwrap_err()) }

/// A vault file for `name` (replaces it) and nothing else.
fn add_file(p: &Paths, name: &str, tier: store::Tier, agent_allowed: bool, public: bool) {
    let v = Karambit { paths: p.clone(), cfg: store::load_config(p).unwrap(), caller: Default::default(), run_cmd: None };
    let f = v.build_file(name, tier, agent_allowed, public, &crypto::new_dek(), b"synthetic folder grant", &v.pubkeys_local().unwrap(), None).unwrap();
    store::save_secret(p, &f).unwrap();
}

type Secret<'a> = (&'a str, store::Tier, bool, bool);

/// A vault with software keys and these secrets (created in this order).
fn setup(label: &str, secrets: &[Secret]) -> (Paths, Ctx) {
    let (p, st) = grant_fixture(label, &[]);
    for (name, tier, agent_allowed, public) in secrets { add_file(&p, name, *tier, *agent_allowed, *public); }
    (p, st)
}
/// Folder `proj` (three covered secrets, one nested, one public) and neighbours that are NOT in it:
/// a sibling folder, a top-level name that starts with the same letters, another letter case, other folders,
/// and real vault files under `aws/` and `sources/`. The other letter case is made last: on a case-insensitive
/// disk it lands in the folder that already exists.
fn standard(label: &str) -> (Paths, Ctx) {
    setup(label, &[
        ("proj/touch", BIO, false, false), ("proj/agents", OPEN, true, false), ("proj/sub/key", BIO, true, false), ("proj/pub", OPEN, true, true),
        ("proj2/x", BIO, false, false), ("projx", BIO, false, false), ("other/key", BIO, false, false),
        ("aws/realprofile", BIO, false, false), ("sources/s/cred", BIO, false, false), ("Proj/case", BIO, false, false),
    ])
}
const PROJ: [&str; 3] = ["proj/agents", "proj/sub/key", "proj/touch"];

fn preview_req(prefix: &str, to: &Grantee, hours: f64, scope: &Scope) -> Req { Req::FolderGrantPreview { prefix: prefix.into(), grantee: to.clone(), hours, scope: scope.clone() } }
fn grant_req(prefix: &str, to: &Grantee, hours: f64, scope: &Scope, expect: &str) -> Req { Req::FolderGrant { prefix: prefix.into(), grantee: to.clone(), hours, scope: scope.clone(), expect: expect.into() } }
fn view(v: Value) -> FolderGrantView { serde_json::from_value(v).unwrap() }
fn preview(p: &Paths, st: &Ctx, prefix: &str, to: &Grantee, hours: f64, scope: &Scope) -> FolderGrantView {
    view(send(p, st, human(), preview_req(prefix, to, hours, scope)).unwrap())
}
/// A preview, then the grant it binds to, with one software unwrap batch.
fn grant_after_preview(p: &Paths, st: &Ctx, prefix: &str, to: &Grantee, hours: f64, scope: &Scope) -> (Result<Value>, Rc<Cell<usize>>) {
    let digest = preview(p, st, prefix, to, hours, scope).digest;
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(p, st, human(), grant_req(prefix, to, hours, scope, &digest));
    clear_hooks();
    (r, calls)
}
fn limits(folders: &[&str]) -> Scope {
    let mut s = Scope { cmds: vec!["/usr/bin/true".into()], max_uses: Some(3), ..Scope::default() };
    s.set_folders(folders.iter().map(|f| f.to_string()).collect());
    s
}

#[test]
fn human_grants_a_folder_with_one_prompt() {
    let (p, st) = standard("fg-grant");
    forbid_prompts();
    let to = Grantee::Kind("pi".into());
    let scope = limits(&["/usr/bin"]);
    let v = preview(&p, &st, "proj", &to, 2.0, &scope);
    let rows: Vec<_> = v.secrets.iter().map(|r| (r.name.as_str(), r.tier, r.agent_allowed)).collect();
    assert_eq!(rows, [("proj/agents", OPEN, true), ("proj/sub/key", BIO, true), ("proj/touch", BIO, false)]);
    assert_eq!((v.prefix.as_str(), v.skipped_public.clone(), v.grantee_label.as_str(), v.hours), ("proj", names(&["proj/pub"]), "pi agents", 2.0));
    assert_eq!((v.prompt.as_str(), v.names_in_prompt), ("3 secrets: proj/agents, proj/sub/key, proj/touch", true));
    assert!(v.expires > now() + 7000 && v.expires <= now() + 7200 && v.digest.len() == 64);
    assert_eq!(v.scope.max_uses, Some(3));
    assert!(matches!(v.scope.cmds[0], CommandBinding::Pinned { .. }), "the preview shows the limits as they are held");
    // A trailing slash is the same folder.
    assert_eq!(preview(&p, &st, "proj/", &to, 2.0, &scope).digest, v.digest);
    // A folder nobody lists is nothing: the neighbours are not in it.
    let e = error_of(send(&p, &st, human(), preview_req("a", &to, 2.0, &scope)));
    assert!(e.contains("no secrets in folder a"), "{e}");
    clear_hooks();

    let auth = count_auth();
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), grant_req("proj", &to, 2.0, &scope, &v.digest)).unwrap();
    assert_eq!((calls.get(), auth.get()), (1, 0), "one unwrap batch, and no extra prompt when a Touch ID secret is in it");
    assert_eq!(r["prefix"], "proj");
    assert_eq!(r["skipped_public"], json!(["proj/pub"]));
    let leases: Vec<LeaseView> = serde_json::from_value(r["leases"].clone()).unwrap();
    assert_eq!(leases.iter().map(|l| l.info.name.as_str()).collect::<Vec<_>>(), PROJ);
    {
        let g = st.lock().unwrap();
        assert_eq!(g.leases.all().count(), 3);
        for name in PROJ {
            let held = g.leases.for_secret(name).collect::<Vec<_>>();
            assert_eq!(held.len(), 1, "{name}");
            assert_eq!(held[0].info.to, to);
            assert_eq!((held[0].scope.max_uses, held[0].scope.cwd.is_some(), held[0].scope.cmds.len()), (Some(3), true, 1), "{name}");
            assert!(held[0].info.by.starts_with("peer pid:"));
        }
        for name in ["proj/pub", "proj2/x", "projx", "other/key", "Proj/case", "aws/realprofile", "sources/s/cred"] {
            assert_eq!(g.leases.for_secret(name).count(), 0, "{name} is not covered");
        }
    }
    let granted = events(&p, "folder-grant");
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0]["secrets"], json!(PROJ));
    assert_eq!((&granted[0]["detail"]["prefix"], &granted[0]["detail"]["skipped_public"], &granted[0]["detail"]["hours"]), (&json!("proj"), &json!(["proj/pub"]), &json!(2.0)));
    assert_eq!(granted[0]["detail"]["expires"], json!(leases[0].info.expires));
    assert_eq!(granted[0]["ok"], json!(true));
    assert_eq!(events(&p, "daemon-grant").len(), 2, "intent and outcome of the dispatch row");
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn preview_changes_nothing_and_shows_no_prompt() {
    let (p, st) = standard("fg-preview");
    forbid_prompts();
    let before = (st.lock().unwrap().lease_revision, store::list_secrets(&p).unwrap(), std::fs::read(p.config()).unwrap());
    let one = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    let two = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(one.digest, two.digest, "the digest holds no time value");
    assert_eq!(lease_count(&st), 0);
    assert_eq!((st.lock().unwrap().lease_revision, store::list_secrets(&p).unwrap(), std::fs::read(p.config()).unwrap()), before);
    assert!(events(&p, "folder-grant").is_empty());
    assert_eq!(events(&p, "daemon-folder-grant-preview").len(), 4, "intent and outcome, twice");
    // Another folder, level, grantee, length or limit is another digest.
    let other = [("proj2", Grantee::Any, 1.0, Scope::default()), ("proj", Grantee::Kind("pi".into()), 1.0, Scope::default()), ("proj", Grantee::Any, 2.0, Scope::default()), ("proj", Grantee::Any, 1.0, Scope { max_uses: Some(1), ..Scope::default() })];
    for (prefix, to, hours, scope) in other { assert_ne!(preview(&p, &st, prefix, &to, hours, &scope).digest, one.digest, "{prefix} {to:?} {hours}"); }
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_long_list_is_summarised_from_the_daemons_own_listing() {
    let many: Vec<String> = (0..14).map(|i| format!("proj/production-secret-{i:02}")).collect();
    let secrets: Vec<Secret> = many.iter().map(|n| (n.as_str(), BIO, false, false)).collect();
    let (p, st) = setup("fg-summary", &secrets);
    forbid_prompts();
    let v = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.names_in_prompt), ("14 secrets in folder proj", false));
    assert_eq!(v.secrets.iter().map(|s| s.name.clone()).collect::<Vec<_>>(), many, "the view still lists every name");
    assert!(crate::platform::helper::prompt_param(&v.prompt) == v.prompt);
    clear_hooks();
    let (r, calls) = grant_after_preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(r.unwrap()["leases"].as_array().unwrap().len(), 14);
    assert_eq!(calls.get(), 1, "one unwrap batch for all of them");
    assert_eq!(lease_count(&st), 14);
    std::fs::remove_dir_all(&p.root).unwrap();

    // A short list is shown by name, as a plain grant shows it.
    let (p, st) = setup("fg-summary-short", &[("proj/a", BIO, false, false), ("proj/b", BIO, false, false)]);
    forbid_prompts();
    let v = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.names_in_prompt), ("2 secrets: proj/a, proj/b", true));
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();

    // One secret whose name alone does not fit: the singular summary.
    let long = format!("proj/{}", "n".repeat(110));
    let (p, st) = setup("fg-summary-one", &[(long.as_str(), BIO, false, false)]);
    forbid_prompts();
    let v = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.names_in_prompt, v.secrets.len()), ("1 secret in folder proj", false, 1));
    clear_hooks();
    let (r, calls) = grant_after_preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((r.unwrap()["leases"].as_array().unwrap().len(), calls.get()), (1, 1));
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn the_request_cannot_carry_names() {
    let (p, st) = standard("fg-names");
    let digest = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default()).digest;
    let req: Req = serde_json::from_value(json!({"op": "folder_grant", "prefix": "proj", "names": ["other/key"], "grantee": serde_json::to_value(Grantee::Any).unwrap(), "hours": 1.0, "expect": digest})).unwrap();
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), req).unwrap();
    clear_hooks();
    assert_eq!(calls.get(), 1);
    let leases: Vec<LeaseView> = serde_json::from_value(r["leases"].clone()).unwrap();
    assert_eq!(leases.iter().map(|l| l.info.name.as_str()).collect::<Vec<_>>(), PROJ);
    assert_eq!(st.lock().unwrap().leases.for_secret("other/key").count(), 0, "the list comes only from the daemon");
    assert_eq!(lease_count(&st), 3);
    // The typed request has no field for names, and `expect` is required.
    let to = serde_json::to_value(Grantee::Any).unwrap();
    let back = serde_json::to_value(grant_req("proj", &Grantee::Any, 1.0, &Scope::default(), "abc")).unwrap();
    assert_eq!((back["op"].as_str(), back.get("names")), (Some("folder_grant"), None));
    assert!(serde_json::from_value::<Req>(json!({"op": "folder_grant", "prefix": "proj", "grantee": to, "hours": 1.0})).is_err());
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn aws_sources_and_bad_folders_are_refused_before_any_prompt() {
    let (p, st) = standard("fg-refuse");
    add_file(&p, "pubonly/a", OPEN, true, true);
    add_file(&p, "pubonly/b", OPEN, true, true);
    forbid_prompts();
    let both = |prefix: &str, to: &Grantee, hours: f64, scope: &Scope| [preview_req(prefix, to, hours, scope), grant_req(prefix, to, hours, scope, "x")];
    let check = |prefix: &str, want: &str| {
        for req in both(prefix, &Grantee::Any, 1.0, &Scope::default()) {
            let e = error_of(send(&p, &st, human(), req));
            assert!(e.contains(want), "{prefix:?}: {e}");
        }
    };
    // `aws/` has its own grant; the real files under `aws/` and `sources/` are never listed.
    check("aws", "not available for AWS or sources");
    check("aws/", "not available for AWS or sources");
    check("aws/realprofile", "not available for AWS or sources");
    check("sources", "reserved for source management");
    check("sources/s", "reserved for source management");
    check("sources/s/cred", "reserved for source management");
    for bad in ["", "/", "proj/../other", "../proj", "proj//x", "*", "proj/*", ".hidden", "proj/.x", "pro j", "a\nb"] { check(bad, "invalid secret name"); }
    check("nothing", "no secrets in folder nothing");
    check("a", "no secrets in folder a");
    check("pro", "no secrets in folder pro");
    check("pubonly", "nothing to lease: every secret in folder pubonly is public");
    assert_eq!(lease_count(&st), 0);
    let cases = [
        (Grantee::Any, 0.0, Scope::default(), "invalid lease hours"),
        (Grantee::Any, 169.0, Scope::default(), "invalid lease hours"),
        (Grantee::Any, f64::NAN, Scope::default(), "invalid lease hours"),
        (Grantee::Human, 1.0, Scope::default(), "human caches require HumanUnlock"),
        (Grantee::Kind("bad kind".into()), 1.0, Scope::default(), "invalid agent kind"),
        (Grantee::Any, 1.0, Scope { cmds: vec!["/bin/sh".into()], ..Scope::default() }, "not permitted"),
        (Grantee::Any, 1.0, Scope { max_uses: Some(0), ..Scope::default() }, "invalid lease scope"),
        (Grantee::Any, 1.0, Scope { cwd: Some(p.root.join("missing").to_string_lossy().into_owned()), ..Scope::default() }, "invalid scope directory"),
        (Grantee::Kind("k".repeat(130)), 1.0, Scope::default(), "lease scope too long for one prompt"),
    ];
    for (to, hours, scope, want) in cases {
        for req in both("proj", &to, hours, &scope) {
            let e = error_of(send(&p, &st, human(), req));
            assert!(e.contains(want), "{to:?} {hours}: {e}");
        }
    }
    assert_eq!(lease_count(&st), 0);
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_stale_list_is_refused_before_the_prompt() {
    let (p, st) = setup("fg-stale", &[("proj/a", BIO, false, false), ("proj/b", BIO, true, false), ("proj/c", OPEN, true, false)]);
    let any = Grantee::Any;
    let stale = |digest: &str, to: &Grantee, hours: f64, scope: &Scope| {
        forbid_prompts();
        let e = error_of(send(&p, &st, human(), grant_req("proj", to, hours, scope, digest)));
        assert!(e.contains("changed since the list was shown") && e.contains("nothing was given"), "{e}");
        assert_eq!(lease_count(&st), 0);
        clear_hooks();
    };
    let fresh = || { forbid_prompts(); let d = preview(&p, &st, "proj", &any, 1.0, &Scope::default()).digest; clear_hooks(); d };
    let digest = fresh();
    // No digest, or another one.
    stale("", &any, 1.0, &Scope::default());
    stale(&"0".repeat(64), &any, 1.0, &Scope::default());
    // Another length, grantee or limit than the one the human read.
    stale(&digest, &any, 2.0, &Scope::default());
    stale(&digest, &Grantee::Kind("pi".into()), 1.0, &Scope::default());
    stale(&digest, &any, 1.0, &Scope { max_uses: Some(1), ..Scope::default() });
    // (g) Another folder, or two folders, than the one the human read.
    forbid_prompts();
    let one = preview(&p, &st, "proj", &any, 1.0, &limits(&["/usr/bin"])).digest;
    clear_hooks();
    stale(&one, &any, 1.0, &limits(&["/usr/lib"]));
    stale(&one, &any, 1.0, &limits(&["/usr/bin", "/usr/lib"]));
    stale(&one, &any, 1.0, &limits(&[]));
    // (a) A secret was added after the preview.
    add_file(&p, "proj/d", BIO, false, false);
    stale(&digest, &any, 1.0, &Scope::default());
    // (b) A secret was removed after the preview.
    let digest = fresh();
    store::remove_secret(&p, "proj/a").unwrap();
    stale(&digest, &any, 1.0, &Scope::default());
    // (c) A secret got another level (a new file for the same name).
    let digest = fresh();
    add_file(&p, "proj/b", OPEN, false, false);
    stale(&digest, &any, 1.0, &Scope::default());
    // (d) A secret was made public.
    let digest = fresh();
    add_file(&p, "proj/c", OPEN, true, true);
    stale(&digest, &any, 1.0, &Scope::default());
    // A secret that was replaced with the same level (new wrap).
    let digest = fresh();
    add_file(&p, "proj/d", BIO, false, false);
    stale(&digest, &any, 1.0, &Scope::default());
    // The digest of the new list does work.
    let (r, calls) = grant_after_preview(&p, &st, "proj", &any, 1.0, &Scope::default());
    assert_eq!((r.unwrap()["leases"].as_array().unwrap().len(), calls.get()), (2, 1));
    std::fs::remove_dir_all(&p.root).unwrap();
}

/// The vault changes while the Touch ID prompt is open: no lease may be stored.
fn changed_during_prompt(label: &str, want: &str, change: impl FnOnce(&Paths) + 'static) {
    let (p, st) = standard(label);
    let digest = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default()).digest;
    let (hook_paths, change) = (p.clone(), Cell::new(Some(change)));
    helper::ECDH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(move |reqs| {
        // The unwrap itself succeeds; the vault changes while the prompt is open.
        let shared = unwrap_all(reqs);
        if let Some(change) = change.take() { change(&hook_paths); }
        shared
    })));
    let e = error_of(send(&p, &st, human(), grant_req("proj", &Grantee::Any, 1.0, &Scope::default(), &digest)));
    clear_hooks();
    assert!(e.contains(want), "{label}: {e}");
    assert_eq!(lease_count(&st), 0, "{label}");
    assert!(events(&p, "folder-grant").is_empty(), "{label}: no audit event for a refused grant");
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_change_during_the_prompt_gives_no_lease() {
    // A secret that is not in the list appears or goes: the folder check. One of the list changes or goes: the engine's own snapshot check.
    changed_during_prompt("fg-during-add", "folder changed during approval", |p| add_file(p, "proj/new", BIO, false, false));
    changed_during_prompt("fg-during-add-public", "folder changed during approval", |p| add_file(p, "proj/newpub", OPEN, true, true));
    changed_during_prompt("fg-during-delete-public", "folder changed during approval", |p| store::remove_secret(p, "proj/pub").unwrap());
    changed_during_prompt("fg-during-delete", "no such secret", |p| store::remove_secret(p, "proj/agents").unwrap());
    changed_during_prompt("fg-during-public", "secret changed during approval", |p| add_file(p, "proj/touch", OPEN, true, true));
    changed_during_prompt("fg-during-relevel", "secret changed during approval", |p| add_file(p, "proj/touch", OPEN, true, false));
    // A public secret that becomes covered: the folder check (the file of the list did not change).
    changed_during_prompt("fg-during-unpublic", "folder changed during approval", |p| add_file(p, "proj/pub", OPEN, true, false));
}

#[test]
fn agent_and_remote_callers_are_refused_with_no_effect() {
    let (p, st) = standard("fg-fence");
    forbid_prompts();
    let remote = agent::Peer { pid: std::process::id() as i32, caller: agent::Caller { remote: true, ..Default::default() }, ..Default::default() };
    let digest = preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default()).digest;
    for peer in [agent_peer(), remote] {
        for req in [preview_req("proj", &Grantee::Any, 1.0, &Scope::default()), grant_req("proj", &Grantee::Any, 1.0, &Scope::default(), &digest)] {
            let e = error_of(send(&p, &st, peer.clone(), req));
            assert!(e.contains("human-only") || e.contains("SSH"), "{e}");
            for name in PROJ.iter().chain(&["proj/pub"]) { assert!(!e.contains(name), "the refusal lists a secret: {e}"); }
        }
    }
    assert_eq!(lease_count(&st), 0);
    assert!(events(&p, "folder-grant").is_empty());
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_ninth_grantee_refuses_the_whole_grant() {
    let (p, st) = standard("fg-cap");
    for i in 0..crate::lease::MAX_PER_SECRET {
        st.lock().unwrap().leases.put(grantee_lease("proj/agents", Grantee::Kind(format!("agent{i}")), 600, Scope::default())).unwrap();
    }
    let before = lease_count(&st);
    forbid_prompts();
    for req in [preview_req("proj", &Grantee::Any, 1.0, &Scope::default()), grant_req("proj", &Grantee::Any, 1.0, &Scope::default(), "x")] {
        let e = error_of(send(&p, &st, human(), req));
        assert!(e.contains("nothing was given for folder proj") && e.contains("proj/agents: already has 8 temporary accesses; end one first"), "{e}");
        assert!(!e.contains("proj/touch") && !e.contains("proj/sub/key"), "only the failing secret is named: {e}");
    }
    assert_eq!(lease_count(&st), before, "no other secret got a lease");
    clear_hooks();
    // A grantee that already holds a lease is replaced, so it fits.
    {
        let mut g = st.lock().unwrap();
        g.leases.remove_for("proj/agents", &Grantee::Kind("agent0".into())).unwrap();
        g.leases.put(grantee_lease("proj/agents", Grantee::Any, 60, Scope::default())).unwrap();
    }
    let (r, calls) = grant_after_preview(&p, &st, "proj", &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((r.unwrap()["leases"].as_array().unwrap().len(), calls.get()), (3, 1));
    std::fs::remove_dir_all(&p.root).unwrap();
}

/// The request types of a daemon that knows no folder grant. The fields are kept so the parse is as strict as the old one.
#[allow(dead_code)]
#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
enum OldReq {
    GrantLease { names: Vec<String>, grantee: Grantee, hours: f64 },
    Ping,
}

#[test]
fn folder_wire_shape_and_older_daemon() {
    let parse = |v: Value| serde_json::from_value::<Req>(v).unwrap();
    let to = serde_json::to_value(Grantee::Any).unwrap();
    let preview = parse(json!({"op": "folder_grant_preview", "prefix": "proj", "grantee": to, "hours": 1.5}));
    assert!(matches!(&preview, Req::FolderGrantPreview { prefix, hours, scope, .. } if prefix == "proj" && *hours == 1.5 && scope.is_empty()), "scope is optional");
    let grant = parse(json!({"op": "folder_grant", "prefix": "proj", "grantee": to, "hours": 1.5, "expect": "abc"}));
    assert!(matches!(&grant, Req::FolderGrant { prefix, expect, scope, .. } if prefix == "proj" && expect == "abc" && scope.is_empty()));
    let scoped = parse(json!({"op": "folder_grant", "prefix": "proj", "grantee": to, "hours": 1.5, "scope": {"max_uses": 2}, "expect": "abc"}));
    assert!(matches!(&scoped, Req::FolderGrant { scope, .. } if scope.max_uses == Some(2)));
    for req in [&preview, &grant, &scoped] { assert_eq!(fence::request_verb(req), Some(fence::Verb::LeaseGrant), "{req:?}"); }

    // An older daemon has no such variant: the line does not parse, so nothing is granted.
    let two = limits(&["/usr/bin", "/usr/lib"]);
    let requests = [preview_req("proj", &Grantee::Any, 1.0, &two), grant_req("proj", &Grantee::Any, 1.0, &two, "abc"), preview_req("proj", &Grantee::Any, 1.0, &Scope::default()), grant_req("proj", &Grantee::Any, 1.0, &Scope::default(), "abc")];
    for req in &requests {
        let line = super::encode_request(req, None).unwrap();
        let old = serde_json::from_slice::<OldReq>(&line);
        assert!(old.as_ref().is_err_and(|e| e.to_string().contains("unknown variant")), "{old:?}");
    }
    // Several folders are sent as a `cwd` array, and come back as the same scope.
    for req in &requests[..2] {
        let line = super::encode_request(req, None).unwrap();
        let sent: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(sent["scope"]["cwd"], json!(["/usr/bin", "/usr/lib"]));
        assert!(sent["scope"].get("cwds").is_none());
        match serde_json::from_slice::<Req>(&line).unwrap() {
            Req::FolderGrantPreview { scope, .. } | Req::FolderGrant { scope, .. } => assert_eq!(scope, two),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn several_limit_folders_work_with_a_folder_grant() {
    let (p, st) = standard("fg-folders");
    forbid_prompts();
    let both = limits(&["/usr/bin", "/usr/lib"]);
    let v = preview(&p, &st, "proj", &Grantee::Any, 1.0, &both);
    assert_eq!((v.scope.cwd.clone(), v.scope.cwds.clone()), (None, names(&["/usr/bin", "/usr/lib"])));
    assert!(v.scope_label.starts_with("in 2 folders: "), "{}", v.scope_label);
    clear_hooks();
    let (r, calls) = grant_after_preview(&p, &st, "proj", &Grantee::Any, 1.0, &both);
    let leases: Vec<LeaseView> = serde_json::from_value(r.unwrap()["leases"].clone()).unwrap();
    assert_eq!((leases.len(), calls.get()), (3, 1));
    for l in &leases { assert_eq!(l.scope.cwds, names(&["/usr/bin", "/usr/lib"])); }
    {
        let g = st.lock().unwrap();
        assert_eq!(g.leases.all().count(), 3);
        for h in g.leases.all() { assert_eq!((h.scope.cwd.clone(), h.scope.cwds.clone()), (None, names(&["/usr/bin", "/usr/lib"])), "{}", h.info.name); }
    }
    std::fs::remove_dir_all(&p.root).unwrap();
}
