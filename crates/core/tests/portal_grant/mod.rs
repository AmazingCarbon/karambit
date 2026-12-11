//! Portal-wide temporary access: the daemon resolves the profile list; the request cannot carry names.
use super::*;
use super::lease_proof_tests::{grant_fixture, grantee_lease, software_ecdh};
use crate::{audit, crypto, fence, helper, sso, Karambit};
use std::{cell::Cell, rc::Rc};

const PORTAL: &str = "main";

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

/// A vault file for `name` (replaces it) and nothing else.
fn add_file(p: &Paths, name: &str, tier: store::Tier, agent_allowed: bool, public: bool) {
    let v = Karambit { paths: p.clone(), cfg: store::load_config(p).unwrap(), caller: Default::default(), run_cmd: None };
    let f = v.build_file(name, tier, agent_allowed, public, &crypto::new_dek(), b"synthetic portal grant", &v.pubkeys_local().unwrap(), None).unwrap();
    store::save_secret(p, &f).unwrap();
}
fn reg(name: &str, n: usize, tier: store::Tier, agent_allowed: bool) -> sso::SsoReg {
    let s = super::tests::session("portal-grant", 3600, None);
    sso::SsoReg {
        name: name.into(),
        profile: sso::SsoProfile { portal: PORTAL.into(), start_url: s.start_url.clone(), sso_region: s.region.clone(), account_id: format!("{:012}", 100_000_000_000u64 + n as u64), role_name: format!("Role{n}"), region: None },
        tier, agent_allowed,
        dek_sha256: (tier == store::Tier::Bio).then(|| "ab".repeat(32)),
    }
}
/// File and registration, as a sign-in or an import leaves them.
fn add_profile(p: &Paths, st: &Ctx, name: &str, n: usize, tier: store::Tier, agent_allowed: bool, public: bool) {
    add_file(p, name, tier, agent_allowed, public);
    let mut g = st.lock().unwrap();
    g.invalidate_registration(name);
    g.sso_profiles.insert(name.into(), reg(name, n, tier, agent_allowed));
}

type Profile<'a> = (&'a str, store::Tier, bool, bool);
const BIO: store::Tier = store::Tier::Bio;
const OPEN: store::Tier = store::Tier::Open;

/// A vault with software keys, portal `main` in the config, a signed-in session, and these profiles.
fn setup(label: &str, profiles: &[Profile]) -> (Paths, Ctx) {
    let (p, st) = grant_fixture(label, &[]);
    let session = super::tests::session("portal-grant", 3600, None);
    let mut cfg = store::load_config(&p).unwrap();
    cfg.sso_portals.insert(PORTAL.into(), store::SsoPortal { start_url: session.start_url.clone(), region: session.region.clone(), limit_minutes: None, accounts: Default::default() });
    store::save_config(&p, &cfg).unwrap();
    st.lock().unwrap().sso.insert(PORTAL.into(), session);
    for (i, (name, tier, agent_allowed, public)) in profiles.iter().enumerate() { add_profile(&p, &st, name, i + 1, *tier, *agent_allowed, *public); }
    (p, st)
}
fn standard(label: &str) -> (Paths, Ctx) {
    setup(label, &[("aws/a", BIO, false, false), ("aws/b", BIO, true, false), ("aws/c", OPEN, true, false), ("aws/pub", OPEN, true, true)])
}

fn preview_req_in(portal: &str, accounts: &[String], to: &Grantee, hours: f64, scope: &Scope) -> Req { Req::PortalGrantPreview { portal: portal.into(), accounts: accounts.to_vec(), grantee: to.clone(), hours, scope: scope.clone() } }
fn grant_req_in(portal: &str, accounts: &[String], to: &Grantee, hours: f64, scope: &Scope, expect: &str) -> Req { Req::PortalGrant { portal: portal.into(), accounts: accounts.to_vec(), grantee: to.clone(), hours, scope: scope.clone(), expect: expect.into() } }
fn preview_req(portal: &str, to: &Grantee, hours: f64, scope: &Scope) -> Req { preview_req_in(portal, &[], to, hours, scope) }
fn grant_req(portal: &str, to: &Grantee, hours: f64, scope: &Scope, expect: &str) -> Req { grant_req_in(portal, &[], to, hours, scope, expect) }
fn view(v: Value) -> PortalGrantView { serde_json::from_value(v).unwrap() }
fn preview_in(p: &Paths, st: &Ctx, accounts: &[String], to: &Grantee, hours: f64, scope: &Scope) -> PortalGrantView {
    view(send(p, st, human(), preview_req_in(PORTAL, accounts, to, hours, scope)).unwrap())
}
fn preview(p: &Paths, st: &Ctx, to: &Grantee, hours: f64, scope: &Scope) -> PortalGrantView { preview_in(p, st, &[], to, hours, scope) }
/// A preview, then the grant it binds to, with one software unwrap batch.
fn grant_after_preview_in(p: &Paths, st: &Ctx, accounts: &[String], to: &Grantee, hours: f64, scope: &Scope) -> (Result<Value>, Rc<Cell<usize>>) {
    let digest = preview_in(p, st, accounts, to, hours, scope).digest;
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(p, st, human(), grant_req_in(PORTAL, accounts, to, hours, scope, &digest));
    clear_hooks();
    (r, calls)
}
fn grant_after_preview(p: &Paths, st: &Ctx, to: &Grantee, hours: f64, scope: &Scope) -> (Result<Value>, Rc<Cell<usize>>) { grant_after_preview_in(p, st, &[], to, hours, scope) }
/// The account id `reg` gives a profile registered with this `n`.
fn acct(n: usize) -> String { format!("{:012}", 100_000_000_000u64 + n as u64) }
fn accts(n: &[usize]) -> Vec<String> { n.iter().map(|n| acct(*n)).collect() }
fn fits_the_prompt(text: &str) -> bool { text.chars().count() <= 120 && crate::platform::helper::prompt_param(text) == text }
/// Accounts 1, 2 and 3 (A, B, C): a public profile in A and in C, a Touch ID profile in each.
fn accounts_fixture(label: &str) -> (Paths, Ctx) {
    let (p, st) = setup(label, &[]);
    for (name, n, tier, agent_allowed, public) in [("aws/a1", 1, BIO, false, false), ("aws/a2", 1, OPEN, true, false), ("aws/apub", 1, OPEN, true, true), ("aws/b1", 2, BIO, true, false), ("aws/c1", 3, BIO, false, false), ("aws/cpub", 3, OPEN, true, true)] {
        add_profile(&p, &st, name, n, tier, agent_allowed, public);
    }
    (p, st)
}
fn limits() -> Scope { Scope { cwd: Some(std::env::temp_dir().to_string_lossy().into_owned()), cmds: vec!["/usr/bin/true".into()], max_uses: Some(3), ..Scope::default() } }
fn error_of(r: Result<Value>) -> String { format!("{:#}", r.unwrap_err()) }

#[test]
fn human_grants_a_portal_and_the_engine_is_unchanged() {
    let (p, st) = standard("pg-grant");
    forbid_prompts();
    let to = Grantee::Kind("pi".into());
    let v = preview(&p, &st, &to, 2.0, &limits());
    let rows: Vec<_> = v.profiles.iter().map(|r| (r.name.as_str(), r.account.as_str(), r.role.as_str(), r.tier, r.agent_allowed)).collect();
    assert_eq!(rows, [("aws/a", "100000000001", "Role1", BIO, false), ("aws/b", "100000000002", "Role2", BIO, true), ("aws/c", "100000000003", "Role3", OPEN, true)]);
    assert_eq!((v.portal.as_str(), v.skipped_public.clone(), v.grantee_label.as_str(), v.hours), ("main", names(&["aws/pub"]), "pi agents", 2.0));
    assert_eq!(v.prompt, "3 secrets: aws/a, aws/b, aws/c");
    assert!(v.expires > now() + 7000 && v.expires <= now() + 7200 && v.digest.len() == 64);
    assert_eq!(v.scope.max_uses, Some(3));
    assert!(matches!(v.scope.cmds[0], CommandBinding::Pinned { .. }), "the preview shows the limits as they are held");
    assert!(!v.scope_label.is_empty());
    clear_hooks();

    let auth = count_auth();
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), grant_req(PORTAL, &to, 2.0, &limits(), &v.digest)).unwrap();
    assert_eq!((calls.get(), auth.get()), (1, 0), "one unwrap batch, and no extra prompt when a Touch ID profile is in it");
    assert_eq!(r["portal"], "main");
    assert_eq!(r["skipped_public"], json!(["aws/pub"]));
    let leases: Vec<LeaseView> = serde_json::from_value(r["leases"].clone()).unwrap();
    assert_eq!(leases.iter().map(|l| l.info.name.as_str()).collect::<Vec<_>>(), ["aws/a", "aws/b", "aws/c"]);
    {
        let g = st.lock().unwrap();
        for name in ["aws/a", "aws/b", "aws/c"] {
            let held = g.leases.for_secret(name).collect::<Vec<_>>();
            assert_eq!(held.len(), 1, "{name}");
            let h = held[0];
            assert_eq!(h.info.to, to);
            assert_eq!((h.scope.max_uses, h.scope.cwd.is_some(), h.scope.cmds.len()), (Some(3), true, 1), "{name}");
            assert!(matches!(h.scope.cmds[0], CommandBinding::Pinned { .. }));
            assert!(h.info.by.starts_with("peer pid:"));
        }
        assert_eq!(g.leases.for_secret("aws/pub").count(), 0, "a public profile gets no lease");
    }
    let granted = events(&p, "portal-grant");
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0]["secrets"], json!(["aws/a", "aws/b", "aws/c"]));
    assert_eq!((&granted[0]["detail"]["portal"], &granted[0]["detail"]["skipped_public"], &granted[0]["detail"]["hours"]), (&json!("main"), &json!(["aws/pub"]), &json!(2.0)));
    assert_eq!(granted[0]["detail"]["expires"], json!(leases[0].info.expires));
    assert_eq!(granted[0]["ok"], json!(true));
    assert_eq!(events(&p, "daemon-grant").len(), 2, "intent and outcome of the dispatch row");

    // List and Revoke are the engine's own.
    let listed = send(&p, &st, human(), Req::List).unwrap();
    assert_eq!(listed["leases"].as_array().unwrap().len(), 3);
    let revoked = send(&p, &st, human(), Req::Revoke { patterns: vec!["aws/*".into()], grantee: None }).unwrap();
    assert_eq!(revoked["revoked"].as_array().unwrap().len(), 3);
    assert_eq!(lease_count(&st), 0);
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn preview_changes_nothing_and_shows_no_prompt() {
    let (p, st) = standard("pg-preview");
    forbid_prompts();
    let before = (st.lock().unwrap().lease_revision, store::list_secrets(&p).unwrap(), std::fs::read(p.config()).unwrap());
    let one = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    let two = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(one.digest, two.digest, "the digest holds no time value");
    assert_eq!(lease_count(&st), 0);
    assert_eq!((st.lock().unwrap().lease_revision, store::list_secrets(&p).unwrap(), std::fs::read(p.config()).unwrap()), before);
    assert!(events(&p, "portal-grant").is_empty());
    assert_eq!(events(&p, "daemon-portal-grant-preview").len(), 4, "intent and outcome, twice");
    // Another level, grantee, length or limit is another digest.
    let other = [(Grantee::Kind("pi".into()), 1.0, Scope::default()), (Grantee::Any, 2.0, Scope::default()), (Grantee::Any, 1.0, Scope { max_uses: Some(1), ..Scope::default() })];
    for (to, hours, scope) in other { assert_ne!(preview(&p, &st, &to, hours, &scope).digest, one.digest); }
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn refusals_before_any_prompt_leave_no_lease() {
    let (p, st) = standard("pg-refuse");
    let mut cfg = store::load_config(&p).unwrap();
    cfg.sso_portals.insert("other".into(), store::SsoPortal { start_url: "https://other.awsapps.com/start".into(), region: "us-east-1".into(), limit_minutes: None, accounts: Default::default() });
    store::save_config(&p, &cfg).unwrap();
    forbid_prompts();
    let check = |portal: &str, want: &str| {
        for req in [preview_req(portal, &Grantee::Any, 1.0, &Scope::default()), grant_req(portal, &Grantee::Any, 1.0, &Scope::default(), "x")] {
            let e = error_of(send(&p, &st, human(), req));
            assert!(e.contains(want), "{portal:?}: {e}");
        }
        assert_eq!(lease_count(&st), 0);
    };
    check("nope", "no SSO portal named \"nope\" (see `karambit aws sso portals`)");
    check("bad\nname", "portal name");
    check(&"p".repeat(33), "portal name");
    check("", "portal name");
    // Configured, but nobody signed in.
    check("other", "AWS SSO portal other is signed out: sign in from the Karambit app, or run `karambit aws sso login other`");
    // The sign-in limit passed.
    st.lock().unwrap().sso.get_mut(PORTAL).unwrap().renew_until = Some(now() - 5);
    check(PORTAL, "AWS SSO portal main must be signed in again: sign in from the Karambit app, or run `karambit aws sso login main`");
    st.lock().unwrap().sso.get_mut(PORTAL).unwrap().renew_until = None;
    // The config now names another URL than the sign-in.
    let mut moved = cfg.clone();
    moved.sso_portals.get_mut(PORTAL).unwrap().start_url = "https://moved.awsapps.com/start".into();
    store::save_config(&p, &moved).unwrap();
    check(PORTAL, "must be signed in again");
    store::save_config(&p, &cfg).unwrap();
    // A sign-in that ended by itself: the registrations stay, the sign-in is gone.
    {
        let mut g = st.lock().unwrap();
        g.sso.remove(PORTAL);
        g.sso_ended.insert(PORTAL.into(), Ended { at: now(), why: "its sign-in limit of 15 minutes was reached".into(), limit: true });
        assert_eq!(g.sso_profiles.len(), 4);
    }
    check(PORTAL, "AWS SSO sign-in for portal main has ended");
    st.lock().unwrap().sso_ended.clear();
    check(PORTAL, "AWS SSO portal main is signed out");
    // Signed in, but nothing registered.
    {
        let mut g = st.lock().unwrap();
        g.sso_profiles.clear();
        g.sso.insert(PORTAL.into(), super::tests::session("portal-grant", 3600, None));
    }
    check(PORTAL, "portal main has no AWS profiles: add or import them first (`karambit aws import --portal main`)");
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();

    // Only public profiles.
    let (p, st) = setup("pg-refuse-public", &[("aws/p1", OPEN, true, true), ("aws/p2", OPEN, true, true)]);
    forbid_prompts();
    for req in [preview_req(PORTAL, &Grantee::Any, 1.0, &Scope::default()), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), "x")] {
        let e = error_of(send(&p, &st, human(), req));
        assert!(e.contains("nothing to lease: every profile of portal main is public"), "{e}");
    }
    assert_eq!(lease_count(&st), 0);
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn refuses_bad_hours_grantees_and_limits_before_any_prompt() {
    let (p, st) = standard("pg-refuse-input");
    forbid_prompts();
    let cases = [
        (Grantee::Any, 0.0, Scope::default(), "invalid lease hours"),
        (Grantee::Any, f64::NAN, Scope::default(), "invalid lease hours"),
        (Grantee::Any, crate::lease::MAX_HOURS + 1.0, Scope::default(), "invalid lease hours"),
        (Grantee::Human, 1.0, Scope::default(), "human caches require HumanUnlock"),
        (Grantee::Kind("bad kind".into()), 1.0, Scope::default(), "invalid agent kind"),
        (Grantee::Any, 1.0, Scope { max_uses: Some(0), ..Scope::default() }, "invalid lease scope"),
        (Grantee::Any, 1.0, Scope { cwd: Some(p.root.join("missing").to_string_lossy().into_owned()), ..Scope::default() }, "invalid scope directory"),
        (Grantee::Kind("k".repeat(130)), 1.0, Scope::default(), "lease scope too long for one prompt"),
    ];
    for (to, hours, scope, want) in cases {
        for req in [preview_req(PORTAL, &to, hours, &scope), grant_req(PORTAL, &to, hours, &scope, "x")] {
            let e = error_of(send(&p, &st, human(), req));
            assert!(e.contains(want), "{want}: {e}");
        }
    }
    assert_eq!(lease_count(&st), 0);
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn agent_and_remote_callers_are_refused_with_no_effect() {
    let (p, st) = standard("pg-fence");
    forbid_prompts();
    let remote = agent::Peer { pid: std::process::id() as i32, caller: agent::Caller { remote: true, ..Default::default() }, ..Default::default() };
    let digest = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest;
    for peer in [agent_peer(), remote] {
        for req in [preview_req(PORTAL, &Grantee::Any, 1.0, &Scope::default()), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), &digest)] {
            let e = error_of(send(&p, &st, peer.clone(), req));
            assert!(e.contains("human-only") || e.contains("SSH"), "{e}");
        }
    }
    assert_eq!(lease_count(&st), 0);
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn portal_wire_shape() {
    let parse = |v: Value| serde_json::from_value::<Req>(v).unwrap();
    let to = serde_json::to_value(Grantee::Any).unwrap();
    let preview = parse(json!({"op": "portal_grant_preview", "portal": "main", "grantee": to, "hours": 1.5}));
    assert!(matches!(&preview, Req::PortalGrantPreview { portal, accounts, hours, scope, .. } if portal == "main" && accounts.is_empty() && *hours == 1.5 && scope.is_empty()), "scope and accounts are optional");
    let grant = parse(json!({"op": "portal_grant", "portal": "main", "grantee": to, "hours": 1.5, "expect": "abc"}));
    assert!(matches!(&grant, Req::PortalGrant { portal, accounts, expect, scope, .. } if portal == "main" && accounts.is_empty() && expect == "abc" && scope.is_empty()), "no `accounts` is the whole portal");
    let chosen = parse(json!({"op": "portal_grant", "portal": "main", "grantee": to, "hours": 1.5, "accounts": ["111111111111", "222222222222"], "expect": "abc"}));
    assert!(matches!(&chosen, Req::PortalGrant { accounts, .. } if *accounts == ["111111111111", "222222222222"]));
    let chosen_preview = parse(json!({"op": "portal_grant_preview", "portal": "main", "grantee": to, "hours": 1.5, "accounts": ["111111111111"]}));
    assert!(matches!(&chosen_preview, Req::PortalGrantPreview { accounts, .. } if *accounts == ["111111111111"]));
    let scoped = parse(json!({"op": "portal_grant", "portal": "main", "grantee": to, "hours": 1.5, "scope": {"max_uses": 2}, "expect": "abc"}));
    assert!(matches!(&scoped, Req::PortalGrant { scope, .. } if scope.max_uses == Some(2)));
    for req in [&preview, &grant, &scoped, &chosen, &chosen_preview] { assert_eq!(fence::request_verb(req), Some(fence::Verb::LeaseGrant), "{req:?}"); }
    // `expect` is required: a grant without the digest does not parse.
    assert!(serde_json::from_value::<Req>(json!({"op": "portal_grant", "portal": "main", "grantee": to, "hours": 1.0})).is_err());
    let back = serde_json::to_value(&grant).unwrap();
    assert_eq!((back["op"].as_str(), back.get("names")), (Some("portal_grant"), None), "the request has no field for names");
}

#[test]
fn a_names_field_on_the_wire_grants_nothing_extra() {
    let (p, st) = standard("pg-names");
    add_file(&p, "proj/a", BIO, false, false);
    let digest = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest;
    let req: Req = serde_json::from_value(json!({"op": "portal_grant", "portal": "main", "grantee": serde_json::to_value(Grantee::Any).unwrap(), "hours": 1.0,
        "expect": digest, "names": ["proj/a"]})).unwrap();
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), req).unwrap();
    clear_hooks();
    assert_eq!(calls.get(), 1);
    assert_eq!(r["leases"].as_array().unwrap().len(), 3);
    let g = st.lock().unwrap();
    assert_eq!(g.leases.for_secret("proj/a").count(), 0, "the list comes only from the daemon");
    assert_eq!(g.leases.all().count(), 3);
    drop(g);
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_list_that_does_not_fit_the_prompt_is_summarised_by_the_daemon() {
    let many: Vec<String> = (0..12).map(|i| format!("aws/production-account-{i:02}")).collect();
    let profiles: Vec<Profile> = many.iter().map(|n| (n.as_str(), BIO, false, false)).collect();
    let (p, st) = setup("pg-summary", &profiles);
    forbid_prompts();
    let v = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(v.prompt, "12 profiles in portal main");
    assert_eq!(v.profiles.len(), 12);
    clear_hooks();
    let (r, calls) = grant_after_preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(r.unwrap()["leases"].as_array().unwrap().len(), 12);
    assert_eq!(calls.get(), 1, "one unwrap batch for all of them");
    assert_eq!(lease_count(&st), 12);
    assert_eq!(events(&p, "daemon-grant").first().unwrap()["secrets"].as_array().unwrap().len(), 12, "the dispatch row names every registered profile");
    std::fs::remove_dir_all(&p.root).unwrap();

    let (p, st) = setup("pg-summary-short", &[("aws/a", BIO, false, false), ("aws/b", BIO, false, false)]);
    forbid_prompts();
    assert_eq!(preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).prompt, "2 secrets: aws/a, aws/b");
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();

    let (p, st) = setup("pg-summary-one", &[("aws/a", BIO, false, false)]);
    forbid_prompts();
    assert_eq!(preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).prompt, "1 secret: aws/a");
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();

    // The names text is 123 characters: it does not fit, the summary does. One name less just fits.
    let long = format!("aws/{}", "n".repeat(100));
    let (p, st) = setup("pg-summary-long", &[(long.as_str(), BIO, false, false), ("aws/zz", BIO, false, false)]);
    forbid_prompts();
    assert_eq!(preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).prompt, "2 profiles in portal main");
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_stale_list_is_refused_before_the_prompt() {
    let (p, st) = standard("pg-stale");
    let any = Grantee::Any;
    let stale = |p: &Paths, st: &Ctx, digest: &str, to: &Grantee, hours: f64, scope: &Scope| {
        forbid_prompts();
        let e = error_of(send(p, st, human(), grant_req(PORTAL, to, hours, scope, digest)));
        assert!(e.contains("changed since the list was shown") && e.contains("nothing was given"), "{e}");
        assert_eq!(lease_count(st), 0);
        clear_hooks();
    };
    let digest = preview(&p, &st, &any, 1.0, &Scope::default()).digest;
    // (c) Another length, grantee or limit than the one the human read.
    stale(&p, &st, &digest, &any, 2.0, &Scope::default());
    stale(&p, &st, &digest, &Grantee::Kind("pi".into()), 1.0, &Scope::default());
    stale(&p, &st, &digest, &any, 1.0, &Scope { max_uses: Some(1), ..Scope::default() });
    // (d) No digest, or another one.
    stale(&p, &st, "", &any, 1.0, &Scope::default());
    stale(&p, &st, &"0".repeat(64), &any, 1.0, &Scope::default());
    // (a) A profile was added after the preview.
    add_profile(&p, &st, "aws/d", 9, BIO, false, false);
    stale(&p, &st, &digest, &any, 1.0, &Scope::default());
    // The new list has its own digest, which does work.
    let digest = preview(&p, &st, &any, 1.0, &Scope::default()).digest;
    // (b) A profile was re-levelled after the preview (file and registration agree again).
    add_profile(&p, &st, "aws/b", 2, OPEN, true, false);
    stale(&p, &st, &digest, &any, 1.0, &Scope::default());
    // A profile that was removed from the registrations.
    let digest = preview(&p, &st, &any, 1.0, &Scope::default()).digest;
    st.lock().unwrap().sso_profiles.remove("aws/d");
    stale(&p, &st, &digest, &any, 1.0, &Scope::default());
    // A file that was replaced with the same level (new wrap).
    let digest = preview(&p, &st, &any, 1.0, &Scope::default()).digest;
    add_file(&p, "aws/a", BIO, false, false);
    stale(&p, &st, &digest, &any, 1.0, &Scope::default());
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_profile_added_after_a_grant_has_no_lease() {
    let (p, st) = standard("pg-snapshot");
    let (r, _) = grant_after_preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    r.unwrap();
    assert_eq!(lease_count(&st), 3);
    add_profile(&p, &st, "aws/late", 9, BIO, false, false);
    let g = st.lock().unwrap();
    assert_eq!(g.leases.for_secret("aws/late").count(), 0);
    assert_eq!(g.leases.all().count(), 3);
    drop(g);
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_ninth_grantee_on_one_profile_refuses_the_whole_grant() {
    let (p, st) = standard("pg-cap");
    for i in 0..crate::lease::MAX_PER_SECRET {
        st.lock().unwrap().leases.put(grantee_lease("aws/b", Grantee::Kind(format!("agent{i}")), 600, Scope::default())).unwrap();
    }
    let before = lease_count(&st);
    forbid_prompts();
    for req in [preview_req(PORTAL, &Grantee::Any, 1.0, &Scope::default()), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), "x")] {
        let e = error_of(send(&p, &st, human(), req));
        assert!(e.contains("nothing was given for portal main") && e.contains("aws/b: already has 8 temporary accesses; end one first"), "{e}");
        assert!(!e.contains("aws/a") && !e.contains("aws/c"), "only the failing profile is named: {e}");
    }
    assert_eq!(lease_count(&st), before, "no other profile got a lease");
    clear_hooks();
    // A grantee that already holds a lease is replaced, so it fits.
    {
        let mut g = st.lock().unwrap();
        g.leases.remove_for("aws/b", &Grantee::Kind("agent0".into())).unwrap();
        g.leases.put(grantee_lease("aws/b", Grantee::Any, 60, Scope::default())).unwrap();
    }
    let (r, calls) = grant_after_preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(r.unwrap()["leases"].as_array().unwrap().len(), 3);
    assert_eq!(calls.get(), 1);
    let g = st.lock().unwrap();
    let held = g.leases.for_secret("aws/b").collect::<Vec<_>>();
    assert_eq!(held.len(), crate::lease::MAX_PER_SECRET);
    assert!(held.iter().find(|h| h.info.to == Grantee::Any).unwrap().info.expires > now() + 3000, "the old lease of this grantee was replaced");
    drop(g);
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_level_mismatch_and_a_missing_file_are_both_named() {
    let (p, st) = standard("pg-problems");
    // The registration says the profile is open to agents; the file says it is not.
    st.lock().unwrap().sso_profiles.get_mut("aws/a").unwrap().agent_allowed = true;
    std::fs::remove_file(p.secret("aws/b").unwrap()).unwrap();
    forbid_prompts();
    for req in [preview_req(PORTAL, &Grantee::Any, 1.0, &Scope::default()), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), "x")] {
        let e = error_of(send(&p, &st, human(), req));
        assert_eq!(e, "nothing was given for portal main: aws/a: its access level changed since sign-in; sign in to the portal again; aws/b: not in the vault");
    }
    assert_eq!(lease_count(&st), 0);
    // A tier mismatch is the same refusal.
    st.lock().unwrap().sso_profiles.get_mut("aws/a").unwrap().agent_allowed = false;
    st.lock().unwrap().sso_profiles.get_mut("aws/c").unwrap().tier = BIO;
    let e = error_of(send(&p, &st, human(), preview_req(PORTAL, &Grantee::Any, 1.0, &Scope::default())));
    assert!(e.contains("aws/c: its access level changed since sign-in") && e.contains("aws/b: not in the vault") && !e.contains("aws/a:"), "{e}");
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

/// The daemon state changes while the Touch ID prompt is open: no lease may be stored.
fn changed_during_prompt(label: &str, change: impl FnOnce(&mut State) + 'static) {
    let (p, st) = standard(label);
    let st = Rc::new(st);
    let digest = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest;
    let (hook_state, change) = (st.clone(), Cell::new(Some(change)));
    helper::ECDH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(move |reqs| {
        // The unwrap itself succeeds; the State is not locked during it.
        let shared = unwrap_all(reqs);
        if let Some(change) = change.take() { change(&mut hook_state.lock().unwrap()); }
        shared
    })));
    let e = error_of(send(&p, &st, human(), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), &digest)));
    clear_hooks();
    assert!(e.contains("AWS SSO state changed during approval; nothing was given. Run it again"), "{label}: {e}");
    assert_eq!(lease_count(&st), 0, "{label}");
    assert!(events(&p, "portal-grant").is_empty(), "{label}: no audit event for a refused grant");
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_state_change_during_the_prompt_gives_no_lease() {
    changed_during_prompt("pg-during-logout", |g| { g.invalidate_session(PORTAL); g.sso.remove(PORTAL); });
    changed_during_prompt("pg-during-resign", |g| g.invalidate_session(PORTAL));
    changed_during_prompt("pg-during-limit", |g| g.sso.get_mut(PORTAL).unwrap().renew_until = Some(now() - 1));
    changed_during_prompt("pg-during-add", |g| { g.invalidate_registration("aws/new"); g.sso_profiles.insert("aws/new".into(), reg("aws/new", 9, BIO, false)); });
    changed_during_prompt("pg-during-remove", |g| { g.sso_profiles.remove("aws/c"); });
    changed_during_prompt("pg-during-reregister", |g| g.invalidate_registration("aws/a"));
}

#[test]
fn a_lease_revoke_during_the_prompt_still_refuses_as_before() {
    // The engine's own snapshot check stays in force for a portal grant.
    let (p, st) = standard("pg-during-revoke");
    let st = Rc::new(st);
    let digest = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest;
    let hook_state = st.clone();
    helper::ECDH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(move |reqs| {
        let shared = unwrap_all(reqs);
        hook_state.lock().unwrap().lease_revision += 1;
        shared
    })));
    let e = error_of(send(&p, &st, human(), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), &digest)));
    clear_hooks();
    assert!(e.contains("leases revoked during approval; retry"), "{e}");
    assert_eq!(lease_count(&st), 0);
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn all_open_profiles_cost_one_prompt_and_one_unwrap() {
    let (p, st) = setup("pg-open", &[("aws/o1", OPEN, true, false), ("aws/o2", OPEN, true, false)]);
    let digest = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest;
    let auth = count_auth();
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), &digest)).unwrap();
    clear_hooks();
    assert_eq!((auth.get(), calls.get(), r["leases"].as_array().unwrap().len()), (1, 1, 2));
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_refused_prompt_gives_no_lease_and_no_event() {
    let (p, st) = standard("pg-denied");
    let digest = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest;
    helper::ECDH_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(|_| bail!("synthetic touch id refused"))));
    let e = error_of(send(&p, &st, human(), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), &digest)));
    clear_hooks();
    assert!(e.contains("synthetic touch id refused"), "{e}");
    assert_eq!(lease_count(&st), 0);
    assert!(events(&p, "portal-grant").is_empty());
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_filter_covers_only_those_accounts() {
    let (p, st) = accounts_fixture("pg-filter");
    forbid_prompts();
    let ask = vec![acct(2), acct(1), acct(1)];
    let v = preview_in(&p, &st, &ask, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!(v.accounts, accts(&[1, 2]), "sorted, without duplicates");
    assert_eq!(v.profiles.iter().map(|r| (r.name.as_str(), r.account.as_str())).collect::<Vec<_>>(), [("aws/a1", "100000000001"), ("aws/a2", "100000000001"), ("aws/b1", "100000000002")]);
    assert_eq!((v.skipped_public.clone(), v.prompt.as_str(), v.names_in_prompt), (names(&["aws/apub"]), "3 secrets: aws/a1, aws/a2, aws/b1", true), "the public profile of C is not named");
    assert_ne!(v.digest, preview(&p, &st, &Grantee::Any, 1.0, &Scope::default()).digest);
    clear_hooks();

    let auth = count_auth();
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), grant_req_in(PORTAL, &ask, &Grantee::Any, 1.0, &Scope::default(), &v.digest)).unwrap();
    clear_hooks();
    assert_eq!((calls.get(), auth.get()), (1, 0), "one prompt for the whole filtered grant");
    assert_eq!((r["portal"].clone(), r["accounts"].clone(), r["skipped_public"].clone()), (json!("main"), json!(accts(&[1, 2])), json!(["aws/apub"])));
    let leases: Vec<LeaseView> = serde_json::from_value(r["leases"].clone()).unwrap();
    assert_eq!(leases.iter().map(|l| l.info.name.as_str()).collect::<Vec<_>>(), ["aws/a1", "aws/a2", "aws/b1"]);
    {
        let g = st.lock().unwrap();
        assert_eq!(g.leases.all().count(), 3);
        for name in ["aws/c1", "aws/cpub", "aws/apub"] { assert_eq!(g.leases.for_secret(name).count(), 0, "{name}"); }
    }
    let granted = events(&p, "portal-grant");
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0]["secrets"], json!(["aws/a1", "aws/a2", "aws/b1"]));
    assert_eq!((&granted[0]["detail"]["accounts"], &granted[0]["detail"]["skipped_public"]), (&json!(accts(&[1, 2])), &json!(["aws/apub"])));
    // No filter: the whole portal, and the audit row says so.
    let whole = preview(&p, &st, &Grantee::Kind("pi".into()), 1.0, &Scope::default());
    assert_eq!((whole.accounts.len(), whole.profiles.len(), whole.skipped_public.len()), (0, 4, 2));
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_bad_filter_is_refused_before_any_prompt() {
    let (p, st) = accounts_fixture("pg-filter-refuse");
    add_profile(&p, &st, "aws/dpub", 4, OPEN, true, true);
    // A signed-in second portal with its own account.
    let mut cfg = store::load_config(&p).unwrap();
    cfg.sso_portals.insert("other".into(), store::SsoPortal { start_url: "https://other.awsapps.com/start".into(), region: "us-east-1".into(), limit_minutes: None, accounts: Default::default() });
    store::save_config(&p, &cfg).unwrap();
    add_file(&p, "aws/o1", BIO, false, false);
    {
        let mut session = super::tests::session("portal-grant", 3600, None);
        (session.portal, session.start_url, session.region) = ("other".into(), "https://other.awsapps.com/start".into(), "us-east-1".into());
        let mut other = reg("aws/o1", 7, BIO, false);
        (other.profile.portal, other.profile.start_url, other.profile.sso_region) = ("other".into(), session.start_url.clone(), session.region.clone());
        let mut g = st.lock().unwrap();
        g.sso.insert("other".into(), session);
        g.invalidate_registration("aws/o1");
        g.sso_profiles.insert("aws/o1".into(), other);
    }
    forbid_prompts();
    let cases = [
        (vec!["123".to_string()], "account id must be 12 digits".to_string()),
        (vec!["12345678901x".to_string()], "account id must be 12 digits".to_string()),
        (vec!["".to_string()], "account id must be 12 digits".to_string()),
        (vec![acct(1), "1234567890123".to_string()], "account id must be 12 digits".to_string()),
        (accts(&[9]), "portal main has no profile in account 100000000009".to_string()),
        (accts(&[1, 9, 8]), "portal main has no profile in accounts 100000000008, 100000000009".to_string()),
        // Account 7 exists, but only in the portal `other`.
        (accts(&[7]), "portal main has no profile in account 100000000007".to_string()),
        (accts(&[1, 7]), "portal main has no profile in account 100000000007".to_string()),
        (accts(&[4]), "nothing to lease: every profile of portal main in the chosen accounts is public".to_string()),
    ];
    for (ask, want) in cases {
        for req in [preview_req_in(PORTAL, &ask, &Grantee::Any, 1.0, &Scope::default()), grant_req_in(PORTAL, &ask, &Grantee::Any, 1.0, &Scope::default(), "x")] {
            assert_eq!(error_of(send(&p, &st, human(), req)), want, "{ask:?}");
        }
    }
    assert_eq!(lease_count(&st), 0);
    assert!(events(&p, "portal-grant").is_empty());
    // The same two accounts do work for the portal that holds them: the refusal is about `main` only.
    clear_hooks();
    forbid_prompts();
    let v = view(send(&p, &st, human(), preview_req_in("other", &accts(&[7]), &Grantee::Any, 1.0, &Scope::default())).unwrap());
    assert_eq!((v.portal.as_str(), v.accounts.clone(), v.profiles.len()), ("other", accts(&[7]), 1));
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn a_problem_outside_the_filter_does_not_block_it() {
    let (p, st) = setup("pg-outside", &[]);
    for (name, n, tier, agent_allowed, public) in [("aws/a1", 1, BIO, false, false), ("aws/c1", 3, BIO, false, false), ("aws/c2", 3, BIO, true, false), ("aws/cpub", 3, OPEN, true, true)] {
        add_profile(&p, &st, name, n, tier, agent_allowed, public);
    }
    // c1: the registration says open to agents, the file says not. c2: eight other grantees already hold it.
    st.lock().unwrap().sso_profiles.get_mut("aws/c1").unwrap().agent_allowed = true;
    for i in 0..crate::lease::MAX_PER_SECRET {
        st.lock().unwrap().leases.put(grantee_lease("aws/c2", Grantee::Kind(format!("agent{i}")), 600, Scope::default())).unwrap();
    }
    let before = lease_count(&st);
    forbid_prompts();
    for req in [preview_req(PORTAL, &Grantee::Any, 1.0, &Scope::default()), grant_req(PORTAL, &Grantee::Any, 1.0, &Scope::default(), "x")] {
        let e = error_of(send(&p, &st, human(), req));
        assert!(e.contains("aws/c1: its access level changed since sign-in") && e.contains("aws/c2: already has 8 temporary accesses; end one first"), "{e}");
    }
    assert_eq!(lease_count(&st), before);
    let ask = accts(&[1]);
    let v = preview_in(&p, &st, &ask, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.profiles.len(), v.skipped_public.is_empty()), ("1 secret: aws/a1", 1, true), "the public profile outside the filter is not listed");
    clear_hooks();
    let (r, calls) = grant_after_preview_in(&p, &st, &ask, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((r.unwrap()["leases"].as_array().unwrap().len(), calls.get()), (1, 1));
    assert_eq!(lease_count(&st), before + 1);
    {
        let g = st.lock().unwrap();
        assert_eq!((g.leases.for_secret("aws/a1").count(), g.leases.for_secret("aws/c1").count(), g.leases.for_secret("aws/cpub").count()), (1, 0, 0));
    }
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn the_summary_is_built_from_the_daemons_own_records() {
    // Eight long names: A holds three, B three, C two. The list of any filter of two accounts does not fit the prompt.
    let many: Vec<String> = (0..8).map(|i| format!("aws/production-account-{i:02}")).collect();
    let profiles: Vec<Profile> = many.iter().map(|n| (n.as_str(), BIO, false, false)).collect();
    let (p, st) = setup("pg-summary-filter", &[]);
    for (i, (name, tier, agent_allowed, public)) in profiles.iter().enumerate() { add_profile(&p, &st, name, [1, 1, 1, 2, 2, 2, 3, 3][i], *tier, *agent_allowed, *public); }
    forbid_prompts();
    let two = vec![acct(2), acct(1)];
    let v = preview_in(&p, &st, &two, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.names_in_prompt, v.profiles.len()), ("6 profiles in portal main, accounts 100000000001, 100000000002", false, 6));
    assert!(fits_the_prompt(&v.prompt));
    let all = preview(&p, &st, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((all.prompt.as_str(), all.names_in_prompt), ("8 profiles in portal main", false), "no filter: the summary is as before");
    clear_hooks();
    let (r, calls) = grant_after_preview_in(&p, &st, &two, &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((r.unwrap()["leases"].as_array().unwrap().len(), calls.get(), lease_count(&st)), (6, 1, 6));
    std::fs::remove_dir_all(&p.root).unwrap();

    // One account and one profile: singular words. The name alone does not fit with its prefix.
    let long = format!("aws/{}", "n".repeat(110));
    let (p, st) = setup("pg-summary-filter-one", &[]);
    add_profile(&p, &st, &long, 1, BIO, false, false);
    add_profile(&p, &st, "aws/zz", 2, BIO, false, false);
    forbid_prompts();
    let v = preview_in(&p, &st, &accts(&[1]), &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.names_in_prompt), ("1 profile in portal main, account 100000000001", false));
    clear_hooks();
    std::fs::remove_dir_all(&p.root).unwrap();

    // Nine accounts: the id list does not fit, the count does.
    let (p, st) = setup("pg-summary-filter-nine", &[]);
    for i in 0..9 { add_profile(&p, &st, &format!("aws/production-account-{i:02}"), i + 1, BIO, false, false); }
    forbid_prompts();
    let v = preview_in(&p, &st, &accts(&[9, 8, 7, 6, 5, 4, 3, 2, 1]), &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((v.prompt.as_str(), v.names_in_prompt, v.accounts.len()), ("9 profiles in 9 accounts of portal main", false, 9));
    assert!(fits_the_prompt(&v.prompt));
    clear_hooks();
    let (r, calls) = grant_after_preview_in(&p, &st, &accts(&[1, 2, 3, 4, 5, 6, 7, 8, 9]), &Grantee::Any, 1.0, &Scope::default());
    assert_eq!((r.unwrap()["leases"].as_array().unwrap().len(), calls.get()), (9, 1));
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn the_digest_binds_the_filter() {
    let (p, st) = accounts_fixture("pg-filter-digest");
    let any = Grantee::Any;
    let digest = preview_in(&p, &st, &accts(&[1]), &any, 1.0, &Scope::default()).digest;
    let stale = |ask: &[String], digest: &str| {
        forbid_prompts();
        let e = error_of(send(&p, &st, human(), grant_req_in(PORTAL, ask, &any, 1.0, &Scope::default(), digest)));
        assert!(e.contains("changed since the list was shown") && e.contains("nothing was given"), "{ask:?}: {e}");
        assert_eq!(lease_count(&st), 0);
        clear_hooks();
    };
    stale(&accts(&[2]), &digest);
    stale(&[], &digest);
    stale(&accts(&[1, 2]), &digest);
    // The same profiles under another filter are another digest: [] and all three accounts cover the same list.
    let (whole, three) = (preview_in(&p, &st, &[], &any, 1.0, &Scope::default()), preview_in(&p, &st, &accts(&[3, 2, 1]), &any, 1.0, &Scope::default()));
    assert_eq!(whole.profiles.iter().map(|r| &r.name).collect::<Vec<_>>(), three.profiles.iter().map(|r| &r.name).collect::<Vec<_>>());
    assert_ne!(whole.digest, three.digest);
    stale(&[], &three.digest);
    stale(&accts(&[1, 2, 3]), &whole.digest);
    // The same canonical list is the same digest.
    let calls = Rc::new(Cell::new(0));
    software_ecdh(calls.clone());
    let r = send(&p, &st, human(), grant_req_in(PORTAL, &[acct(1), acct(1)], &any, 1.0, &Scope::default(), &digest)).unwrap();
    clear_hooks();
    assert_eq!((calls.get(), r["leases"].as_array().unwrap().len()), (1, 2));
    std::fs::remove_dir_all(&p.root).unwrap();
}

#[test]
fn several_folders_in_a_portal_grant_and_the_digest_binds_them() {
    let (p, st) = standard("pg-folders");
    // The limits text of a grant is at most 120 characters: two long temp paths would not fit, so these are short system folders.
    let (a, b, c) = ("/usr/bin".to_string(), "/usr/lib".to_string(), "/usr/sbin".to_string());
    let at = |folders: &[&String]| { let mut s = Scope::default(); s.set_folders(folders.iter().map(|f| f.to_string()).collect()); s };
    let any = Grantee::Any;
    forbid_prompts();
    let two = preview(&p, &st, &any, 1.0, &at(&[&a, &b]));
    assert_eq!((two.scope.cwd.clone(), two.scope.cwds.clone()), (None, vec![a.clone(), b.clone()]));
    assert!(two.scope_label.starts_with("in 2 folders: "), "{}", two.scope_label);
    // Another folder list, one folder, or none is another digest.
    for other in [at(&[&a]), at(&[&a, &c]), Scope::default()] {
        assert_ne!(preview(&p, &st, &any, 1.0, &other).digest, two.digest);
    }
    // The same canonical list in another order, or with a repeat, is the same digest.
    for same in [at(&[&b, &a]), at(&[&a, &b, &a])] {
        assert_eq!(preview(&p, &st, &any, 1.0, &same).digest, two.digest);
    }
    // The digest of [a, b] does not give [a, c]: refused before any prompt, and nothing is stored.
    let e = error_of(send(&p, &st, human(), grant_req(PORTAL, &any, 1.0, &at(&[&a, &c]), &two.digest)));
    assert!(e.contains("changed since the list was shown"), "{e}");
    assert_eq!(lease_count(&st), 0);
    clear_hooks();
    // The matching scope is granted, and every lease holds both folders.
    let (r, calls) = grant_after_preview(&p, &st, &any, 1.0, &at(&[&a, &b]));
    let leases: Vec<LeaseView> = serde_json::from_value(r.unwrap()["leases"].clone()).unwrap();
    assert_eq!((leases.len(), calls.get()), (3, 1));
    {
        let g = st.lock().unwrap();
        assert_eq!(g.leases.all().count(), 3);
        for h in g.leases.all() { assert_eq!((h.scope.cwd.clone(), h.scope.cwds.clone()), (None, vec![a.clone(), b.clone()]), "{}", h.info.name); }
    }
    for l in &leases { assert_eq!(l.scope.cwds, vec![a.clone(), b.clone()]); }
    std::fs::remove_dir_all(&p.root).unwrap();
}
