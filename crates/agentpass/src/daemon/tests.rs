use super::*;
use agentpass_protocol::FlowCompletion;

fn daemon() -> Daemon {
    Daemon {
        state: Mutex::new(State::default()),
        port: 1,
        last_activity: Mutex::new(Instant::now()),
        shutdown: tokio::sync::Notify::new(),
        known: None,
    }
}

fn token_of(resp: &Response) -> (String, String) {
    let Response::FlowStarted { flow_id, url } = resp else {
        panic!("expected flow")
    };
    (flow_id.clone(), url.split('#').nth(1).unwrap().to_owned())
}

const CRED: &str = "Y3JlZGVudGlhbC0x";

fn setup_vault(d: &Daemon, dir: &Path, prf: &[u8; 32]) -> PathBuf {
    let path = dir.join("secrets.agentpass.toml");
    let (resp, _) = d
        .handle(Request::Setup {
            vault_path: path.clone(),
            name: Some("demo".into()),
            label: None,
        })
        .unwrap();
    let (flow_id, token) = token_of(&resp);
    let info = d.flow_info(&token).unwrap();
    assert!(matches!(info, proto::FlowInfo::Setup(ref r) if r.vault.name == "demo"));
    d.complete_flow(
        &token,
        FlowCompletion::Registered {
            credential_id: CRED.into(),
            prf_output: crypto::b64url(prf),
            label: "YubiKey".into(),
        },
    )
    .unwrap();
    let (resp, _) = d.handle(Request::FlowStatus { flow_id }).unwrap();
    assert!(matches!(
        resp,
        Response::FlowState {
            state: FlowState::Done { .. }
        }
    ));
    assert!(d.flow_info(&token).is_err(), "token is single-use");
    path
}

fn unlock(d: &Daemon, path: &Path, prf: &[u8; 32], secs: u64) -> Result<String, Fail> {
    let (resp, _) = d
        .handle(Request::Unlock {
            vault_path: path.to_owned(),
            suggest_secs: Some(3600),
        })
        .unwrap();
    let (_, token) = token_of(&resp);
    d.complete_flow(
        &token,
        FlowCompletion::Unlocked {
            credential_id: CRED.into(),
            prf_output: crypto::b64url(prf),
            duration_secs: secs,
        },
    )
}

fn get(d: &Daemon, path: &Path, key: &str) -> Result<Vec<u8>, Fail> {
    d.handle(Request::Get {
        vault_path: path.to_owned(),
        key: key.into(),
        field: None,
        grant: None,
        url: None,
    })
    .map(|(_, s)| s.unwrap().as_slice().to_vec())
}

fn get_granted(d: &Daemon, path: &Path, key: &str, grant: &str) -> Result<Vec<u8>, Fail> {
    d.handle(Request::Get {
        vault_path: path.to_owned(),
        key: key.into(),
        field: None,
        grant: Some(grant.into()),
        url: None,
    })
    .map(|(_, s)| s.unwrap().as_slice().to_vec())
}

/// A person confirms `action` with the passkey in the browser. Returns the
/// flow id, the grant for actions that hand one out.
fn confirm(d: &Daemon, path: &Path, prf: &[u8; 32], action: ConfirmAction) -> Result<String, Fail> {
    let (resp, _) = d.handle(Request::Confirm {
        vault_path: path.to_owned(),
        action,
    })?;
    let (flow_id, token) = token_of(&resp);
    let proto::FlowInfo::Confirm(info) = d.flow_info(&token).unwrap() else {
        panic!("expected a confirmation")
    };
    assert!(!info.action.is_empty());
    d.complete_flow(
        &token,
        FlowCompletion::Confirmed {
            credential_id: CRED.into(),
            prf_output: crypto::b64url(prf),
        },
    )?;
    Ok(flow_id)
}

#[test]
fn setup_set_unlock_get_lock() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);

    let mut v = Vault::load(&path).unwrap();
    assert_eq!(v.file.passkeys[0].label, "YubiKey");
    v.set_secret("TOKEN", b"s3cr3t", Some("demo".into()))
        .unwrap();
    v.save().unwrap();

    let e = get(&d, &path, "TOKEN").unwrap_err();
    assert_eq!(e.code, ErrorCode::Locked);

    let e = unlock(&d, &path, &[1u8; 32], 900).unwrap_err();
    assert_eq!(e.code, ErrorCode::Invalid);

    unlock(&d, &path, &prf, 3600).unwrap();
    assert_eq!(get(&d, &path, "TOKEN").unwrap(), b"s3cr3t");
    assert_eq!(
        get(&d, &path, "NOPE").unwrap_err().code,
        ErrorCode::NotFound
    );
    let left = d.statuses()[0].expires_in_secs.unwrap();
    assert!((3590..=3600).contains(&left), "{left}");

    let (resp, _) = d
        .handle(Request::Lock {
            vault_path: Some(path.clone()),
        })
        .unwrap();
    assert!(matches!(resp, Response::Locked { count: 1 }));
    assert_eq!(get(&d, &path, "TOKEN").unwrap_err().code, ErrorCode::Locked);
}

#[test]
fn duration_expires_and_bounds_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [7u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    // Only the offered tiers are accepted; there is no open-ended unlock.
    for bad in [0, 1, 600, 7200, 96 * 3600, u64::MAX] {
        assert_eq!(
            unlock(&d, &path, &prf, bad).unwrap_err().code,
            ErrorCode::Invalid,
            "{bad}"
        );
    }
    unlock(&d, &path, &prf, 72 * 3600).unwrap();
    assert_eq!(d.statuses().len(), 1);
    for u in d.lock_state().unlocked.values_mut() {
        u.expires = Instant::now();
    }
    d.reap();
    assert!(d.statuses().is_empty());
}

#[test]
fn unlock_page_always_preselects_24_hours() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let path = setup_vault(&d, dir.path(), &[4u8; 32]);
    for suggest_secs in [None, Some(900), Some(72 * 3600)] {
        let (resp, _) = d
            .handle(Request::Unlock {
                vault_path: path.clone(),
                suggest_secs,
            })
            .unwrap();
        let (_, token) = token_of(&resp);
        let proto::FlowInfo::Unlock(info) = d.flow_info(&token).unwrap() else {
            panic!("not an unlock flow");
        };
        assert_eq!(info.suggested_duration_secs, Some(24 * 3600));
    }
}

#[test]
fn too_many_failed_attempts_burn_the_link() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [3u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let (resp, _) = d
        .handle(Request::Unlock {
            vault_path: path.clone(),
            suggest_secs: None,
        })
        .unwrap();
    let (flow_id, token) = token_of(&resp);
    for _ in 0..FLOW_MAX_ATTEMPTS {
        let r = d.complete_flow(
            &token,
            FlowCompletion::Unlocked {
                credential_id: CRED.into(),
                prf_output: crypto::b64url(&[0u8; 32]),
                duration_secs: 900,
            },
        );
        assert!(r.is_err());
    }
    assert_eq!(d.flow_info(&token).unwrap_err().code, ErrorCode::NotFound);
    let (resp, _) = d.handle(Request::FlowStatus { flow_id }).unwrap();
    assert!(matches!(
        resp,
        Response::FlowState {
            state: FlowState::Failed { .. }
        }
    ));
}

#[test]
fn enroll_adds_a_second_passkey_that_unlocks() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [5u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    // Unlocked or not, a new passkey needs an enrolled one to confirm it:
    // otherwise an agent could register a virtual authenticator.
    unlock(&d, &path, &prf, 900).unwrap();
    let e = d
        .handle(Request::Enroll {
            vault_path: path.clone(),
            label: None,
            grant: None,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Declined);
    d.lock_all("test");
    assert_eq!(
        confirm(&d, &path, &[1u8; 32], ConfirmAction::Enroll { owner: None })
            .unwrap_err()
            .code,
        ErrorCode::Invalid
    );
    let grant = confirm(&d, &path, &prf, ConfirmAction::Enroll { owner: None }).unwrap();
    let (resp, _) = d
        .handle(Request::Enroll {
            vault_path: path.clone(),
            label: Some("Backup".into()),
            grant: Some(grant.clone()),
        })
        .unwrap();
    let e = d
        .handle(Request::Enroll {
            vault_path: path.clone(),
            label: None,
            grant: Some(grant),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Declined, "a grant enrolls once");
    let (_, token) = token_of(&resp);
    let proto::FlowInfo::Enroll(info) = d.flow_info(&token).unwrap() else {
        panic!()
    };
    assert_eq!(info.exclude_credentials, vec![CRED.to_owned()]);
    let prf2 = [6u8; 32];
    d.complete_flow(
        &token,
        FlowCompletion::Registered {
            credential_id: "c2Vjb25k".into(),
            prf_output: crypto::b64url(&prf2),
            label: String::new(),
        },
    )
    .unwrap();
    let v = Vault::load(&path).unwrap();
    assert_eq!(v.file.passkeys.len(), 2);
    assert_eq!(v.file.passkeys[1].label, "Backup");
    d.lock_all("test");
    let (resp, _) = d
        .handle(Request::Unlock {
            vault_path: path.clone(),
            suggest_secs: None,
        })
        .unwrap();
    let (_, token) = token_of(&resp);
    d.complete_flow(
        &token,
        FlowCompletion::Unlocked {
            credential_id: "c2Vjb25k".into(),
            prf_output: crypto::b64url(&prf2),
            duration_secs: 3600,
        },
    )
    .unwrap();
    assert_eq!(d.statuses().len(), 1);
}

#[test]
fn setup_refuses_existing_file_and_wrong_flow_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [9u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    assert!(d
        .handle(Request::Setup {
            vault_path: path.clone(),
            name: None,
            label: None
        })
        .is_err());
    let (resp, _) = d
        .handle(Request::Unlock {
            vault_path: path.clone(),
            suggest_secs: None,
        })
        .unwrap();
    let (_, token) = token_of(&resp);
    let e = d
        .complete_flow(
            &token,
            FlowCompletion::Registered {
                credential_id: CRED.into(),
                prf_output: crypto::b64url(&prf),
                label: "x".into(),
            },
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Invalid);
}

#[test]
fn several_links_stay_valid_and_one_unlock_answers_all() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let path = setup_vault(&d, dir.path(), &[1u8; 32]);
    let req = || Request::Unlock {
        vault_path: path.clone(),
        suggest_secs: None,
    };
    let (r1, _) = d.handle(req()).unwrap();
    let (_, t1) = token_of(&r1);
    let (r2, _) = d.handle(req()).unwrap();
    let (_, t2) = token_of(&r2);
    assert!(d.flow_info(&t1).is_ok());
    assert!(d.flow_info(&t2).is_ok());
    let request = |key: &str| Request::RequestSecret {
        vault_path: path.clone(),
        key: key.into(),
        description: None,
        reason: None,
    };
    let (r3, _) = d.handle(request("A")).unwrap();
    let (r4, _) = d.handle(request("B")).unwrap();
    assert!(d.flow_info(&token_of(&r3).1).is_ok());
    assert!(d.flow_info(&token_of(&r4).1).is_ok());

    // Unlocking through the older link also answers the newer one.
    d.complete_flow(
        &t1,
        FlowCompletion::Unlocked {
            credential_id: CRED.into(),
            prf_output: crypto::b64url(&[1u8; 32]),
            duration_secs: 900,
        },
    )
    .unwrap();
    let (flow2, _) = token_of(&r2);
    let (resp, _) = d.handle(Request::FlowStatus { flow_id: flow2 }).unwrap();
    assert!(matches!(
        resp,
        Response::FlowState {
            state: FlowState::Done { .. }
        }
    ));

    // Beyond the cap, the oldest links are dropped.
    let tokens: Vec<String> = (0..MAX_OPEN_FLOWS + 1)
        .map(|_| token_of(&d.handle(req()).unwrap().0).1)
        .collect();
    assert!(d.flow_info(&tokens[0]).is_err());
    assert!(d.flow_info(&tokens[1]).is_ok());
}

#[test]
fn unlocking_a_version_1_vault_upgrades_it_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let key = crypto::PrivateKey::generate().unwrap();
    let public = key.public_key();
    let prf = [7u8; 32];
    let text = format!(
        "version = 1\nvault_id = \"01OLD\"\nname = \"old\"\npublic_key = \"{}\"\n\n\
         [[passkeys]]\nlabel = \"one\"\ncredential_id = \"{CRED}\"\nprf_salt = \"s1\"\nwrapped_private_key = \"{}\"\n\n\
         [secrets.API_TOKEN]\nvalue = \"{}\"\n",
        crypto::b64(&public),
        crypto::wrap_private_key(&key, &prf, "01OLD", CRED).unwrap(),
        crypto::seal_value(&public, "01OLD", "API_TOKEN", b"tok").unwrap(),
    );
    let path = dir.path().join("secrets.agentpass.toml");
    std::fs::write(&path, text).unwrap();

    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(get(&d, &path, "API_TOKEN").unwrap(), b"tok");
    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(saved.contains("version = 2"), "{saved}");
    assert!(!saved.contains("wrapped_private_key"), "{saved}");

    let d2 = daemon();
    unlock(&d2, &path, &prf, 900).unwrap();
    assert_eq!(get(&d2, &path, "API_TOKEN").unwrap(), b"tok");
}

fn add_paper_key(d: &Daemon, path: &Path, prf: &[u8; 32], label: &str) -> age::x25519::Identity {
    let id = age::x25519::Identity::generate();
    confirm(
        d,
        path,
        prf,
        ConfirmAction::AddRecovery {
            label: label.into(),
            recipient: id.to_public().to_string(),
        },
    )
    .unwrap();
    id
}

fn unlock_paper(d: &Daemon, path: &Path, id: &age::x25519::Identity) -> Result<(), Fail> {
    use age::secrecy::ExposeSecret;
    let secret = id.to_string();
    let bytes = secret.expose_secret().as_bytes();
    let mut buf = SecureBuf::new(bytes.len()).unwrap();
    buf.as_mut_slice().copy_from_slice(bytes);
    d.handle_payload(
        Request::UnlockRecovery {
            vault_path: path.to_owned(),
            duration_secs: 900,
            len: bytes.len(),
        },
        Some(buf),
    )
    .map(|_| ())
}

#[test]
fn a_paper_key_unlocks_and_removing_it_rotates_the_vault_key() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_secret("TOKEN", b"s3cr3t", None).unwrap();
    v.save().unwrap();

    unlock(&d, &path, &prf, 900).unwrap();
    let paper = add_paper_key(&d, &path, &prf, "Safe");
    assert_eq!(Vault::load(&path).unwrap().file.recovery[0].label, "Safe");
    let before = std::fs::read_to_string(&path).unwrap();

    let d2 = daemon();
    let stranger = age::x25519::Identity::generate();
    assert_eq!(
        unlock_paper(&d2, &path, &stranger).unwrap_err().code,
        ErrorCode::Invalid
    );
    unlock_paper(&d2, &path, &paper).unwrap();
    assert_eq!(get(&d2, &path, "TOKEN").unwrap(), b"s3cr3t");

    confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::RemoveKey {
            passkey: None,
            recovery: Some("Safe".into()),
        },
    )
    .unwrap();
    let after = std::fs::read_to_string(&path).unwrap();
    assert_ne!(before, after);
    assert!(Vault::load(&path).unwrap().file.recovery.is_empty());
    assert_eq!(get(&d, &path, "TOKEN").unwrap(), b"s3cr3t");
    assert_eq!(
        unlock_paper(&daemon(), &path, &paper).unwrap_err().code,
        ErrorCode::Invalid
    );
    unlock(&daemon(), &path, &prf, 900).unwrap();
}

#[test]
fn removing_the_last_way_in_is_refused_and_names_must_be_unique() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let remove = |name: &str| ConfirmAction::RemoveKey {
        passkey: Some(name.into()),
        recovery: None,
    };
    let e = confirm(&d, &path, &prf, remove("YubiKey")).unwrap_err();
    assert_eq!(e.code, ErrorCode::Invalid, "{}", e.message);
    let e = confirm(&d, &path, &prf, remove("Nope")).unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert!(Vault::load(&path).unwrap().file.passkeys.len() == 1);

    let labels = [
        ("A".to_string(), "01ABCDEFGH".to_string()),
        ("A".into(), "01XYZ".into()),
    ];
    assert_eq!(
        find_one(labels.iter().map(|(a, b)| (a, b)), "A", "key")
            .unwrap_err()
            .code,
        ErrorCode::Invalid
    );
    assert_eq!(
        find_one(labels.iter().map(|(a, b)| (a, b)), "01ABCDEF", "key").unwrap(),
        0
    );
    assert_eq!(
        find_one(labels.iter().map(|(a, b)| (a, b)), "01XYZ", "key").unwrap(),
        1
    );
    assert_eq!(
        find_one(labels.iter().map(|(a, b)| (a, b)), "01X", "key")
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
}

#[test]
fn items_closed_to_agents_open_only_with_a_passkey_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_meta(
        "visa",
        vault::ItemMeta {
            kind: Some(vault::ItemType::Card),
            ..Default::default()
        },
    )
    .unwrap();
    v.set_field("visa", "number", b"4111").unwrap();
    v.set_secret("TOKEN", b"tok", None).unwrap();
    v.save().unwrap();
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(
        get(&d, &path, "visa").unwrap_err().code,
        ErrorCode::Declined
    );

    // Editing the file to open the item changes nothing: the access is
    // sealed into the value.
    let mut v = Vault::load(&path).unwrap();
    v.file.secrets.get_mut("visa").unwrap().agents = Some(vault::AgentAccess::Use);
    v.save().unwrap();
    assert_eq!(
        get(&d, &path, "visa").unwrap_err().code,
        ErrorCode::Declined
    );
    // Neither does a grant for another item, or a made-up one.
    let other = confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::Reveal {
            key: "TOKEN".into(),
        },
    )
    .unwrap();
    assert_eq!(
        get_granted(&d, &path, "visa", &other).unwrap_err().code,
        ErrorCode::Declined
    );
    assert_eq!(
        get_granted(&d, &path, "visa", "made-up").unwrap_err().code,
        ErrorCode::Declined
    );

    // A confirmed reveal hands it out for a while, also while locked.
    let grant = confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::Reveal { key: "visa".into() },
    )
    .unwrap();
    assert_eq!(get_granted(&d, &path, "visa", &grant).unwrap(), b"4111");
    assert_eq!(get_granted(&d, &path, "visa", &grant).unwrap(), b"4111");
    d.lock_all("test");
    assert!(
        get_granted(&d, &path, "visa", &grant).is_err(),
        "lock ends grants"
    );
    let grant = confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::Reveal { key: "visa".into() },
    )
    .unwrap();
    assert_eq!(get_granted(&d, &path, "visa", &grant).unwrap(), b"4111");
    for g in d.lock_state().grants.values_mut() {
        g.expires = Instant::now();
    }
    d.reap();
    assert!(
        get_granted(&d, &path, "visa", &grant).is_err(),
        "grants expire"
    );

    // An export grant covers every item.
    let export = confirm(&d, &path, &prf, ConfirmAction::Export).unwrap();
    assert_eq!(get_granted(&d, &path, "visa", &export).unwrap(), b"4111");
    assert_eq!(get_granted(&d, &path, "TOKEN", &export).unwrap(), b"tok");

    // Opening the item for agents takes a confirmation, which reseals it.
    confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::OpenItem {
            key: "visa".into(),
            access: None,
        },
    )
    .unwrap();
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(get(&d, &path, "visa").unwrap(), b"4111");
    assert_eq!(
        Vault::load(&path).unwrap().file.secrets["visa"].agents,
        Some(vault::AgentAccess::Use)
    );
}

#[test]
fn closing_an_item_holds_and_a_declined_confirmation_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_secret("TOKEN", b"tok", None).unwrap();
    v.set_meta(
        "TOKEN",
        vault::ItemMeta {
            agents: Some(vault::AgentAccess::None),
            ..Default::default()
        },
    )
    .unwrap();
    v.save().unwrap();
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(
        get(&d, &path, "TOKEN").unwrap_err().code,
        ErrorCode::Declined
    );
    // Unlocking resealed it closed, so declaring it open again does not help.
    let mut v = Vault::load(&path).unwrap();
    v.file.secrets.get_mut("TOKEN").unwrap().agents = None;
    v.save().unwrap();
    assert_eq!(
        get(&d, &path, "TOKEN").unwrap_err().code,
        ErrorCode::Declined
    );

    let (resp, _) = d
        .handle(Request::Confirm {
            vault_path: path.clone(),
            action: ConfirmAction::VaultInfo {
                scope: Some(vault::Scope::Private),
                owners: vec!["leonard".into()],
            },
        })
        .unwrap();
    let (flow_id, token) = token_of(&resp);
    assert_eq!(
        d.complete_flow(&token, FlowCompletion::Declined)
            .unwrap_err()
            .code,
        ErrorCode::Declined
    );
    let (resp, _) = d.handle(Request::FlowStatus { flow_id }).unwrap();
    assert!(matches!(
        resp,
        Response::FlowState {
            state: FlowState::Failed { .. }
        }
    ));
    assert!(Vault::load(&path).unwrap().file.owners.is_empty());
    confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::VaultInfo {
            scope: Some(vault::Scope::Private),
            owners: vec!["leonard".into()],
        },
    )
    .unwrap();
    let v = Vault::load(&path).unwrap();
    assert_eq!(v.file.owners, vec!["leonard".to_owned()]);
    assert_eq!(v.file.scope, Some(vault::Scope::Private));
}

fn verify(d: &Daemon, path: &Path) -> (bool, Vec<String>) {
    let (resp, _) = d
        .handle(Request::Verify {
            vault_path: path.to_owned(),
        })
        .unwrap();
    let Response::Verified {
        vault_signed,
        unverified,
    } = resp
    else {
        panic!("expected Verified")
    };
    (vault_signed, unverified)
}

#[test]
fn edits_by_hand_wait_for_a_person_to_accept_them() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [6u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(verify(&d, &path), (true, vec![]));

    // A paper key added to the file by hand gets nothing re-encrypted to it.
    let stranger = age::x25519::Identity::generate();
    let mut v = Vault::load(&path).unwrap();
    v.file.recovery.push(vault::RecoveryEntry {
        label: "mine".into(),
        recipient: stranger.to_public().to_string(),
        created: None,
    });
    // A card stored without the key.
    v.set_meta(
        "card",
        vault::ItemMeta {
            kind: Some(vault::ItemType::Card),
            url: Some("https://shop.example".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v.set_field("card", "number", b"4111").unwrap();
    v.save().unwrap();
    d.handle(Request::Settle {
        vault_path: path.clone(),
    })
    .unwrap();
    assert_eq!(verify(&d, &path), (false, vec!["card".to_owned()]));
    let e = confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::AddRecovery {
            label: "safe".into(),
            recipient: age::x25519::Identity::generate().to_public().to_string(),
        },
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::Invalid);
    d.lock_all("test");
    assert!(unlock_paper(&d, &path, &stranger).is_err());

    // Accepting needs no unlock: the passkey of the confirmation opens the key.
    confirm(&d, &path, &prf, ConfirmAction::AcceptVault).unwrap();
    confirm(&d, &path, &prf, ConfirmAction::AcceptItems { keys: vec![] }).unwrap();
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(verify(&d, &path), (true, vec![]));
}

#[test]
fn a_new_item_is_saved_without_a_passkey_and_touches_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = daemon();
    d.known = Some(dir.path().join("config"));
    let prf = [8u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let shown = path.display().to_string();
    let login = |key: &str, value: &str| {
        vec![
            proto::EditOp::Meta {
                key: key.into(),
                kind: Some("login".into()),
                description: None,
                url: Some("https://github.com".into()),
                username: Some("leo".into()),
                labels: None,
            },
            proto::EditOp::Field {
                key: key.into(),
                field: "password".into(),
                value: Some(value.into()),
            },
        ]
    };

    // Locked: stored, sealed, and ready to fill after the next unlock.
    let saved = d.create_item(&shown, login("web/one", "pw-one")).unwrap();
    assert!(
        saved.message.contains("after the next unlock"),
        "{}",
        saved.message
    );
    assert_eq!(saved.vault.secrets.len(), 1);
    assert!(get(&d, &path, "web/one").is_err(), "the vault stays locked");
    let before = std::fs::read_to_string(&path).unwrap();
    assert!(!before.contains("pw-one"));

    // Whatever could change or read a stored item is refused, and the file stays as it was.
    let field = |key: &str, value: Option<&str>| proto::EditOp::Field {
        key: key.into(),
        field: "password".into(),
        value: value.map(Into::into),
    };
    let mut two = login("web/two", "x");
    two.push(field("web/one", Some("evil")));
    for ops in [
        login("web/one", "evil"),
        vec![field("web/one", Some("evil"))],
        vec![field("web/one", None)],
        two,
        vec![proto::EditOp::Delete {
            key: "web/one".into(),
        }],
        vec![proto::EditOp::Rename {
            from: "web/one".into(),
            to: "web/two".into(),
        }],
        vec![proto::EditOp::Put {
            key: "web/one".into(),
            value: Some("evil".into()),
            description: None,
        }],
        login("web/two", ""),
        login("web/two", "x")[..1].to_vec(),
        vec![],
    ] {
        assert!(d.create_item(&shown, ops).is_err());
    }
    assert!(d
        .create_item("/elsewhere.agentpass.toml", login("web/two", "x"))
        .is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

    unlock(&d, &path, &prf, 900).unwrap();
    let fill = |key: &str| {
        d.handle(Request::Get {
            vault_path: path.clone(),
            key: key.into(),
            field: None,
            grant: None,
            url: Some("https://github.com/login".into()),
        })
        .map(|(_, s)| s.unwrap().as_slice().to_vec())
    };
    // A login fills into its site; agents do not read it.
    assert_eq!(fill("web/one").unwrap(), b"pw-one");
    assert!(get(&d, &path, "web/one").is_err());

    // Unlocked: signed and ready at once.
    d.create_item(&shown, login("web/two", "pw-two")).unwrap();
    assert_eq!(fill("web/two").unwrap(), b"pw-two");
    // A bank or payment service is closed, also for its own page.
    let mut bank = login("web/bank", "pw-bank");
    if let proto::EditOp::Meta { url, .. } = &mut bank[0] {
        *url = Some("https://www.paypal.com".into());
    }
    d.create_item(&shown, bank).unwrap();
    assert!(get(&d, &path, "web/bank").is_err() && fill("web/bank").is_err());
    let access = Vault::load(&path).unwrap().file.secrets["web/bank"].agent_access();
    assert_eq!(access, vault::AgentAccess::None);
    assert_eq!(verify(&d, &path), (true, vec![]));
}

#[test]
fn an_open_vault_page_opens_again_after_a_reload() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = daemon();
    d.known = Some(dir.path().join("config"));
    let prf = [7u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let token = d.open_vault(&path.display().to_string()).unwrap();
    let is_open = || match d.flow_info(&token).unwrap() {
        proto::FlowInfo::Edit(info) => info.open,
        other => panic!("not an editor: {other:?}"),
    };
    let auth = |prf: &[u8; 32]| {
        d.complete_flow(
            &token,
            FlowCompletion::EditAuth {
                credential_id: CRED.into(),
                prf_output: crypto::b64url(prf),
            },
        )
    };
    let add = |key: &str| {
        d.apply_edit(
            &token,
            vec![proto::EditOp::Field {
                key: key.into(),
                field: "password".into(),
                value: Some("v".into()),
            }],
        )
    };

    assert!(!is_open());
    assert!(auth(&[8u8; 32]).is_err());
    assert!(!is_open(), "a wrong passkey opens nothing");
    auth(&prf).unwrap();
    assert!(is_open());
    add("web/a").unwrap();

    // A page that still shows the passkey button does not dead-end.
    auth(&prf).unwrap();
    assert!(auth(&[8u8; 32]).is_err());
    assert!(is_open(), "a wrong passkey does not close it either");
    add("web/b").unwrap();
}

#[test]
fn the_vault_page_shows_each_field_only_with_a_passkey() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = daemon();
    d.known = Some(dir.path().join("config"));
    let prf = [7u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let shown = path.display().to_string();
    assert_eq!(d.known_vaults().len(), 1);
    assert!(d.open_vault("/elsewhere.agentpass.toml").is_err());
    let token = d.open_vault(&shown).unwrap();

    let reveal = |prf: &[u8; 32], key: &str, field: &str, code: bool| {
        d.reveal(
            &token,
            proto::RevealRequest {
                key: key.into(),
                field: field.into(),
                credential_id: CRED.into(),
                prf_output: crypto::b64url(prf),
                code,
            },
        )
    };
    assert!(
        reveal(&prf, "web/GitHub", "password", false).is_err(),
        "editor not open yet"
    );
    d.complete_flow(
        &token,
        FlowCompletion::EditAuth {
            credential_id: CRED.into(),
            prf_output: crypto::b64url(&prf),
        },
    )
    .unwrap();
    let edit = |k: &str, f: &str, v: &str| proto::EditOp::Field {
        key: k.into(),
        field: f.into(),
        value: Some(v.into()),
    };
    let result = d
        .apply_edit(
            &token,
            vec![
                proto::EditOp::Meta {
                    key: "web/GitHub".into(),
                    kind: Some("login".into()),
                    description: None,
                    url: Some("https://github.com".into()),
                    username: Some("leo".into()),
                    labels: None,
                },
                edit("web/GitHub", "password", "hunter2"),
                edit("web/GitHub", "totp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ],
        )
        .unwrap();
    let item = &result.vault.secrets[0];
    // The list of all sources shows the new login from its metadata, without a value.
    let listed = &d.known_vaults()[0].secrets;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].username.as_deref(), Some("leo"));
    assert_eq!(listed[0].agents.as_deref(), Some("fill"));
    assert_eq!(item.kind.as_deref(), Some("login"));
    assert_eq!(item.username.as_deref(), Some("leo"));
    assert_eq!(item.fields, vec!["password", "totp"]);
    assert_eq!(item.agents.as_deref(), Some("fill"));

    assert!(
        reveal(&[8u8; 32], "web/GitHub", "password", false).is_err(),
        "wrong passkey"
    );
    let shown = reveal(&prf, "web/GitHub", "password", false).unwrap();
    assert_eq!(shown.value, "hunter2");
    assert_eq!(shown.valid_secs, None);
    let code = reveal(&prf, "web/GitHub", "totp", true).unwrap();
    assert_eq!(code.value.len(), 6);
    assert!(code.valid_secs.is_some_and(|s| (1..=30).contains(&s)));
    assert!(reveal(&prf, "web/GitHub", "nope", false).is_err());

    // Autofill: only signed logins for the page's site, values only there.
    unlock(&d, &path, &prf, 900).unwrap();
    let logins = |url: &str| match d.handle(Request::Logins { url: url.into() }).unwrap().0 {
        Response::Logins { logins } => logins,
        other => panic!("{other:?}"),
    };
    let found = logins("https://gist.github.com/new");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].key, "web/GitHub");
    assert_eq!(found[0].username.as_deref(), Some("leo"));
    assert!(found[0].password && found[0].totp && found[0].agents);
    assert!(logins("https://github.com.evil.example/").is_empty());
    let fill = |url: &str| {
        d.handle(Request::Get {
            vault_path: path.clone(),
            key: "web/GitHub".into(),
            field: Some("password".into()),
            grant: None,
            url: Some(url.into()),
        })
        .map(|(_, s)| s.unwrap().as_slice().to_vec())
    };
    assert_eq!(fill("https://github.com/login").unwrap(), b"hunter2");
    assert_eq!(
        fill("https://evil.example/").unwrap_err().code,
        ErrorCode::Declined
    );
    // Pointing the login at another site by editing the file breaks its
    // signature: it is neither offered nor filled there.
    let mut raw = std::fs::read_to_string(&path).unwrap();
    raw = raw.replace("https://github.com", "https://evil.example");
    std::fs::write(&path, raw).unwrap();
    assert!(logins("https://evil.example/").is_empty());
    assert_eq!(
        fill("https://evil.example/").unwrap_err().code,
        ErrorCode::Declined
    );
}

#[test]
fn the_emergency_export_opens_with_a_paper_key_and_keepass() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_secret("TOKEN", b"s3cr3t", None).unwrap();
    v.save().unwrap();
    let out = dir.path().join("demo.kdbx.age");
    let export = |d: &Daemon, out: &Path| {
        d.handle(Request::BackupExport {
            vault_path: path.clone(),
            out: out.to_owned(),
        })
    };
    assert_eq!(
        export(&d, &out).unwrap_err().code,
        ErrorCode::Invalid,
        "no paper key"
    );
    let paper = add_paper_key(&d, &path, &prf, "Safe");
    assert_eq!(export(&d, &out).unwrap_err().code, ErrorCode::Locked);
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(
        export(&d, &dir.path().join("demo.kdbx")).unwrap_err().code,
        ErrorCode::Invalid
    );
    let (resp, _) = export(&d, &out).unwrap();
    assert!(matches!(resp, Response::BackupExported { items: 1 }));

    let armored = std::fs::read(&out).unwrap();
    let decrypt = |id: &dyn age::Identity| {
        let reader = age::armor::ArmoredReader::new(&armored[..]);
        let mut r = age::Decryptor::new(reader)
            .unwrap()
            .decrypt(std::iter::once(id))?;
        let mut kdbx = Vec::new();
        r.read_to_end(&mut kdbx).unwrap();
        Ok::<_, age::DecryptError>(kdbx)
    };
    assert!(decrypt(&age::x25519::Identity::generate()).is_err());
    let kdbx = decrypt(&paper).unwrap();
    let db = keepass::Database::open(
        &mut &kdbx[..],
        keepass::DatabaseKey::new().with_password(crate::backup::EMERGENCY_KDBX_PASSWORD),
    )
    .unwrap();
    let entry = db.iter_all_entries().next().unwrap();
    assert_eq!(entry.get_title(), Some("TOKEN"));
    assert_eq!(entry.get_password(), Some("s3cr3t"));

    // A paper key added by editing the file gets nothing.
    let mut v = Vault::load(&path).unwrap();
    v.file.recovery.push(vault::RecoveryEntry {
        label: "planted".into(),
        recipient: age::x25519::Identity::generate().to_public().to_string(),
        created: None,
    });
    v.save().unwrap();
    assert_eq!(export(&d, &out).unwrap_err().code, ErrorCode::Invalid);
}

#[test]
fn backup_copies_exports_commits_and_pushes() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_secret("TOKEN", b"s3cr3t", None).unwrap();
    v.save().unwrap();
    add_paper_key(&d, &path, &prf, "Safe");

    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let remote = dir.path().join("remote.git");
    git(&["init", "--quiet", "--bare", remote.to_str().unwrap()]);
    let backup = dir.path().join("backup");
    let opts = crate::backup::BackupOptions {
        dir: backup.clone(),
        include: vec![],
        export_every: Duration::from_secs(7 * 24 * 3600),
    };
    let export = |vault: &Path, out: &Path| {
        d.handle(Request::BackupExport {
            vault_path: vault.to_owned(),
            out: out.to_owned(),
        })
        .map(|_| ())
        .map_err(|f| {
            crate::ipc::DaemonError {
                code: f.code,
                message: f.message,
            }
            .into()
        })
    };
    let run = || crate::backup::run_backup_with(&opts, vec![path.clone()], &export);

    // Locked and never exported: copied and ok, the export waits for
    // the next unlock.
    let s = run();
    assert!(s.ok, "{s:?}");
    assert!(s.vaults[0].error.is_none(), "{s:?}");
    assert!(s.vaults[0].export.is_none(), "{s:?}");
    assert!(
        s.vaults[0]
            .export_note
            .as_deref()
            .unwrap()
            .contains("next unlock"),
        "{s:?}"
    );
    assert!(backup.join(&s.vaults[0].file).exists());

    git(&[
        "-C",
        backup.to_str().unwrap(),
        "remote",
        "add",
        "origin",
        remote.to_str().unwrap(),
    ]);
    unlock(&d, &path, &prf, 900).unwrap();
    let s = run();
    assert!(s.ok, "{s:?}");
    assert_eq!(s.remotes.len(), 1);
    assert_eq!(s.last_ok_at.as_deref(), Some(s.checked_at.as_str()));
    let files = git(&[
        "-C",
        remote.to_str().unwrap(),
        "ls-tree",
        "-r",
        "--name-only",
        "main",
    ]);
    let export_file = s.vaults[0].export.clone().unwrap();
    assert!(files.lines().any(|f| f == export_file), "{files}");
    assert!(files.lines().any(|f| f == s.vaults[0].file), "{files}");
    assert!(!files.contains("status.json"));
    let status: crate::backup::BackupStatus =
        serde_json::from_slice(&std::fs::read(backup.join("status.json")).unwrap()).unwrap();
    assert_eq!(status, s);

    // Nothing changed: no new commit, the export is not due.
    let count = || {
        git(&[
            "-C",
            remote.to_str().unwrap(),
            "rev-list",
            "--count",
            "main",
        ])
    };
    let before = count();
    let s = run();
    assert!(s.ok, "{s:?}");
    assert_eq!(count(), before);
}

#[test]
fn backup_names_a_missing_paper_key_and_skips_an_empty_vault() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    for sub in ["empty", "full"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    let empty = setup_vault(&d, &dir.path().join("empty"), &prf);
    let full = setup_vault(&d, &dir.path().join("full"), &prf);
    let mut v = Vault::load(&full).unwrap();
    v.set_secret("TOKEN", b"s3cr3t", None).unwrap();
    v.save().unwrap();

    let backup = dir.path().join("backup");
    let opts = crate::backup::BackupOptions {
        dir: backup.clone(),
        include: vec![],
        export_every: Duration::from_secs(7 * 24 * 3600),
    };
    // As without a daemon: every export fails.
    let no_daemon = |_: &Path, _: &Path| -> anyhow::Result<()> {
        anyhow::bail!("the agentpass daemon is not running")
    };
    let s = crate::backup::run_backup_with(&opts, vec![empty.clone(), full.clone()], &no_daemon);
    assert!(!s.ok, "{s:?}");
    let (e, f) = (&s.vaults[0], &s.vaults[1]);
    assert_eq!(e.items, Some(0));
    assert!(e.error.is_none() && e.export.is_none(), "{e:?}");
    assert!(
        e.export_note.as_deref().unwrap().contains("no items"),
        "{e:?}"
    );
    assert_eq!(f.items, Some(1));
    let error = f.error.as_deref().unwrap();
    assert!(
        error.contains("no paper key") && error.contains("agentpass recovery add"),
        "{error}"
    );
    assert!(!error.contains("unlocked"), "{error}");

    // With only the empty vault, the backup is ok.
    let s = crate::backup::run_backup_with(&opts, vec![empty], &no_daemon);
    assert!(s.ok, "{s:?}");
}

fn get_at(d: &Daemon, path: &Path, key: &str, field: &str, url: &str) -> Result<Vec<u8>, Fail> {
    d.handle(Request::Get {
        vault_path: path.to_owned(),
        key: key.into(),
        field: Some(field.into()),
        grant: None,
        url: Some(url.into()),
    })
    .map(|(_, s)| s.unwrap().as_slice().to_vec())
}

#[test]
fn fill_items_reach_only_their_site_and_narrowing_needs_no_passkey() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_field("github", "password", b"pw").unwrap();
    v.set_meta(
        "github",
        vault::ItemMeta {
            kind: Some(vault::ItemType::Login),
            url: Some("https://github.com".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v.save().unwrap();
    unlock(&d, &path, &prf, 900).unwrap();
    assert_eq!(
        get_at(&d, &path, "github", "password", "https://github.com/login").unwrap(),
        b"pw"
    );

    let narrow = |access| {
        d.handle(Request::Narrow {
            vault_path: path.clone(),
            key: "github".into(),
            access,
        })
    };
    narrow(vault::AgentAccess::Fill).unwrap();
    assert_eq!(
        Vault::load(&path).unwrap().file.secrets["github"].agents,
        Some(vault::AgentAccess::Fill)
    );
    // Reading it is gone; filling it into its own site stays.
    let read = d.handle(Request::Get {
        vault_path: path.clone(),
        key: "github".into(),
        field: Some("password".into()),
        grant: None,
        url: None,
    });
    assert_eq!(read.unwrap_err().code, ErrorCode::Declined);
    assert_eq!(
        get_at(&d, &path, "github", "password", "https://github.com/login").unwrap(),
        b"pw"
    );
    assert!(get_at(&d, &path, "github", "password", "https://evil.example/").is_err());
    // Declaring it open again in the file does not widen it.
    let mut v = Vault::load(&path).unwrap();
    v.file.secrets.get_mut("github").unwrap().agents = Some(vault::AgentAccess::Use);
    v.save().unwrap();
    assert!(get(&d, &path, "github").is_err());
    // Widening through the daemon is refused; it needs a passkey.
    let mut v = Vault::load(&path).unwrap();
    v.file.secrets.get_mut("github").unwrap().agents = Some(vault::AgentAccess::Fill);
    v.save().unwrap();
    assert_eq!(
        narrow(vault::AgentAccess::Use).unwrap_err().code,
        ErrorCode::Declined
    );
    confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::OpenItem {
            key: "github".into(),
            access: Some(vault::AgentAccess::Use),
        },
    )
    .unwrap();
    let read = d.handle(Request::Get {
        vault_path: path.clone(),
        key: "github".into(),
        field: Some("password".into()),
        grant: None,
        url: None,
    });
    assert!(read.is_ok());
    narrow(vault::AgentAccess::None).unwrap();
    assert!(get_at(&d, &path, "github", "password", "https://github.com/login").is_err());
}

/// Logins imported closed to agents, one with the address it had years ago.
fn closed_logins(path: &Path) {
    let mut v = Vault::load(path).unwrap();
    for (key, url) in [
        ("forum", Some("https://forum.example")),
        ("mail", Some("https://old-mail.example")),
        ("note", None),
    ] {
        v.set_meta(
            key,
            vault::ItemMeta {
                kind: Some(vault::ItemType::Login),
                url: url.map(Into::into),
                agents: Some(vault::AgentAccess::None),
                ..Default::default()
            },
        )
        .unwrap();
        v.set_field(key, "password", key.as_bytes()).unwrap();
    }
    v.save().unwrap();
}

fn set_access(items: &[(&str, Option<&str>)], access: vault::AgentAccess) -> ConfirmAction {
    ConfirmAction::SetAccess {
        items: items
            .iter()
            .map(|(key, url)| ipc::AccessChange {
                key: (*key).into(),
                url: url.map(Into::into),
            })
            .collect(),
        access,
    }
}

#[test]
fn one_passkey_opens_many_logins_and_corrects_a_site() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    closed_logins(&path);
    unlock(&d, &path, &prf, 900).unwrap();
    let forum = "https://forum.example/login";
    let mail = "https://new-mail.example/";
    assert!(get_at(&d, &path, "forum", "password", forum).is_err());

    let action = set_access(
        &[("forum", None), ("mail", Some(mail))],
        vault::AgentAccess::Fill,
    );
    let (resp, _) = d
        .handle(Request::Confirm {
            vault_path: path.clone(),
            action,
        })
        .unwrap();
    let (_, token) = token_of(&resp);
    let proto::FlowInfo::Confirm(info) = d.flow_info(&token).unwrap() else {
        panic!("expected a confirmation")
    };
    let detail = info.detail.unwrap();
    assert!(
        detail.contains("forum: https://forum.example")
            && detail.contains("(new site, was https://old-mail.example"),
        "{detail}"
    );
    // Asking alone changes nothing.
    let before = Vault::load(&path).unwrap();
    assert_eq!(
        before.file.secrets["mail"].url.as_deref(),
        Some("https://old-mail.example")
    );
    assert!(get_at(&d, &path, "forum", "password", forum).is_err());

    // A site swapped in the file while the page is open is not confirmed.
    let mut v = Vault::load(&path).unwrap();
    v.file.secrets.get_mut("forum").unwrap().url = Some("https://evil.example".into());
    v.save().unwrap();
    d.complete_flow(
        &token,
        FlowCompletion::Confirmed {
            credential_id: CRED.into(),
            prf_output: crypto::b64url(&prf),
        },
    )
    .unwrap();
    assert_eq!(
        get_at(&d, &path, "forum", "password", forum).unwrap(),
        b"forum"
    );
    assert_eq!(
        get_at(&d, &path, "mail", "password", mail).unwrap(),
        b"mail"
    );
    for wrong in ["https://evil.example/", "https://old-mail.example/"] {
        assert!(get_at(&d, &path, "forum", "password", wrong).is_err());
        assert!(get_at(&d, &path, "mail", "password", wrong).is_err());
    }
    // Filling is not reading.
    assert!(d
        .handle(Request::Get {
            vault_path: path.clone(),
            key: "forum".into(),
            field: Some("password".into()),
            grant: None,
            url: None,
        })
        .is_err());
}

#[test]
fn a_bulk_change_names_real_items_with_a_site() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    closed_logins(&path);
    let fill = vault::AgentAccess::Fill;
    let ask = |items: &[(&str, Option<&str>)]| {
        d.handle(Request::Confirm {
            vault_path: path.clone(),
            action: set_access(items, fill),
        })
        .map(|_| ())
        .map_err(|e| e.code)
    };
    assert_eq!(ask(&[("nope", None)]), Err(ErrorCode::NotFound));
    for bad in [
        &[][..],
        &[("forum", None), ("forum", None)][..],
        &[("note", None)][..],
        &[("mail", Some("not a site"))][..],
        &[("mail", Some("https://a.example/\nforum: x"))][..],
    ] {
        assert!(ask(bad).is_err(), "{bad:?}");
    }
    assert_eq!(ask(&[("forum", None)]), Ok(()));
}

#[test]
fn a_mandate_fills_the_card_on_its_site_for_its_payments_only() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    let mut v = Vault::load(&path).unwrap();
    v.set_meta(
        "visa",
        vault::ItemMeta {
            kind: Some(vault::ItemType::Card),
            ..Default::default()
        },
    )
    .unwrap();
    v.set_field("visa", "number", b"4111").unwrap();
    v.set_field("visa", "cvc", b"123").unwrap();
    v.set_secret("TOKEN", b"tok", None).unwrap();
    v.save().unwrap();
    unlock(&d, &path, &prf, 900).unwrap();
    let checkout = "https://pay.shop.example/checkout";
    assert_eq!(
        get_at(&d, &path, "visa", "number", checkout)
            .unwrap_err()
            .code,
        ErrorCode::Declined
    );

    let mandate = |uses, site: &str| ConfirmAction::Mandate {
        key: "visa".into(),
        site: site.into(),
        max_amount: Some("50 EUR".into()),
        uses,
        valid_secs: 3600,
        purpose: Some("domain".into()),
    };
    // Only cards, real sites and bounded uses.
    for bad in [
        ConfirmAction::Mandate {
            key: "TOKEN".into(),
            site: "shop.example".into(),
            max_amount: None,
            uses: 1,
            valid_secs: 60,
            purpose: None,
        },
        mandate(0, "shop.example"),
        mandate(MANDATE_MAX_USES + 1, "shop.example"),
        mandate(1, "not a site"),
    ] {
        assert!(confirm(&d, &path, &prf, bad).is_err());
    }
    let id = confirm(&d, &path, &prf, mandate(1, "shop.example")).unwrap();
    let (resp, _) = d.handle(Request::Mandates).unwrap();
    let Response::Mandates { mandates } = resp else {
        panic!()
    };
    assert_eq!(mandates.len(), 1);
    assert_eq!(mandates[0].id, id);
    assert_eq!(mandates[0].uses_left, 1);

    // Another site gets nothing, a read without a page neither.
    assert!(get_at(&d, &path, "visa", "number", "https://evil.example/").is_err());
    assert!(get(&d, &path, "visa").is_err());
    // One payment: number and cvc, the cvc again, then the number is spent.
    assert_eq!(
        get_at(&d, &path, "visa", "number", checkout).unwrap(),
        b"4111"
    );
    assert_eq!(get_at(&d, &path, "visa", "cvc", checkout).unwrap(), b"123");
    assert!(get_at(&d, &path, "visa", "number", checkout).is_err());
    assert_eq!(get_at(&d, &path, "visa", "cvc", checkout).unwrap(), b"123");

    // Revoking ends it at once; an unknown id is not found.
    let id = confirm(&d, &path, &prf, mandate(3, "shop.example")).unwrap();
    assert!(get_at(&d, &path, "visa", "number", checkout).is_ok());
    d.handle(Request::Revoke { id: id.clone() }).unwrap();
    assert!(get_at(&d, &path, "visa", "number", checkout).is_err());
    assert_eq!(
        d.handle(Request::Revoke { id }).unwrap_err().code,
        ErrorCode::NotFound
    );

    // Expiry and locking end mandates too.
    confirm(&d, &path, &prf, mandate(3, "shop.example")).unwrap();
    for g in d.lock_state().grants.values_mut() {
        g.expires = Instant::now();
    }
    d.reap();
    assert!(get_at(&d, &path, "visa", "number", checkout).is_err());
    confirm(&d, &path, &prf, mandate(3, "shop.example")).unwrap();
    d.lock_all("test");
    assert!(get_at(&d, &path, "visa", "number", checkout).is_err());
}

#[test]
fn moving_an_item_between_vaults_keeps_its_access() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [42u8; 32];
    std::fs::create_dir(dir.path().join("a")).unwrap();
    std::fs::create_dir(dir.path().join("b")).unwrap();
    let a = setup_vault(&d, &dir.path().join("a"), &prf);
    let b = setup_vault(&d, &dir.path().join("b"), &prf);
    let mut v = Vault::load(&a).unwrap();
    v.set_secret("TOKEN", b"tok", None).unwrap();
    v.set_meta(
        "visa",
        vault::ItemMeta {
            kind: Some(vault::ItemType::Card),
            ..Default::default()
        },
    )
    .unwrap();
    v.set_field("visa", "number", b"4111").unwrap();
    v.save().unwrap();
    unlock(&d, &a, &prf, 900).unwrap();
    let mv = |key: &str, to: &str, grant: Option<String>| {
        d.handle(Request::Move {
            from_vault: a.clone(),
            from_key: key.into(),
            to_vault: b.clone(),
            to_key: to.into(),
            grant,
        })
    };
    assert_eq!(
        mv("TOKEN", "TOKEN", None).unwrap_err().code,
        ErrorCode::Locked
    );
    unlock(&d, &b, &prf, 900).unwrap();
    mv("TOKEN", "api/TOKEN", None).unwrap();
    assert!(!Vault::load(&a).unwrap().file.secrets.contains_key("TOKEN"));
    assert_eq!(get(&d, &b, "api/TOKEN").unwrap(), b"tok");

    // A closed card needs a confirmed reveal and stays closed there.
    assert_eq!(
        mv("visa", "visa", None).unwrap_err().code,
        ErrorCode::Declined
    );
    let grant = confirm(&d, &a, &prf, ConfirmAction::Reveal { key: "visa".into() }).unwrap();
    mv("visa", "visa", Some(grant)).unwrap();
    assert!(get(&d, &b, "visa").is_err());
    assert_eq!(
        Vault::load(&b).unwrap().file.secrets["visa"].agent_access(),
        vault::AgentAccess::None
    );
    let grant = confirm(&d, &b, &prf, ConfirmAction::Reveal { key: "visa".into() }).unwrap();
    assert_eq!(get_granted(&d, &b, "visa", &grant).unwrap(), b"4111");
}

fn put(path: &Path, key: &str, value: &[u8]) {
    let mut v = Vault::load(path).unwrap();
    v.set_secret(key, value, None).unwrap();
    v.save().unwrap();
}

fn is_member(path: &Path, recipient: &str) -> bool {
    Vault::load(path).unwrap().member(recipient).is_some()
}

#[test]
fn a_passkey_unlock_creates_the_identity_which_then_opens_every_member_vault() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    let mut d = daemon();
    d.known = Some(config.clone());
    let (prf_a, prf_b) = ([1u8; 32], [2u8; 32]);
    std::fs::create_dir_all(dir.path().join("a")).unwrap();
    std::fs::create_dir_all(dir.path().join("b")).unwrap();
    let a = setup_vault(&d, &dir.path().join("a"), &prf_a);
    let b = setup_vault(&d, &dir.path().join("b"), &prf_b);
    put(&a, "A", b"alpha");
    put(&b, "B", b"beta");

    // The first passkey unlock creates the identity and adds it to the vault.
    assert!(Identity::load_from(&config).unwrap().is_none());
    unlock(&d, &a, &prf_a, 900).unwrap();
    let id = Identity::load_from(&config).unwrap().unwrap();
    assert_eq!(id.file.keys.len(), 1);
    assert!(is_member(&a, &id.file.recipient));
    assert!(!is_member(&b, &id.file.recipient));

    // Another passkey (another PRF salt) is learned while the identity is open.
    unlock(&d, &b, &prf_b, 900).unwrap();
    let id = Identity::load_from(&config).unwrap().unwrap();
    assert_eq!(id.file.keys.len(), 2);
    assert!(is_member(&b, &id.file.recipient));

    // Locking forgets the identity too.
    d.handle(Request::Lock { vault_path: None }).unwrap();
    assert!(d.lock_state().identity.is_none());
    let (resp, _) = d
        .handle(Request::Unlock {
            vault_path: b.clone(),
            suggest_secs: None,
        })
        .unwrap();
    assert!(matches!(resp, Response::FlowStarted { .. }));

    // One passkey unlock now opens both vaults.
    let message = unlock(&d, &a, &prf_a, 900).unwrap();
    assert!(message.contains("one more vault"), "{message}");
    assert_eq!(get(&d, &b, "B").unwrap(), b"beta");

    // With the identity held, unlocking a member vault needs no passkey.
    d.handle(Request::Lock {
        vault_path: Some(b.clone()),
    })
    .unwrap();
    let (resp, _) = d
        .handle(Request::Unlock {
            vault_path: b.clone(),
            suggest_secs: None,
        })
        .unwrap();
    assert!(matches!(resp, Response::Ok));
    assert_eq!(get(&d, &b, "B").unwrap(), b"beta");

    // The vaults stay readable for every key they had before.
    unlock(&daemon(), &b, &prf_b, 900).unwrap();
}

#[test]
fn a_paper_key_of_the_identity_opens_the_member_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    let mut d = daemon();
    d.known = Some(config.clone());
    let prf = [5u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    put(&path, "TOKEN", b"s3cr3t");

    let paper = age::x25519::Identity::generate();
    let add = Request::IdentityAddKey {
        label: "Safe".into(),
        recipient: paper.to_public().to_string(),
    };
    assert_eq!(
        d.handle(add.clone()).unwrap_err().code,
        ErrorCode::Locked,
        "the identity must be open"
    );
    unlock(&d, &path, &prf, 900).unwrap();
    d.handle(add).unwrap();
    let id = Identity::load_from(&config).unwrap().unwrap();
    assert!(id.has_key(&paper.to_public().to_string()));
    assert!(Vault::load(&path).unwrap().file.recovery.is_empty());

    let mut d2 = daemon();
    d2.known = Some(config);
    assert_eq!(
        unlock_paper(&d2, &path, &age::x25519::Identity::generate())
            .unwrap_err()
            .code,
        ErrorCode::Invalid
    );
    unlock_paper(&d2, &path, &paper).unwrap();
    assert_eq!(get(&d2, &path, "TOKEN").unwrap(), b"s3cr3t");
}

#[test]
fn members_are_added_by_recipient_and_removing_one_rotates_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon();
    let prf = [9u8; 32];
    let path = setup_vault(&d, dir.path(), &prf);
    put(&path, "TOKEN", b"s3cr3t");
    unlock(&d, &path, &prf, 900).unwrap();

    let philipp = PrivateKey::generate().unwrap();
    let philipp_id = crypto::person_identity(&philipp).unwrap();
    let recipient = philipp_id.to_public().to_string();
    let bad = d
        .handle(Request::Confirm {
            vault_path: path.clone(),
            action: ConfirmAction::AddMember {
                name: "philipp".into(),
                recipient: "age1nope".into(),
            },
        })
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::Invalid);

    confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::AddMember {
            name: "philipp".into(),
            recipient: recipient.clone(),
        },
    )
    .unwrap();
    let v = Vault::load(&path).unwrap();
    assert_eq!(v.file.members[0].name, "philipp");
    let key = v.unlock_with_identity(&philipp_id).unwrap();
    let opened = v.open_field(&key, "TOKEN", "value").unwrap();
    assert_eq!(opened.value.as_slice(), b"s3cr3t");
    assert!(verify(&d, &path).0, "the member is signed into the vault");

    confirm(
        &d,
        &path,
        &prf,
        ConfirmAction::RemoveMember {
            member: "philipp".into(),
        },
    )
    .unwrap();
    let v = Vault::load(&path).unwrap();
    assert!(v.file.members.is_empty());
    assert!(v.unlock_with_identity(&philipp_id).is_err());
    assert_eq!(get(&d, &path, "TOKEN").unwrap(), b"s3cr3t");
    unlock(&daemon(), &path, &prf, 900).unwrap();
}
