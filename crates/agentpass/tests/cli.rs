//! CLI ⇄ daemon integration tests (no browser: the passkey step is replaced by
//! posting a known PRF output to the daemon's HTTP API).

mod common;

use common::Sandbox;

fn code(out: &std::process::Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

#[test]
fn full_cycle_through_the_real_daemon() {
    let mut sb = Sandbox::new();
    sb.start_daemon();

    sb.put("DB_PASSWORD", b"pa55", Some("postgres"));
    let toml = std::fs::read_to_string(sb.vault()).unwrap();
    assert!(toml.contains("[items.DB_PASSWORD]") && !toml.contains("pa55"));

    assert_eq!(code(&sb.run(&["get", "DB_PASSWORD"], None)), 3);
    assert_eq!(code(&sb.run(&["status"], None)), 3);

    sb.unlock(3600);
    let out = sb.run(&["get", "DB_PASSWORD"], None);
    assert_eq!(
        out.stdout,
        b"pa55",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(code(&sb.run(&["wait", "--timeout", "1s"], None)), 0);

    // Secrets added while unlocked are readable at once.
    sb.put("NEW", b"v2", None);
    assert_eq!(sb.run(&["get", "NEW"], None).stdout, b"v2");
    let mut v = agentpass::vault::Vault::load(&sb.vault()).unwrap();
    v.file.secrets.remove("NEW");
    v.save().unwrap();
    let list = sb.run(&["list", "--json"], None);
    let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(
        list,
        serde_json::json!([{
            "key": "DB_PASSWORD",
            "type": "secret",
            "description": "postgres",
            "url": null,
            "username": null,
            "labels": [],
            "agents": "use",
            "fields": ["value"],
        }])
    );

    assert!(sb.run(&["lock"], None).status.success());
    assert_eq!(code(&sb.run(&["get", "DB_PASSWORD"], None)), 3);
}

#[test]
fn wrong_prf_is_rejected_and_link_is_single_use() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let out = sb.run(&["unlock"], None);
    let url = String::from_utf8(out.stdout).unwrap();
    let body = |prf: &[u8; 32]| {
        serde_json::json!({
            "kind": "unlocked",
            "credential_id": common::CRED,
            "prf_output": agentpass::crypto::b64url(prf),
            "duration_secs": 900,
        })
        .to_string()
    };
    let (status, _) = common::http_complete(&url, &body(&[0; 32]));
    assert_eq!(status, 400);
    let (status, _) = common::http_complete(&url, &body(&common::PRF));
    assert_eq!(status, 200);
    let (status, _) = common::http_complete(&url, &body(&common::PRF));
    assert_eq!(status, 404, "token must be single-use");
}

#[test]
fn unlock_only_accepts_the_offered_durations() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    sb.put("K", b"v", None);
    let out = sb.run(&["unlock", "--suggest", "forever"], None);
    assert_eq!(code(&out), 2);
    let out = sb.run(&["unlock"], None);
    let url = String::from_utf8(out.stdout).unwrap();
    for secs in [
        serde_json::json!(null),
        serde_json::json!(60),
        serde_json::json!(30 * 86400),
    ] {
        let body = serde_json::json!({
            "kind": "unlocked",
            "credential_id": common::CRED,
            "prf_output": agentpass::crypto::b64url(&common::PRF),
            "duration_secs": secs,
        });
        let (status, _) = common::http_complete(&url, &body.to_string());
        // 422: rejected while parsing (null); 400: rejected by the daemon.
        assert!(status == 400 || status == 422, "{secs}: {status}");
    }
    sb.unlock(900);
    let out = sb.run(&["status", "--json"], None);
    let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let left = status["expires_in_secs"].as_u64().unwrap();
    assert!((890..=900).contains(&left), "{left}");
}

#[test]
fn mv_and_rm_without_the_browser() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    for (k, v) in [
        ("A", "a"),
        ("prod/DB", "p"),
        ("prod/aws/K", "k"),
        ("old/X", "x"),
    ] {
        sb.put(k, v.as_bytes(), Some("d"));
    }
    let keys = |sb: &Sandbox| {
        let v = agentpass::vault::Vault::load(&sb.vault()).unwrap();
        v.file.secrets.keys().cloned().collect::<Vec<_>>()
    };

    // Deleting works while locked; folders need -r.
    assert_eq!(code(&sb.run(&["rm", "old/"], None)), 2);
    assert_eq!(code(&sb.run(&["rm", "NOPE"], None)), 4);
    assert!(sb.run(&["rm", "-r", "old/"], None).status.success());

    // Renaming re-encrypts, so it needs the vault unlocked.
    assert_eq!(code(&sb.run(&["mv", "A", "B"], None)), 3);
    sb.unlock(900);
    assert!(sb.run(&["mv", "A", "prod/"], None).status.success());
    assert!(sb.run(&["mv", "prod/", "staging/"], None).status.success());
    assert_eq!(keys(&sb), ["staging/A", "staging/DB", "staging/aws/K"]);
    assert_eq!(sb.run(&["get", "staging/aws/K"], None).stdout, b"k");
    let v = agentpass::vault::Vault::load(&sb.vault()).unwrap();
    assert_eq!(
        v.file.secrets["staging/DB"].description.as_deref(),
        Some("d")
    );

    // Never overwrites; a failed move changes nothing.
    sb.put("OTHER", b"o", None);
    let out = sb.run(&["mv", "OTHER", "staging/DB"], None);
    assert_eq!(code(&out), 2, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(sb.run(&["get", "staging/DB"], None).stdout, b"p");
    assert!(sb.run(&["mv", "staging/aws/", "/"], None).status.success());
    assert_eq!(sb.run(&["get", "K"], None).stdout, b"k");
}

#[test]
fn large_values_roundtrip() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    sb.put("BIG", &big, None);
    sb.unlock(900);
    assert_eq!(sb.run(&["get", "BIG"], None).stdout, big);
}

#[test]
fn get_refuses_terminals_and_run_validates_names() {
    let sb = Sandbox::new();
    let out = sb.run(&["run", "-e", "1BAD=K", "--", "true"], None);
    assert_eq!(code(&out), 2);
    // No daemon running: everything is locked.
    assert_eq!(code(&sb.run(&["get", "K"], None)), 3);
    assert_eq!(code(&sb.run(&["run", "-e", "K", "--", "true"], None)), 3);
}

#[test]
fn sigterm_locks_and_stops_the_daemon() {
    let mut sb = Sandbox::new();
    let pid = sb.start_daemon();
    sb.unlock(3600);
    // SAFETY: plain kill(2).
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let status = sb.daemon.as_mut().unwrap().wait().unwrap();
    assert!(status.success());
    assert_eq!(code(&sb.run(&["status"], None)), 3);
}

#[test]
fn several_vaults_require_file() {
    let sb = Sandbox::new();
    std::fs::copy(sb.vault(), sb.dir.path().join("prod.agentpass.toml")).unwrap();
    let out = sb
        .cmd(&["list"])
        .env_remove("AGENTPASS_FILE")
        .output()
        .unwrap();
    assert_eq!(code(&out), 2);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("prod.agentpass.toml") && stderr.contains("secrets.agentpass.toml"),
        "{stderr}"
    );
    assert!(stderr.contains("--file"), "{stderr}");
    let out = sb
        .cmd(&["--file", "./prod.agentpass.toml", "list"])
        .env_remove("AGENTPASS_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn folder_secrets_work_with_get_and_run() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    sb.put("production/DB_PASSWORD", b"prod-pw", None);
    sb.put("testing/DB_PASSWORD", b"test-pw", None);
    assert_eq!(code(&sb.run(&["request", "bad//name"], None)), 2);
    sb.unlock(900);
    assert_eq!(
        sb.run(&["get", "testing/DB_PASSWORD"], None).stdout,
        b"test-pw"
    );
    let out = sb.run(
        &[
            "run",
            "-e",
            "production/DB_PASSWORD",
            "--",
            "sh",
            "-c",
            "printf %s \"$DB_PASSWORD\"",
        ],
        None,
    );
    assert_eq!(
        out.stdout,
        b"prod-pw",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn vault_name_can_be_shown_and_changed() {
    let sb = Sandbox::new();
    assert_eq!(sb.run(&["name"], None).stdout, b"test\n");
    assert!(sb.run(&["name", "Production keys"], None).status.success());
    assert_eq!(sb.run(&["name"], None).stdout, b"Production keys\n");
    let toml = std::fs::read_to_string(sb.vault()).unwrap();
    assert!(toml.contains("name = \"Production keys\""));
    assert_eq!(code(&sb.run(&["name", ""], None)), 2);
}

#[test]
fn vault_is_found_by_suffix_from_subdirectories() {
    let sb = Sandbox::new();
    let sub = sb.dir.path().join("src/deep");
    std::fs::create_dir_all(&sub).unwrap();
    let out = sb
        .cmd(&["list", "--json"])
        .env_remove("AGENTPASS_FILE")
        .current_dir(&sub)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A second vault, selected by name.
    std::fs::copy(sb.vault(), sb.dir.path().join("prod.agentpass.toml")).unwrap();
    let out = sb
        .cmd(&["--file", "prod", "name"])
        .env_remove("AGENTPASS_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn setup_names_the_vault_after_its_directory_by_default() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let project = sb.dir.path().join("my-project");
    std::fs::create_dir(&project).unwrap();
    let out = sb
        .cmd(&["setup", "--wait", "--timeout", "1s"])
        .env_remove("AGENTPASS_FILE")
        .current_dir(&project)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Creating vault \"my-project\""), "{stderr}");
    assert!(stderr.contains("secrets.agentpass.toml"), "{stderr}");
    assert_eq!(code(&out), 5, "times out without a browser");
}

#[test]
fn skill_is_printed_and_installed() {
    let sb = Sandbox::new();
    let out = sb.run(&["skill"], None);
    let skill = String::from_utf8(out.stdout).unwrap();
    assert!(skill.starts_with("---\nname: agentpass\n"));

    let home = sb.dir.path().join("home");
    let project = sb.dir.path().join("proj");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let run = |args: &[&str]| {
        sb.cmd(args)
            .env("HOME", &home)
            .current_dir(&project)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let out = run(&[
        "init-skill",
        "--tool",
        "claude",
        "--tool",
        "copilot",
        "--project",
        "--yes",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for p in [
        ".claude/skills/agentpass/SKILL.md",
        ".github/skills/agentpass/SKILL.md",
    ] {
        assert_eq!(std::fs::read_to_string(project.join(p)).unwrap(), skill);
    }
    let out = run(&["init-skill", "--all", "--global", "--yes"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for p in [
        ".claude/skills",
        ".agents/skills",
        ".cursor/skills",
        ".copilot/skills",
        ".gemini/skills",
        ".config/opencode/skills",
    ] {
        assert!(home.join(p).join("agentpass/SKILL.md").is_file(), "{p}");
    }
    // Without a terminal and without flags it explains what to pass.
    let out = run(&["init-skill"]);
    assert_eq!(code(&out), 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--tool"));
}

#[test]
fn values_are_never_taken_from_the_command_line() {
    let sb = Sandbox::new();
    // Values come from stdin or the generator, never from argv (shell
    // history, process list).
    for args in [&["set", "K", "v"][..], &["add", "K", "v"], &["put", "K"]] {
        let out = sb.run(args, Some(b"v"));
        assert_eq!(code(&out), 2, "`{}` must be rejected", args.join(" "));
    }
}

/// Starts a browser flow command and returns (child, link).
fn start_flow(sb: &Sandbox, args: &[&str]) -> (std::process::Child, String) {
    use std::io::BufRead;
    let mut child = sb
        .cmd(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.starts_with("http://localhost:"), "{line}");
    (child, line.trim().to_owned())
}

#[test]
fn request_lets_the_user_rename_and_reports_the_final_name() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let (child, url) = start_flow(
        &sb,
        &[
            "request",
            "STRIPE_KEY",
            "-d",
            "Stripe",
            "--reason",
            "deploy",
            "--wait",
            "--timeout",
            "30s",
        ],
    );
    let body = serde_json::json!({
        "kind": "provided",
        "key": "production/STRIPE_SECRET",
        "description": "live key",
        "value": "sk_live_123",
    });
    let (status, resp) = common::http_complete(&url, &body.to_string());
    assert_eq!(status, 200, "{resp}");
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"production/STRIPE_SECRET\n");
    let toml = std::fs::read_to_string(sb.vault()).unwrap();
    assert!(toml.contains("description = \"live key\"") && !toml.contains("sk_live_123"));
    sb.unlock(900);
    assert_eq!(
        sb.run(&["get", "production/STRIPE_SECRET"], None).stdout,
        b"sk_live_123"
    );
}

#[test]
fn request_refuses_silent_overwrite_and_can_be_declined() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    sb.put("K", b"old", None);
    let (child, url) = start_flow(&sb, &["request", "K", "--wait", "--timeout", "30s"]);
    let body = |replace: bool| {
        serde_json::json!({ "kind": "provided", "key": "K", "value": "new", "replace": replace })
            .to_string()
    };
    assert_eq!(common::http_complete(&url, &body(false)).0, 400);
    let (status, _) = common::http_complete(&url, r#"{"kind":"declined"}"#);
    assert_eq!(status, 200);
    let out = child.wait_with_output().unwrap();
    assert_eq!(code(&out), 1);
    assert!(String::from_utf8_lossy(&out.stderr).contains("declined"));
    assert!(out.stdout.is_empty());
}

#[test]
fn editor_needs_the_passkey_then_applies_changes_atomically() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    sb.put("prod/A", b"a", Some("first"));
    sb.put("B", b"b", None);
    let (child, url) = start_flow(&sb, &["edit", "--wait", "--timeout", "30s"]);
    let ops = |ops: serde_json::Value| serde_json::json!({ "ops": ops }).to_string();
    let rename = ops(serde_json::json!([
        { "op": "rename", "from": "prod/A", "to": "production/A" },
        { "op": "delete", "key": "B" },
        { "op": "put", "key": "production/C", "value": "c", "description": "new" },
    ]));
    // Before the passkey check nothing can be changed.
    assert_eq!(common::http_post(&url, "/api/edit", &rename).0, 400);
    let auth = serde_json::json!({
        "kind": "edit_auth",
        "credential_id": common::CRED,
        "prf_output": agentpass::crypto::b64url(&common::PRF),
    });
    assert_eq!(common::http_complete(&url, &auth.to_string()).0, 200);
    // Opening the editor does not unlock the vault for agents.
    assert_eq!(code(&sb.run(&["get", "B"], None)), 3);
    // A failing batch changes nothing.
    let bad = ops(serde_json::json!([
        { "op": "delete", "key": "B" },
        { "op": "delete", "key": "NOPE" },
    ]));
    assert_eq!(common::http_post(&url, "/api/edit", &bad).0, 400);
    let (status, resp) = common::http_post(&url, "/api/edit", &rename);
    assert_eq!(status, 200, "{resp}");
    assert_eq!(
        common::http_complete(&url, r#"{"kind":"edit_closed"}"#).0,
        200
    );
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    sb.unlock(900);
    assert_eq!(sb.run(&["get", "production/A"], None).stdout, b"a");
    assert_eq!(sb.run(&["get", "production/C"], None).stdout, b"c");
    assert_eq!(code(&sb.run(&["get", "B"], None)), 4);
    let v = agentpass::vault::Vault::load(&sb.vault()).unwrap();
    assert_eq!(
        v.file.secrets["production/A"].description.as_deref(),
        Some("first")
    );
}

#[test]
fn browser_steps_return_at_once_and_wait_reports_the_result() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let out = sb.run(&["request", "API_KEY"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let url = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let flow = stderr
        .lines()
        .find_map(|l| l.strip_prefix("flow: "))
        .expect("flow id printed")
        .to_owned();
    // Not done yet: a short wait times out.
    assert_eq!(code(&sb.run(&["wait", &flow, "--timeout", "1s"], None)), 5);
    let body = serde_json::json!({ "kind": "provided", "key": "prod/API_KEY", "value": "v" });
    assert_eq!(common::http_complete(&url, &body.to_string()).0, 200);
    let out = sb.run(&["wait", &flow], None);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"prod/API_KEY\n");
}

#[test]
fn agents_add_secrets_while_locked_without_seeing_them() {
    let mut sb = Sandbox::new();
    sb.start_daemon();

    // generate: random value, never printed, stored while locked.
    let out = sb.run(
        &[
            "generate",
            "prod/DB_PASSWORD",
            "-d",
            "app user",
            "--length",
            "24",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(code(&sb.run(&["status"], None)), 3, "must stay locked");
    // Existing names are only replaced with --force.
    assert_eq!(code(&sb.run(&["generate", "prod/DB_PASSWORD"], None)), 2);

    // set: value from stdin, one trailing newline dropped.
    let out = sb.run(&["set", "CI_TOKEN", "-d", "ci"], Some(b"tok-123\n"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("tok-123"));
    assert_eq!(code(&sb.run(&["set", "CI_TOKEN"], Some(b"other"))), 2);
    assert!(sb
        .run(&["set", "CI_TOKEN", "--force"], Some(b"tok-456\n"))
        .status
        .success());
    assert_eq!(code(&sb.run(&["set", "EMPTY"], Some(b"\n"))), 2);

    // generate -- COMMAND: the command sees the value; a failing command
    // leaves the vault as it was.
    let out = sb.run(
        &[
            "generate",
            "API_KEY",
            "--charset",
            "hex",
            "-l",
            "16",
            "--",
            "sh",
            "-c",
            "test ${#API_KEY} = 16 && case $API_KEY in *[!0-9a-f]*) exit 1;; esac",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = sb.run(&["generate", "NOPE", "--", "sh", "-c", "exit 7"], None);
    assert_eq!(code(&out), 7);
    let out = sb.run(&["generate", "CI_TOKEN", "--force", "--", "false"], None);
    assert_eq!(code(&out), 1);

    let toml = std::fs::read_to_string(sb.vault()).unwrap();
    assert!(!toml.contains("tok-456") && !toml.contains("NOPE"));

    sb.unlock(900);
    let pw = sb.run(&["get", "prod/DB_PASSWORD"], None).stdout;
    assert_eq!(pw.len(), 24);
    assert!(pw.iter().all(u8::is_ascii_alphanumeric));
    assert_eq!(sb.run(&["get", "CI_TOKEN"], None).stdout, b"tok-456");
    assert_eq!(sb.run(&["get", "API_KEY"], None).stdout.len(), 16);
    let list = sb.run(&["list", "--json"], None);
    let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 3);
}

#[test]
fn add_stores_a_whole_new_login_while_locked_and_never_replaces_one() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let login = [
        "add",
        "web/shop",
        "--type",
        "login",
        "--url",
        "https://shop.example",
        "--username",
        "ops",
        "--label",
        "dev",
    ];
    let out = sb.run(&login, Some(b"shop-pw\n"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(out.stdout.is_empty() && !err.contains("shop-pw"));
    assert_eq!(code(&sb.run(&["status"], None)), 3, "must stay locked");

    // A taken name is refused, also under the other names of the command.
    let before = std::fs::read_to_string(sb.vault()).unwrap();
    assert!(!before.contains("shop-pw"));
    for name in ["add", "create", "save"] {
        assert_eq!(code(&sb.run(&[name, "web/shop"], Some(b"other"))), 2);
    }
    assert_eq!(code(&sb.run(&["add", "EMPTY"], Some(b"\n"))), 2);
    assert_eq!(std::fs::read_to_string(sb.vault()).unwrap(), before);

    let out = sb.run(
        &[
            "add",
            "web/new",
            "--type",
            "login",
            "--generate",
            "-l",
            "20",
            "--agents",
            "use",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    sb.unlock(900);
    // Agents fill a new login into its site, but do not read it.
    assert_eq!(code(&sb.run(&["get", "web/shop"], None)), 1);
    assert_eq!(sb.run(&["get", "web/new"], None).stdout.len(), 20);
    // Signed by the unlock: autofill finds it for its site.
    let out = sb.run(
        &["get", "web/shop", "--url", "https://shop.example/login"],
        None,
    );
    assert_eq!(out.stdout, b"shop-pw");
}

#[test]
fn new_items_get_the_access_of_an_import_unless_asked_otherwise() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let run = |args: &[&str], input: Option<&[u8]>| {
        let out = sb.run(args, input);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {err}");
        err
    };
    let access = |key: &str| {
        let list = sb.run(&["list", "--json"], None).stdout;
        let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
        let item = list.as_array().unwrap().iter().find(|i| i["key"] == key);
        item.unwrap()["agents"].as_str().unwrap().to_owned()
    };
    let forum = ["--type", "login", "--url", "https://forum.example"];
    let bank = ["--type", "login", "--url", "https://www.sparkasse-x.de"];

    let err = run(&[&["add", "forum"][..], &forum].concat(), Some(b"pw"));
    assert!(err.contains("fill it into its own site"), "{err}");
    let err = run(&[&["add", "money"][..], &bank].concat(), Some(b"pw"));
    assert!(err.contains("closed to agents"), "{err}");
    run(&["add", "router", "--type", "login"], Some(b"pw"));
    run(&["add", "TOKEN"], Some(b"tok"));
    let open = [&["add", "asked"][..], &forum, &["--agents", "use"]].concat();
    run(&open, Some(b"pw"));

    // The same in two steps: metadata first, then the value.
    run(&["meta", "later", "--type", "login"], None);
    assert_eq!(access("later"), "none");
    run(&["meta", "later", "--url", "https://later.example"], None);
    run(&["set", "later"], Some(b"pw"));
    run(&[&["meta", "later-bank"][..], &bank].concat(), None);
    run(&["set", "later-bank"], Some(b"pw"));

    for (key, want) in [
        ("forum", "fill"),
        ("money", "none"),
        ("router", "none"),
        ("TOKEN", "use"),
        ("asked", "use"),
        ("later", "fill"),
        ("later-bank", "none"),
    ] {
        assert_eq!(access(key), want, "{key}");
    }
}

#[test]
fn imports_a_bitwarden_export_once() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let csv = sb.dir.path().join("bitwarden.csv");
    std::fs::write(
        &csv,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
         Banking,1,login,Sparkasse Köln,,,0,https://www.sparkasse.de/,leo,s3cret-pw,\n\
         ,,note,WLAN,pw: wlan-pw,,0,,,,\n",
    )
    .unwrap();
    let file = csv.to_str().unwrap();

    let out = sb.run(&["import", "--from", "bitwarden", file, "--dry-run"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let preview = String::from_utf8_lossy(&out.stdout);
    assert!(preview
        .contains("+ Banking/Sparkasse-Koeln\tlogin\thttps://www.sparkasse.de/\tleo\tpassword"));
    assert!(!preview.contains("s3cret-pw"));
    assert_eq!(
        code(&sb.run(&["import", "--from", "bitwarden", file], None)),
        2,
        "needs --yes"
    );

    let out = sb.run(
        &[
            "import",
            "--from",
            "bitwarden",
            file,
            "--agents",
            "use",
            "--yes",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let toml = std::fs::read_to_string(sb.vault()).unwrap();
    assert!(!toml.contains("s3cret-pw") && !toml.contains("wlan-pw"));

    // Imported again: nothing new.
    let out = sb.run(&["import", "--from", "bitwarden", file, "--yes"], None);
    assert!(String::from_utf8_lossy(&out.stderr).contains("0 new, 2 already there"));

    sb.unlock(900);
    assert_eq!(
        sb.run(&["get", "Banking/Sparkasse-Koeln"], None).stdout,
        b"s3cret-pw"
    );
    assert_eq!(sb.run(&["get", "WLAN"], None).stdout, b"pw: wlan-pw");
}

#[test]
fn sorts_a_proton_export_from_metadata_without_values() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let csv = sb.dir.path().join("proton.csv");
    std::fs::write(
        &csv,
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
         login,Hetzner,https://accounts.hetzner.com/,leo@firma.de,,hz-pw,,,1,2,Work\n\
         login,Netflix,https://www.netflix.com/,leo@privat.de,,nf-pw,,,1,2,Personal\n\
         login,Forum,https://forum.example/,leo,,fo-pw,,,1,2,Personal\n\
         creditCard,Visa,,,,,card-no,,1,2,Personal\n",
    )
    .unwrap();
    let file = csv.to_str().unwrap();

    let out = sb.run(&["import", "--from", "proton", file, "--metadata"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta = String::from_utf8_lossy(&out.stdout);
    assert!(
        meta.contains("\"host\": \"accounts.hetzner.com\""),
        "{meta}"
    );
    for value in ["hz-pw", "nf-pw", "fo-pw", "card-no"] {
        assert!(!meta.contains(value), "{value} in {meta}");
    }

    let sort = sb.dir.path().join("sort.json");
    std::fs::write(
        &sort,
        r#"{"items":[{"id":1,"key":"Work/Hetzner","class":"business","reason":"Hosting"},
            {"id":2,"key":"Personal/Netflix","class":"private","reason":"Streaming"},
            {"id":3,"class":"unsure"},{"id":4,"class":"business"}]}"#,
    )
    .unwrap();
    let out = sb.run(
        &[
            "import",
            "--from",
            "proton",
            file,
            "--sort",
            sort.to_str().unwrap(),
            "--yes",
        ],
        None,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("1 cards left out") && err.contains("not shared"),
        "{err}"
    );
    let list = String::from_utf8_lossy(&sb.run(&["list"], None).stdout).into_owned();
    assert!(list.contains("Work/Hetzner"), "{list}");
    for other in ["Netflix", "Forum", "Visa"] {
        assert!(!list.contains(other), "{other} in {list}");
    }
    // An imported login fills into its own site; nobody reads it.
    sb.unlock(900);
    assert!(!sb.run(&["get", "Work/Hetzner"], None).status.success());
    let at = |url: &str| {
        let args = ["get", "Work/Hetzner", "--field", "password", "--url", url];
        sb.run(&args, None)
    };
    assert_eq!(at("https://accounts.hetzner.com/login").stdout, b"hz-pw");
    assert!(!at("https://evil.example/").status.success());
}

#[test]
fn imports_open_logins_for_filling_but_not_banks_and_close_again() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    let csv = sb.dir.path().join("proton.csv");
    std::fs::write(
        &csv,
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
         login,Forum,https://forum.example/,leo,,fo-pw,,,1,2,Personal\n\
         login,Bank,https://www.sparkasse-example.de/,leo,,ba-pw,,,1,2,Personal\n\
         login,Router,,leo,,ro-pw,,,1,2,Personal\n\
         note,Memo,,,,,memo-text,,1,2,Personal\n",
    )
    .unwrap();
    let args = ["import", "--from", "proton", csv.to_str().unwrap(), "--yes"];
    let out = sb.run(&args, None);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("1 open, 3 closed") && err.contains("Personal/Bank"),
        "{err}"
    );
    let access = |sb: &Sandbox, key: &str| {
        let file: toml::Value =
            toml::from_str(&std::fs::read_to_string(sb.vault()).unwrap()).unwrap();
        file["items"][key]
            .get("agents")
            .and_then(|a| a.as_str())
            .map(str::to_owned)
    };
    assert_eq!(access(&sb, "Personal/Forum").as_deref(), Some("fill"));
    for closed in ["Personal/Bank", "Personal/Router", "Personal/Memo"] {
        assert_eq!(access(&sb, closed).as_deref(), Some("none"), "{closed}");
    }

    // The only login left for --logins is the bank, which has to be named.
    let out = sb.run(&["agents", "fill", "--logins"], None);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("Personal/Bank") && err.contains("Nothing to change"),
        "{err}"
    );
    assert_eq!(code(&sb.run(&["agents", "fill"], None)), 2);
    assert_eq!(code(&sb.run(&["agents", "fill", "Personal/Nope"], None)), 4);
    assert_eq!(
        code(&sb.run(&["agents", "fill", "--url", "Personal/Forum"], None)),
        2
    );

    // With --no-wait: the link on stdout, the flow to wait for on stderr, and
    // nothing changed before the passkey.
    let out = sb.run(&["agents", "fill", "Personal/Bank", "--no-wait"], None);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{err}");
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("http://"));
    assert!(err.lines().any(|l| l.starts_with("flow: ")), "{err}");
    assert_eq!(access(&sb, "Personal/Bank").as_deref(), Some("none"));

    // Closing needs no passkey.
    let out = sb.run(&["agents", "none", "Personal/Forum"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(access(&sb, "Personal/Forum").as_deref(), Some("none"));
    sb.unlock(900);
    let args = [
        "get",
        "Personal/Forum",
        "--field",
        "password",
        "--url",
        "https://forum.example/",
    ];
    assert!(!sb.run(&args, None).status.success());
}

#[test]
fn sources_are_reachable_by_address_from_anywhere() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    sb.put("production/DB_PASSWORD", b"prod-pw", Some("postgres"));
    let vault = sb.vault().display().to_string();
    let out = sb.run(&["sources", "add", &vault, "--name", "team"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    sb.unlock(900);

    // A directory with no vault of its own.
    let away = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        sb.cmd(args)
            .env_remove("AGENTPASS_FILE")
            .current_dir(away.path())
            .output()
            .unwrap()
    };
    let found = run(&["find", "postgres", "--json"]);
    let found: serde_json::Value = serde_json::from_slice(&found.stdout).unwrap();
    assert_eq!(found[0]["address"], "team:production/DB_PASSWORD");
    assert_eq!(code(&run(&["find", "nothing-like-this"])), 4);

    assert_eq!(
        run(&["get", "team:production/DB_PASSWORD"]).stdout,
        b"prod-pw"
    );
    // A bare key that exactly one source has.
    assert_eq!(run(&["get", "production/DB_PASSWORD"]).stdout, b"prod-pw");
    let out = run(&[
        "run",
        "-e",
        "team:production/DB_PASSWORD",
        "--",
        "sh",
        "-c",
        "printf %s \"$DB_PASSWORD\"",
    ]);
    assert_eq!(
        out.stdout,
        b"prod-pw",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(code(&run(&["get", "nope:production/DB_PASSWORD"])), 0);

    let listed = run(&["sources", "--json"]);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed[0]["name"], "team");
    assert_eq!(listed[0]["items"], 1);
    assert!(run(&["sources", "rm", "team"]).status.success());
    assert_ne!(code(&run(&["get", "team:production/DB_PASSWORD"])), 0);
}

#[test]
fn narrowing_to_fill_mandates_and_the_audit_log() {
    let mut sb = Sandbox::new();
    sb.start_daemon();
    sb.put("github", b"pw", None);
    sb.run(
        &[
            "meta",
            "github",
            "--type",
            "login",
            "--url",
            "https://github.com",
        ],
        None,
    );
    sb.unlock(900);
    // Accepting the new URL is a person's step; the daemon settles what
    // was stored while locked, so it is readable here.
    assert_eq!(sb.run(&["get", "github"], None).stdout, b"pw");

    let out = sb.run(&["meta", "github", "--agents", "fill"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(code(&sb.run(&["get", "github"], None)), 1);
    let filled = sb.run(
        &["get", "github", "--url", "https://github.com/login"],
        None,
    );
    assert_eq!(
        filled.stdout,
        b"pw",
        "{}",
        String::from_utf8_lossy(&filled.stderr)
    );

    let mandates = sb.run(&["mandates", "--json"], None);
    assert_eq!(mandates.stdout.trim_ascii(), b"[]");
    assert_eq!(code(&sb.run(&["revoke", "nope"], None)), 4);

    let audit = sb.run(&["audit", "--json"], None);
    let audit: serde_json::Value = serde_json::from_slice(&audit.stdout).unwrap();
    let events: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert!(
        events.contains(&"narrow") && events.contains(&"fill"),
        "{events:?}"
    );
    assert!(!String::from_utf8_lossy(&sb.run(&["audit"], None).stdout).contains("pw "));
}
