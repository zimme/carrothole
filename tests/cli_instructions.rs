#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::process::Command;

#[test]
fn instructions_explain_safe_setup_runtime_and_route_states() {
    let output = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("instructions")
        .output()
        .expect("run carrothole help");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).expect("help is UTF-8");

    for required in [
        "private absolute directory",
        "Verify the displayed host fingerprint independently",
        "enrollment phrase",
        "grant scopes in one dashboard step",
        "carrothole http 3000 --name api",
        "exact host grants",
        "--public-port",
        "provisioning",
        "Approval is not proof of forwarding",
        "foreground connector session",
        "No command prints a private key",
        "one-time authorization signature",
        "docs/development.md",
        "carrothole service install",
        "carrothole service status",
        "carrothole service uninstall",
    ] {
        assert!(help.contains(required), "help is missing {required:?}");
    }
}

#[test]
fn short_help_is_identical_and_does_not_read_state() {
    let long = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("--help")
        .env_remove("CARROTHOLE_STATE_DIR")
        .output()
        .expect("run long help");
    let short = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("-h")
        .env_remove("CARROTHOLE_STATE_DIR")
        .output()
        .expect("run short help");

    assert!(long.status.success());
    assert!(short.status.success());
    let help = String::from_utf8_lossy(&long.stdout);
    assert!(help.contains("carrothole instructions"));
    assert!(help.contains("carrothole service install"));
    assert!(help.contains("carrothole service uninstall"));
    assert!(help.contains("carrothole service status"));
    assert_eq!(long.stdout, short.stdout);
    assert!(long.stderr.is_empty());
}

#[test]
fn instructions_are_offline_and_do_not_echo_environment_credentials() {
    let output = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("instructions")
        .env("CARROTHOLE_STATE_DIR", "/secret/state-path")
        .env("CARROTHOLE_OWNER_PUBLIC_KEY", "secret-owner-key")
        .output()
        .expect("run offline instructions");
    assert!(output.status.success());
    let instructions = String::from_utf8(output.stdout).expect("instructions are UTF-8");
    assert!(instructions.contains("Safe setup"));
    assert!(instructions.contains("grant scopes in one dashboard step"));
    assert!(!instructions.contains("/secret/state-path"));
    assert!(!instructions.contains("secret-owner-key"));
    assert!(output.stderr.is_empty());
}

#[test]
fn operator_help_flags_stay_in_sync_and_do_not_leak_env_secrets() {
    let run_help = |flag: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_carrothole"))
            .args([flag, "--help"])
            .env("CARROTHOLE_STATE_DIR", "/secret/state-path")
            .env("CARROTHOLE_OWNER_PUBLIC_KEY", "secret-owner-key")
            .env("BUNNYNET_API_KEY", "secret-bunny-key")
            .env("GITHUB_TOKEN", "secret-github-token")
            .output()
            .expect("run operator help");
        assert!(
            output.status.success(),
            "{flag} --help failed: {:?}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "{flag} --help wrote to stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).expect("help is UTF-8");
        for secret in [
            "/secret/state-path",
            "secret-owner-key",
            "secret-bunny-key",
            "secret-github-token",
        ] {
            assert!(
                !text.contains(secret),
                "{flag} --help leaked env secret {secret}"
            );
        }
        text
    };

    let initial_setup = run_help("--initial-setup");
    for required in [
        "--domain",
        "--region",
        "--channel",
        "--bunny-profile",
        "--repo",
        "--update-gitops",
        "--set-github-token",
        "--json",
    ] {
        assert!(
            initial_setup.contains(required),
            "--initial-setup --help missing {required}"
        );
    }

    let deploy = run_help("--deploy");
    for required in ["--plan", "--plan-hash", "--bunny-profile", "--json"] {
        assert!(
            deploy.contains(required),
            "--deploy --help missing {required}"
        );
    }

    let validate = run_help("--validate");
    for required in ["carrothole.json", "--json"] {
        assert!(
            validate.contains(required),
            "--validate --help missing {required}"
        );
    }
}
