//! Command-line behaviour of the built binary.

use std::process::Command;

/// `zipherd pq-signer-ref` needs no wallet, node or configuration, so it must
/// start without HOME (a systemd DynamicUser service has none) and without
/// `--datadir`: the first error is about its own seed file, not the datadir.
#[test]
fn pq_signer_ref_runs_without_home() {
    let dir = std::env::temp_dir().join(format!("zipherd-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seed = dir.join("not-a-seed");
    std::fs::write(&seed, "not a seed").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_zipherd"))
        .env_remove("HOME")
        .args(["pq-signer-ref", "--listen", "127.0.0.1:0", "--key-id", "k", "--seed-file"])
        .arg(&seed)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(!stderr.contains("HOME is not set"), "{stderr}");
    assert!(stderr.contains("invalid recovery phrase"), "{stderr}");
}
