//! The built program starts with settings only it, not a unit test, can check.

use std::process::{Command, Stdio};

/// With `compact_blocks` set, zipherd 0.6.4 panicked before it did anything:
/// the connection was made outside the async runtime.
#[test]
fn compact_blocks_does_not_stop_zipherd_from_starting() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("zipherd.toml");
    // Nothing listens on port 1: the command ends when the node is asked.
    let toml = "chain = \"main\"\nnode_rpc = \"http://127.0.0.1:1\"\nnode_rpc_user = \"u\"\nnode_rpc_password = \"p\"\n\
                compact_blocks = \"http://127.0.0.1:1\"\n";
    std::fs::write(&conf, toml).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_zipherd"))
        .arg("--datadir")
        .arg(dir.path())
        .arg("init")
        .env("ZIPHERD_PASSPHRASE", "only for this test")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && !err.contains("panicked"), "{err}");
    assert!(err.contains("127.0.0.1:1"), "it got as far as asking the node: {err}");
}
