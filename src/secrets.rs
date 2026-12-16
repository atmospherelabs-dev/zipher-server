//! The wallet's mnemonic, sealed at rest with a passphrase.
//!
//! scrypt derives a 256-bit key from the passphrase; ChaCha20-Poly1305 seals
//! the phrase, authenticating the header (version, network, KDF parameters) as
//! associated data so a tampered file fails to open instead of decrypting to
//! something else. The daemon never needs the seed to sync or hand out
//! addresses; it will be unlocked only for signing.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const VERSION: u32 = 1;

/// The shortest passphrase a seed may be sealed under, in characters: for
/// `zipherd init`, `createwallet` and `walletpassphrasechange` alike.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Refuse a new passphrase shorter than [`MIN_PASSPHRASE_CHARS`].
pub fn check_new_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!("passphrase must be at least {MIN_PASSPHRASE_CHARS} characters");
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct SealedSeed {
    version: u32,
    network: String,
    kdf: KdfParams,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
struct KdfParams {
    log_n: u8,
    r: u32,
    p: u32,
}

impl KdfParams {
    const DEFAULT: KdfParams = KdfParams { log_n: 17, r: 8, p: 1 };
}

fn derive_key(passphrase: &str, salt: &[u8], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = scrypt::Params::new(kdf.log_n, kdf.r, kdf.p, 32).map_err(|e| anyhow!("scrypt params: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, key.as_mut()).map_err(|e| anyhow!("scrypt: {e}"))?;
    Ok(key)
}

fn aad(network: &str, kdf: KdfParams) -> Vec<u8> {
    format!("zipherd-seed/v{VERSION}/{network}/{}/{}/{}", kdf.log_n, kdf.r, kdf.p).into_bytes()
}

fn seal_with(phrase: &str, passphrase: &str, network: &str, kdf: KdfParams) -> Result<String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| anyhow!("getrandom: {e}"))?;
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("getrandom: {e}"))?;
    let key = derive_key(passphrase, &salt, kdf)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: phrase.as_bytes(), aad: &aad(network, kdf) })
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok(serde_json::to_string_pretty(&SealedSeed {
        version: VERSION,
        network: network.to_string(),
        kdf,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    })?)
}

fn open_str(sealed: &str, passphrase: &str, network: &str) -> Result<Zeroizing<String>> {
    let s: SealedSeed = serde_json::from_str(sealed).context("seed file is not valid JSON")?;
    if s.version != VERSION {
        bail!("unsupported seed file version {}", s.version);
    }
    if s.network != network {
        bail!("seed file is for {}, not {network}", s.network);
    }
    let salt = B64.decode(&s.salt)?;
    let nonce = B64.decode(&s.nonce)?;
    if nonce.len() != 12 {
        bail!("seed file nonce has the wrong length");
    }
    let key = derive_key(passphrase, &salt, s.kdf)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    let mut plain = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &B64.decode(&s.ciphertext)?, aad: &aad(&s.network, s.kdf) })
        .map_err(|_| anyhow!("wrong passphrase or corrupted seed file"))?;
    let phrase = String::from_utf8(plain.clone()).map_err(|_| anyhow!("seed file holds invalid text"));
    plain.zeroize();
    Ok(Zeroizing::new(phrase?))
}

/// Seal `phrase` and write it to `path`, which must not exist yet.
pub fn write_sealed(path: &Path, phrase: &str, passphrase: &str, network: &str) -> Result<()> {
    check_new_passphrase(passphrase)?;
    let text = seal_with(phrase, passphrase, network, KdfParams::DEFAULT)?;
    write_new_private_file(path, text.as_bytes())
}

pub fn read_sealed(path: &Path, passphrase: &str, network: &str) -> Result<Zeroizing<String>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    open_str(&text, passphrase, network)
}

/// Re-seal the seed at `path` under `new` passphrase, checking `old` first.
/// The new file is written beside it, synced, then renamed over it, so a
/// crash leaves either the old file or the new one, never neither.
pub fn reseal(path: &Path, old: &str, new: &str, network: &str) -> Result<()> {
    check_new_passphrase(new)?;
    reseal_with(path, old, new, network, KdfParams::DEFAULT)
}

fn reseal_with(path: &Path, old: &str, new: &str, network: &str, kdf: KdfParams) -> Result<()> {
    let phrase = read_sealed(path, old, network)?;
    let text = seal_with(&phrase, new, network, kdf)?;
    let tmp = path.with_extension("reseal.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_new_private_file(&tmp, text.as_bytes())?;
    // The new file must open with the new passphrase before it replaces the old.
    if *read_sealed(&tmp, new, network)? != *phrase {
        let _ = std::fs::remove_file(&tmp);
        bail!("re-sealed seed did not read back");
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Create `path` with owner-only permissions; refuse to overwrite.
pub fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| format!("creating {}", path.display()))?;
    // This call created the file: a failed write removes it (and only it).
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    // The new name must survive a power loss too: a wallet whose seed file
    // vanished would load as watch-only and keep handing out addresses.
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(dir).and_then(|d| d.sync_all()).with_context(|| format!("syncing {}", dir.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cheap KDF for tests only.

    #[test]
    fn reseal_changes_the_passphrase_and_keeps_the_seed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed.sealed");
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        write_new_private_file(&path, seal_with(phrase, "old-pass", "test", FAST).unwrap().as_bytes()).unwrap();
        assert!(reseal_with(&path, "wrong", "new-pass", "test", FAST).is_err());
        assert_eq!(*read_sealed(&path, "old-pass", "test").unwrap(), phrase, "untouched after a wrong passphrase");
        reseal_with(&path, "old-pass", "new-pass", "test", FAST).unwrap();
        assert_eq!(*read_sealed(&path, "new-pass", "test").unwrap(), phrase);
        assert!(read_sealed(&path, "old-pass", "test").is_err());
        assert!(!path.with_extension("reseal.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
    const FAST: KdfParams = KdfParams { log_n: 4, r: 8, p: 1 };

    #[test]
    fn round_trip() {
        let sealed = seal_with("abandon ability", "correct horse", "test", FAST).unwrap();
        assert!(!sealed.contains("abandon"));
        assert_eq!(open_str(&sealed, "correct horse", "test").unwrap().as_str(), "abandon ability");
    }

    #[test]
    fn wrong_passphrase_fails() {
        let sealed = seal_with("abandon ability", "correct horse", "test", FAST).unwrap();
        assert!(open_str(&sealed, "wrong", "test").is_err());
    }

    #[test]
    fn network_mismatch_fails() {
        let sealed = seal_with("abandon ability", "pw", "test", FAST).unwrap();
        assert!(open_str(&sealed, "pw", "main").is_err());
    }

    #[test]
    fn tampered_header_fails() {
        let sealed = seal_with("abandon ability", "pw", "test", FAST).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        v["kdf"]["r"] = 9.into();
        assert!(open_str(&v.to_string(), "pw", "test").is_err());
    }

    #[test]
    fn refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("seed.json");
        write_new_private_file(&p, b"a").unwrap();
        assert!(write_new_private_file(&p, b"b").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
