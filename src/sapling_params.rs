//! Sapling Groth16 parameters, needed to create Sapling outputs.
//!
//! The files are the ones zcashd's `fetch-params` installs
//! (`sapling-spend.params`, `sapling-output.params`, ~51 MB). zipherd never
//! downloads them on its own: `zipherd fetch-params` does, once, and a send
//! that needs a Sapling output without them fails with an error naming that
//! command. Files are checked against their known size and BLAKE2b-512 hash
//! before they are parsed, so a corrupt or substituted file is an error, never
//! a panic or a bad proof.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use tokio::io::AsyncWriteExt;
use zcash_proofs::prover::LocalTxProver;

pub struct ParamFile {
    pub name: &'static str,
    pub bytes: u64,
    pub blake2b: &'static str,
}

/// zcashd's published parameters (same values as `zcash_proofs`).
pub const FILES: [ParamFile; 2] = [
    ParamFile {
        name: "sapling-spend.params",
        bytes: 47_958_396,
        blake2b: "8270785a1a0d0bc77196f000ee6d221c9c9894f55307bd9357c3f0105d31ca63991ab91324160d8f53e2bbd3c2633a6eb8bdf5205d822e7f3f73edac51b2b70c",
    },
    ParamFile {
        name: "sapling-output.params",
        bytes: 3_592_860,
        blake2b: "657e3d38dbb5cb5e7dd2970e8b03d69b4787dd907285b5a7f0790dcc8072f60bf593b32cc2d1c030e00ff5ae64bf84c5c3beb84ddc841d48264b4a171744d028",
    },
];

const DOWNLOAD_URL: &str = "https://download.z.cash/downloads";

/// The configured directory, else zcashd's default (`~/.zcash-params`).
pub fn dir(configured: Option<&Path>) -> Result<PathBuf> {
    match configured {
        Some(d) => Ok(d.to_path_buf()),
        None => zcash_proofs::default_params_folder()
            .context("no home directory for the Sapling parameters; set sapling_params_dir in zipherd.toml"),
    }
}

fn hash_hex(data: &[u8]) -> String {
    blake2b_simd::Params::new().hash_length(64).hash(data).to_hex().to_string()
}

/// Read `file` from `dir`, checking its size and hash.
fn read_checked(dir: &Path, file: &ParamFile) -> Result<Vec<u8>> {
    let path = dir.join(file.name);
    let mut data = Vec::with_capacity(file.bytes as usize);
    std::fs::File::open(&path)
        .with_context(|| format!("{} is missing", path.display()))?
        .take(file.bytes + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("reading {}", path.display()))?;
    if data.len() as u64 != file.bytes || hash_hex(&data) != file.blake2b {
        bail!("{} is not the published Sapling parameter file (wrong size or hash)", path.display());
    }
    Ok(data)
}

/// Load and verify both files. Blocking (~51 MB read and hashed).
pub fn load(dir: &Path) -> Result<LocalTxProver> {
    let spend = read_checked(dir, &FILES[0])?;
    let output = read_checked(dir, &FILES[1])?;
    // Verified above, so this does not panic.
    Ok(LocalTxProver::from_bytes(&spend, &output))
}

/// The prover, loaded once per process on first use. A failed load is not
/// cached, so installing the files fixes the next send without a restart.
pub fn prover(dir: &Path) -> Result<Arc<LocalTxProver>> {
    static CACHE: Mutex<Option<(PathBuf, Arc<LocalTxProver>)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((d, p)) = cache.as_ref()
        && d == dir
    {
        return Ok(Arc::clone(p));
    }
    let p = Arc::new(load(dir)?);
    *cache = Some((dir.to_path_buf(), Arc::clone(&p)));
    Ok(p)
}

/// Download any missing or invalid file into `dir`, as zcashd's `fetch-params`
/// does (the files are hosted in two parts). Each file is written to a
/// temporary name and renamed only after its hash checks out.
pub async fn fetch(dir: &Path, http: &reqwest::Client) -> Result<()> {
    tokio::fs::create_dir_all(dir).await.with_context(|| format!("creating {}", dir.display()))?;
    for file in &FILES {
        let path = dir.join(file.name);
        let ok = {
            let (dir, name) = (dir.to_path_buf(), file.name);
            tokio::task::spawn_blocking(move || {
                read_checked(&dir, FILES.iter().find(|f| f.name == name).expect("known file")).is_ok()
            })
            .await?
        };
        if ok {
            tracing::info!("{} already present and verified", path.display());
            continue;
        }
        tracing::info!("downloading {} ({} bytes)", file.name, file.bytes);
        let tmp = dir.join(format!("{}.part", file.name));
        let mut out = tokio::fs::File::create(&tmp).await.with_context(|| format!("creating {}", tmp.display()))?;
        let mut state = blake2b_simd::Params::new().hash_length(64).to_state();
        let mut written: u64 = 0;
        for part in 1..=2 {
            if written >= file.bytes {
                break;
            }
            let url = format!("{DOWNLOAD_URL}/{}.part.{part}", file.name);
            let mut resp =
                http.get(&url).send().await.and_then(|r| r.error_for_status()).with_context(|| url.clone())?;
            while let Some(chunk) = resp.chunk().await.with_context(|| url.clone())? {
                // Never write more than the published size.
                let take = chunk.len().min((file.bytes - written) as usize);
                state.update(&chunk[..take]);
                out.write_all(&chunk[..take]).await?;
                written += take as u64;
                if written >= file.bytes {
                    break;
                }
            }
        }
        out.flush().await?;
        out.sync_all().await?;
        drop(out);
        if written != file.bytes || state.finalize().to_hex().as_str() != file.blake2b {
            let _ = tokio::fs::remove_file(&tmp).await;
            bail!("downloaded {} does not match the published hash; nothing was installed", file.name);
        }
        tokio::fs::rename(&tmp, &path).await?;
        tracing::info!("installed {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_wrong_files_are_errors_not_panics() {
        let dir = tempfile::tempdir().unwrap();
        let e = load(dir.path()).err().unwrap().to_string();
        assert!(e.contains("sapling-spend.params is missing"), "{e}");
        std::fs::write(dir.path().join("sapling-spend.params"), vec![0u8; 47_958_396]).unwrap();
        let e = load(dir.path()).err().unwrap().to_string();
        assert!(e.contains("wrong size or hash"), "{e}");
        assert!(prover(dir.path()).is_err(), "a failed load is not cached as success");
    }

    #[test]
    fn hash_is_blake2b_512() {
        // BLAKE2b-512 of the empty input.
        assert_eq!(
            hash_hex(b""),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }
}
