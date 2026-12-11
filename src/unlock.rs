//! Bitcoin Core-style wallet unlocking: `walletpassphrase` decrypts the seed
//! into memory for a limited time; `walletlock` (or the timeout) wipes it.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bip0039::{English, Mnemonic};
use secrecy::{ExposeSecret, SecretVec};
use tokio::sync::Mutex;

use crate::config::Config;
use crate::secrets;

/// Bitcoin Core caps the timeout at 100,000,000 seconds.
pub const MAX_TIMEOUT_SECS: u64 = 100_000_000;

struct Unlocked {
    seed: SecretVec<u8>,
    until: Instant,
    until_unix: u64,
    generation: u64,
}

#[derive(Default)]
pub struct Keystore {
    inner: Mutex<Option<Unlocked>>,
    generation: std::sync::atomic::AtomicU64,
}

#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("The wallet passphrase entered was incorrect.")]
    WrongPassphrase,
    #[error("{0}")]
    Other(String),
}

impl Keystore {
    /// Decrypt the seed and keep it for `timeout`. Spawns the relock timer.
    pub async fn unlock(
        self: &Arc<Self>,
        config: &Config,
        passphrase: String,
        timeout: Duration,
    ) -> Result<(), UnlockError> {
        // A `walletlock` that lands while scrypt runs bumps this; it then wins.
        let started = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let path = config.seed_path();
        let network = config.chain.bitcoind_name().to_string();
        // scrypt is deliberately slow; keep it off the async workers.
        let seed = tokio::task::spawn_blocking(move || -> Result<SecretVec<u8>, UnlockError> {
            let passphrase = zeroize::Zeroizing::new(passphrase);
            let phrase = secrets::read_sealed(&path, &passphrase, &network).map_err(|e| {
                if e.to_string().contains("wrong passphrase") {
                    UnlockError::WrongPassphrase
                } else {
                    UnlockError::Other(format!("{e:#}"))
                }
            })?;
            let mnemonic = Mnemonic::<English>::from_phrase(phrase.as_str())
                .map_err(|e| UnlockError::Other(format!("stored phrase is invalid: {e}")))?;
            Ok(SecretVec::new(mnemonic.to_seed("").to_vec()))
        })
        .await
        .map_err(|e| UnlockError::Other(format!("unlock task failed: {e}")))??;

        let mut slot = self.inner.lock().await;
        let generation = started + 1;
        if self
            .generation
            .compare_exchange(
                started,
                generation,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            return Err(UnlockError::Other("the wallet was locked while it was being unlocked".into()));
        }
        let until_unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() + timeout.as_secs();
        *slot = Some(Unlocked { seed, until: Instant::now() + timeout, until_unix, generation });
        drop(slot);

        // A weak reference: an unloaded wallet's seed is freed now, not when the timer fires.
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let Some(me) = me.upgrade() else { return };
            let mut guard = me.inner.lock().await;
            if guard.as_ref().is_some_and(|u| u.generation == generation) {
                *guard = None;
            }
        });
        Ok(())
    }

    /// Unlock with `seed` directly (tests).
    #[cfg(test)]
    pub async fn unlock_with_seed(&self, seed: SecretVec<u8>) {
        let until = Instant::now() + Duration::from_secs(3600);
        *self.inner.lock().await = Some(Unlocked { seed, until, until_unix: 0, generation: 0 });
    }

    pub async fn lock(&self) {
        let mut slot = self.inner.lock().await;
        self.generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *slot = None;
    }

    /// Unix time the wallet relocks at, or 0 when locked (`getwalletinfo.unlocked_until`).
    pub async fn unlocked_until(&self) -> u64 {
        let mut guard = self.inner.lock().await;
        expire(&mut guard);
        guard.as_ref().map(|u| u.until_unix).unwrap_or(0)
    }

    /// A copy of the seed if unlocked. The copy is zeroized on drop.
    /// Whether a seed is unlocked now (without copying it).
    pub async fn is_unlocked(&self) -> bool {
        let mut guard = self.inner.lock().await;
        expire(&mut guard);
        guard.is_some()
    }

    pub async fn seed(&self) -> Option<SecretVec<u8>> {
        let mut guard = self.inner.lock().await;
        expire(&mut guard);
        guard.as_ref().map(|u| SecretVec::new(u.seed.expose_secret().clone()))
    }
}

fn expire(slot: &mut Option<Unlocked>) {
    if slot.as_ref().is_some_and(|u| Instant::now() >= u.until) {
        *slot = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Chain, FileConfig};

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    fn config(dir: &std::path::Path) -> Config {
        let c = Config::load_from(dir, FileConfig::default(), Some(Chain::Test), Some("https://x:443".into())).unwrap();
        std::fs::create_dir_all(&c.datadir).unwrap();
        secrets::write_sealed(&c.seed_path(), PHRASE, "correct horse battery", "test").unwrap();
        c
    }

    #[tokio::test]
    async fn unlock_lock_and_wrong_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let c = config(dir.path());
        let ks = Arc::new(Keystore::default());
        assert!(ks.seed().await.is_none());
        assert!(matches!(
            ks.unlock(&c, "nope".into(), Duration::from_secs(60)).await,
            Err(UnlockError::WrongPassphrase)
        ));
        ks.unlock(&c, "correct horse battery".into(), Duration::from_secs(60)).await.unwrap();
        assert_eq!(ks.seed().await.unwrap().expose_secret().len(), 64);
        assert!(ks.unlocked_until().await > 0);
        ks.lock().await;
        assert!(ks.seed().await.is_none());
        assert_eq!(ks.unlocked_until().await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn relocks_after_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let c = config(dir.path());
        let ks = Arc::new(Keystore::default());
        ks.unlock(&c, "correct horse battery".into(), Duration::from_secs(5)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert!(ks.inner.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_lock_during_unlock_wins() {
        let dir = tempfile::tempdir().unwrap();
        let c = config(dir.path());
        let ks = Arc::new(Keystore::default());
        let unlocking = {
            let (ks, c) = (Arc::clone(&ks), c.clone());
            tokio::spawn(async move { ks.unlock(&c, "correct horse battery".into(), Duration::from_secs(600)).await })
        };
        // scrypt takes far longer than this; lock lands while it runs.
        tokio::time::sleep(Duration::from_millis(20)).await;
        ks.lock().await;
        assert!(unlocking.await.unwrap().is_err());
        assert!(ks.seed().await.is_none());
        // A later unlock still works.
        ks.unlock(&c, "correct horse battery".into(), Duration::from_secs(60)).await.unwrap();
        assert!(ks.seed().await.is_some());
    }

    #[tokio::test]
    async fn the_relock_timer_does_not_keep_the_seed_alive() {
        let dir = tempfile::tempdir().unwrap();
        let c = config(dir.path());
        let ks = Arc::new(Keystore::default());
        ks.unlock(&c, "correct horse battery".into(), Duration::from_secs(600)).await.unwrap();
        let weak = Arc::downgrade(&ks);
        drop(ks);
        assert!(weak.upgrade().is_none());
    }
}
