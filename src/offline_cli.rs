//! Commands for the offline signing machine: create its seed, export the
//! viewing key for the online watch-only wallet, and sign PCZTs. None of them
//! touch the network.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use bip0039::{English, Mnemonic};
use secrecy::{ExposeSecret, SecretVec};
use zeroize::Zeroizing;

use crate::config::Config;

fn load_seed(config: &Config) -> Result<SecretVec<u8>> {
    let path = config.seed_path();
    if !path.exists() {
        bail!("no seed in {}; run `zipherd init --offline` first", config.datadir.display());
    }
    let passphrase = crate::read_passphrase(false)?;
    let phrase = crate::secrets::read_sealed(&path, passphrase.as_str(), config.chain.bitcoind_name())?;
    let mnemonic =
        Mnemonic::<English>::from_phrase(phrase.as_str()).context("the sealed recovery phrase is invalid")?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    Ok(SecretVec::new(seed.to_vec()))
}

fn testnet_flag(config: &Config) -> &'static str {
    config.chain.flag()
}

/// `zipherd init --offline [--restore]`: only the encrypted seed.
pub fn init(config: &Config, restore: bool) -> Result<()> {
    let seed_path = config.seed_path();
    if seed_path.exists() || config.wallet_db_path().exists() {
        bail!("a wallet already exists in {}", config.datadir.display());
    }
    let phrase: Zeroizing<String> = if restore {
        // Not echoed on a terminal.
        let line = if std::io::stdin().is_terminal() {
            Zeroizing::new(rpassword::prompt_password("Recovery phrase (24 words, not shown): ")?)
        } else {
            let mut line = Zeroizing::new(String::new());
            std::io::stdin().lock().read_line(&mut line)?;
            line
        };
        Zeroizing::new(line.split_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        Zeroizing::new(Mnemonic::<English>::generate(bip0039::Count::Words24).phrase().to_string())
    };
    Mnemonic::<English>::from_phrase(phrase.as_str()).context("invalid recovery phrase")?;
    let passphrase = crate::read_passphrase(true)?;
    crate::secrets::write_sealed(&seed_path, phrase.as_str(), passphrase.as_str(), config.chain.bitcoind_name())?;
    crate::secrets::read_sealed(&seed_path, passphrase.as_str(), config.chain.bitcoind_name())?;
    if !restore {
        let mut out = std::io::stdout().lock();
        writeln!(out, "Recovery phrase (shown once; write it down and store it offline):\n\n{}\n", phrase.as_str())?;
    }
    eprintln!(
        "Offline signer created in {}. Next: `zipherd{} export-watch` for the online watch-only wallet.",
        config.datadir.display(),
        testnet_flag(config)
    );
    Ok(())
}

/// `zipherd export-watch`: what the online watch-only wallet needs.
pub fn export_watch(config: &Config, account: u32) -> Result<()> {
    let seed = load_seed(config)?;
    let network = config.chain.network();
    let index = zip32::AccountId::try_from(account).map_err(|_| anyhow!("bad --account"))?;
    let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), index)
        .map_err(|e| anyhow!("key derivation failed: {e:?}"))?;
    let ufvk = crate::wallet::UfvkText::text(&usk.to_unified_full_viewing_key(), &network)?;
    let fp = zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret()).context("seed too short")?;
    let fp = hex::encode(fp.to_bytes());
    let mut out = std::io::stdout().lock();
    writeln!(out, "viewing key: {ufvk}\nseed fingerprint: {fp}\naccount: {account}")?;
    eprintln!(
        "\nOn the online machine:\n  zipherd{} init --viewing-key --birthday <height> --seed-fingerprint {fp} --account {account}\n\
         and paste the viewing key when asked. The viewing key reveals this wallet's balances and history: \
         move it like a confidential document.",
        testnet_flag(config)
    );
    Ok(())
}

fn read_pczt(path: &Path) -> Result<pczt::Pczt> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    match std::str::from_utf8(&bytes) {
        Ok(text) => crate::pczt_wallet::decode(text).map_err(|e| anyhow!(e)),
        Err(_) => pczt::Pczt::parse(&bytes).map_err(|e| anyhow!("not a valid PCZT: {e:?}")),
    }
}

/// `zipherd signpczt --in unsigned --out signed`.
pub fn sign(
    config: &Config,
    input: &Path,
    output: &Path,
    yes: bool,
    account: u32,
    allowlist: Option<&Path>,
) -> Result<()> {
    if output.exists() {
        bail!("{} already exists", output.display());
    }
    let allowed = match allowlist {
        Some(p) => Some(crate::offline::parse_allowlist(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )),
        None => None,
    };
    let pczt = read_pczt(input)?;
    let seed = load_seed(config)?;
    let network = config.chain.network();
    let index = zip32::AccountId::try_from(account).map_err(|_| anyhow!("bad --account"))?;
    let mut signer =
        crate::offline::SeedSigner::new(&network, &seed, index).map_err(|e| anyhow!("refusing to sign: {e}"))?;
    // Everything that decides whether to sign (the strict checks, the
    // allowlist, the operator's answer) comes before any signature exists.
    let review = |summary: &crate::offline::Summary| -> Result<(), String> {
        eprintln!("{}", summary.render());
        if let Some(allowed) = &allowed {
            crate::offline::check_allowlist(summary, allowed).map_err(|e| format!("refusing to sign: {e}"))?;
            eprintln!("Every recipient is on the allowlist.");
        }
        if !yes {
            eprint!("Sign this transaction? Type yes to sign: ");
            let mut answer = String::new();
            std::io::stderr()
                .flush()
                .and_then(|()| std::io::stdin().lock().read_line(&mut answer))
                .map_err(|e| format!("reading the answer: {e}"))?;
            if answer.trim() != "yes" {
                return Err("not signed".into());
            }
        }
        Ok(())
    };
    let (signed, summary) =
        crate::offline::sign_after_review(pczt, &network, &mut signer, review).map_err(|e| anyhow!(e))?;
    let mut text = crate::pczt_wallet::encode(signed).map_err(|e| anyhow!(e))?;
    text.push('\n');
    // Owner-only: a signed PCZT is a spendable transaction until it expires.
    crate::secrets::write_new_private_file(output, text.as_bytes())?;
    eprintln!(
        "Signed {}. Take {} back to the online machine and send it with `sendpczt`.",
        summary.txid,
        output.display()
    );
    Ok(())
}

/// `zipherd decodepczt --in file`: what it pays, without keys.
pub fn decode(config: &Config, input: &Path) -> Result<()> {
    let pczt = read_pczt(input)?;
    let s = crate::offline::summarize(&pczt, &config.chain.network(), None, false).map_err(|e| anyhow!(e))?;
    println!("{}", s.render());
    Ok(())
}
