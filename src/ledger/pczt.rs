//! Streaming a PCZT to the Ledger Zcash app and signing it
//! (`docs/PCZT_APDU.md` of LedgerHQ/app-zcash).
//!
//! The PCZT goes over as a fixed sequence of bundle commands: header, transparent
//! inputs, transparent outputs, Orchard actions and, for a V6 transaction,
//! Ironwood actions. Each command is a run of packets of at most 255 bytes (`P1`
//! first/next/last); the last packet of the last command carries
//! `P2_PCZT_FINISHED`, which makes the device show the transaction for review.
//! After the user approves, each signature is asked for by input or action
//! index, then verified and applied to the PCZT here.

use orchard::primitives::redpallas;
use orchard::value::Sign;
use pczt::roles::verifier::{OrchardError, TransparentError, Verifier};
use zcash_protocol::PoolType;
use zcash_transparent::address::TransparentAddress;

use super::LedgerError;
use super::app::{CLA, HARDENED, LedgerZcash, encode_path, ins};
use super::transport::{MAX_DATA, Transport};

pub const P1_FIRST: u8 = 0x00;
pub const P1_NEXT: u8 = 0x80;
pub const P1_LAST: u8 = 0x01;
pub const P2_CONTINUE: u8 = 0x00;
pub const P2_FINISHED: u8 = 0x01;

/// The app's limits (`PCZT_APDU.md`, "Common rules").
const MAX_T_INPUTS: usize = 32;
const MAX_T_OUTPUTS: usize = 10;
const MAX_ACTIONS: usize = 32;

/// Output extension tag: the receivers of the unified address the user
/// entered, other than the one the output pays.
const EXT_USER_ADDRESS: u8 = 0x02;

/// The seed and account whose keys the device signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerAccount {
    /// ZIP 32 seed fingerprint, sent with each shielded action's derivation.
    pub seed_fingerprint: [u8; 32],
    /// ZIP 32 account index.
    pub account: u32,
    /// SLIP 44 coin type of the network.
    pub coin_type: u32,
}

impl SignerAccount {
    fn zip32_path(&self) -> Vec<u32> {
        vec![32 | HARDENED, self.coin_type | HARDENED, self.account | HARDENED]
    }
}

/// One APDU of the PCZT stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
}

/// What the device was asked to sign.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signed {
    pub transparent: Vec<usize>,
    pub orchard: Vec<usize>,
    pub ironwood: Vec<usize>,
}

/// Bitcoin's CompactSize.
fn compact(n: u64) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => [&[0xfd][..], &(n as u16).to_le_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[0xfe][..], &(n as u32).to_le_bytes()].concat(),
        _ => [&[0xff][..], &n.to_le_bytes()].concat(),
    }
}

/// A `Vec<u8>` field as its own packet run: CompactSize length and bytes,
/// cut at 255 bytes.
fn field(bytes: &[u8]) -> Vec<Vec<u8>> {
    let whole = [compact(bytes.len() as u64), bytes.to_vec()].concat();
    whole.chunks(MAX_DATA).map(<[u8]>::to_vec).collect()
}

fn one(payload: Vec<u8>, what: &str) -> Result<Vec<u8>, LedgerError> {
    if payload.len() > MAX_DATA {
        return Err(LedgerError::Unsupported(format!("{what} takes {} bytes, more than one APDU", payload.len())));
    }
    Ok(payload)
}

/// `Option<u32>` as the app reads it.
fn opt_u32(v: Option<u32>) -> Vec<u8> {
    match v {
        None => vec![0],
        Some(v) => [&[1][..], &v.to_le_bytes()].concat(),
    }
}

/// Frame one bundle command's payloads; `finished` marks its last packet as
/// the end of the PCZT.
fn frame(ins: u8, payloads: Vec<Vec<u8>>, finished: bool) -> Vec<Packet> {
    let n = payloads.len();
    payloads
        .into_iter()
        .enumerate()
        .map(|(i, data)| Packet {
            ins,
            p1: if i == 0 {
                P1_FIRST
            } else if i == n - 1 {
                P1_LAST
            } else {
                P1_NEXT
            },
            p2: if finished && i == n - 1 { P2_FINISHED } else { P2_CONTINUE },
            data,
        })
        .collect()
}

fn unsupported(m: impl Into<String>) -> LedgerError {
    LedgerError::Unsupported(m.into())
}

/// The `common::Global` fields, read through their serialization (not every
/// one has a getter).
fn header(pczt: &pczt::Pczt) -> Result<(Vec<u8>, u32), LedgerError> {
    let g = serde_json::to_value(pczt.global()).map_err(|e| unsupported(format!("reading the PCZT header: {e}")))?;
    let num = |k: &str| -> Result<u32, LedgerError> {
        g.get(k)
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| unsupported(format!("PCZT header field `{k}` missing")))
    };
    let tx_version = num("tx_version")?;
    let pczt_version = match tx_version {
        5 => 1u32,
        6 => 2u32,
        v => return Err(unsupported(format!("transaction version {v} (the app signs V5 and V6)"))),
    };
    let fallback = match g.get("fallback_lock_time") {
        None | Some(serde_json::Value::Null) => None,
        Some(_) => Some(num("fallback_lock_time")?),
    };
    let tx_modifiable = u8::try_from(num("tx_modifiable")?).map_err(|_| unsupported("bad tx_modifiable"))?;
    let mut h = b"PCZT".to_vec();
    h.extend(pczt_version.to_le_bytes());
    h.extend(tx_version.to_le_bytes());
    h.extend(num("version_group_id")?.to_le_bytes());
    h.extend(num("consensus_branch_id")?.to_le_bytes());
    h.extend(opt_u32(fallback));
    h.extend(num("expiry_height")?.to_le_bytes());
    h.extend(num("coin_type")?.to_le_bytes());
    h.push(tx_modifiable);
    Ok((h, tx_version))
}

/// A BIP 32 derivation entry: compressed key, seed fingerprint, path.
fn bip32_entry(pubkey: &[u8; 33], fp: &[u8; 32], path: &[u32]) -> Result<Vec<u8>, LedgerError> {
    Ok([&pubkey[..], &fp[..], &encode_path(path)?].concat())
}

type Deriv = ([u8; 33], [u8; 32], Vec<u32>);

fn derivs(m: &std::collections::BTreeMap<[u8; 33], zcash_transparent::pczt::Bip32Derivation>) -> Vec<Deriv> {
    m.iter().map(|(pk, d)| (*pk, *d.seed_fingerprint(), d.derivation_path().iter().map(|c| c.0).collect())).collect()
}

/// User address receivers (tag `0x02`) for an output paying `paid` in pool
/// `paid_typecode`, when `user_address` is a unified address holding it.
/// `allowed` lists the other typecodes the app accepts for this output kind.
fn user_address_ext(user_address: Option<&String>, paid_typecode: u8, paid: &[u8], allowed: &[u8]) -> Vec<u8> {
    use zcash_address::unified::{Container, Encoding, Receiver};
    let Some(ua) = user_address.and_then(|s| zcash_address::unified::Address::decode(s).ok()).map(|(_, ua)| ua) else {
        return vec![];
    };
    let mut items: Vec<(u8, Vec<u8>)> = vec![];
    let mut pays_it = false;
    for r in ua.items() {
        let (tc, bytes) = match r {
            Receiver::P2pkh(b) => (0x00u8, b.to_vec()),
            Receiver::P2sh(b) => (0x01, b.to_vec()),
            Receiver::Sapling(b) => (0x02, b.to_vec()),
            Receiver::Orchard(b) => (0x03, b.to_vec()),
            _ => continue,
        };
        if tc == paid_typecode {
            pays_it = bytes == paid;
        } else if allowed.contains(&tc) {
            items.push((tc, bytes));
        }
    }
    // Only an address that holds the paid receiver describes this output.
    if !pays_it || (paid_typecode < 2 && items.is_empty()) {
        return vec![];
    }
    items.sort();
    let value: Vec<u8> = items.into_iter().flat_map(|(tc, b)| std::iter::once(tc).chain(b)).collect();
    [vec![EXT_USER_ADDRESS, value.len() as u8], value].concat()
}

fn transparent_packets(pczt: &pczt::Pczt, acct: &SignerAccount) -> Result<(Vec<Packet>, Vec<Packet>), LedgerError> {
    let mut ins_payloads = vec![];
    let mut outs_payloads = vec![];
    Verifier::new(pczt.clone())
        .with_transparent(|b| {
            let fail = |m: String| TransparentError::Custom(m);
            if b.inputs().len() > MAX_T_INPUTS || b.outputs().len() > MAX_T_OUTPUTS {
                return Err(fail(format!(
                    "{} transparent inputs and {} outputs (the app takes at most {MAX_T_INPUTS} and {MAX_T_OUTPUTS})",
                    b.inputs().len(),
                    b.outputs().len()
                )));
            }
            ins_payloads.push(compact(b.inputs().len() as u64));
            for (i, input) in b.inputs().iter().enumerate() {
                let mut small = input.prevout_txid().as_ref().to_vec();
                small.extend(input.prevout_index().to_le_bytes());
                small.extend(opt_u32(*input.sequence()));
                small.extend(input.value().into_u64().to_le_bytes());
                ins_payloads.push(small);
                let addr = TransparentAddress::from_script_from_chain(input.script_pubkey())
                    .filter(|a| matches!(a, TransparentAddress::PublicKeyHash(_)))
                    .ok_or_else(|| fail(format!("transparent input {i} is not P2PKH")))?;
                ins_payloads.extend(field(&crate::wallet::script_bytes(&addr)));
                // Exactly one derivation: ours.
                let d = derivs(input.bip32_derivation());
                let (pk, fp, path) = d
                    .iter()
                    .find(|(_, fp, path)| {
                        *fp == acct.seed_fingerprint
                            && path.len() == 5
                            && path[1] == acct.coin_type | HARDENED
                            && path[2] == acct.account | HARDENED
                    })
                    .ok_or_else(|| fail(format!("transparent input {i} has no BIP 44 path of this account")))?;
                let mut sign = vec![input.sighash_type().encode()];
                sign.extend(compact(1));
                sign.extend(bip32_entry(pk, fp, path).map_err(|e| fail(e.to_string()))?);
                ins_payloads.push(sign);
            }
            outs_payloads.push(compact(b.outputs().len() as u64));
            for (i, output) in b.outputs().iter().enumerate() {
                outs_payloads.push(output.value().into_u64().to_le_bytes().to_vec());
                let addr = TransparentAddress::from_script_pubkey(output.script_pubkey())
                    .ok_or_else(|| fail(format!("transparent output {i} is not P2PKH or P2SH")))?;
                outs_payloads.extend(field(&crate::wallet::script_bytes(&addr)));
                // Change of this account (internal scope) is declared, so the
                // device checks it and leaves it out of the review.
                let change = derivs(output.bip32_derivation()).into_iter().find(|(_, fp, path)| {
                    *fp == acct.seed_fingerprint
                        && path.len() == 5
                        && path[1] == acct.coin_type | HARDENED
                        && path[2] == acct.account | HARDENED
                        && path[3] == 1
                });
                let mut d = vec![];
                match change {
                    Some((pk, fp, path)) => {
                        d.extend(compact(1));
                        d.extend(bip32_entry(&pk, &fp, &path).map_err(|e| fail(e.to_string()))?);
                    }
                    None => {
                        d.extend(compact(0));
                        let (tc, hash) = match addr {
                            TransparentAddress::PublicKeyHash(h) => (0u8, h),
                            TransparentAddress::ScriptHash(h) => (1u8, h),
                        };
                        d.extend(user_address_ext(output.user_address().as_ref(), tc, &hash, &[0x02, 0x03]));
                    }
                }
                outs_payloads.push(d);
            }
            Ok(())
        })
        .map_err(|e| match e {
            TransparentError::Custom(m) => unsupported(m),
            e => unsupported(format!("transparent part: {e:?}")),
        })?;
    for p in ins_payloads.iter().chain(&outs_payloads) {
        if p.len() > MAX_DATA {
            return Err(unsupported("a transparent packet exceeds one APDU"));
        }
    }
    Ok((
        frame(ins::PCZT_TRANSPARENT_INPUT, ins_payloads, false),
        frame(ins::PCZT_TRANSPARENT_OUTPUT, outs_payloads, false),
    ))
}

/// The payloads of one Orchard-protocol bundle (Orchard or Ironwood), and the
/// indices of its real spends (the ones the device signs).
fn action_payloads(
    b: &orchard::pczt::Bundle,
    acct: &SignerAccount,
    ironwood: bool,
) -> Result<(Vec<Vec<u8>>, Vec<usize>), String> {
    let pool = if ironwood { "Ironwood" } else { "Orchard" };
    if b.actions().len() > MAX_ACTIONS {
        return Err(format!("{} {pool} actions (the app takes at most {MAX_ACTIONS})", b.actions().len()));
    }
    let zip32 = [&acct.seed_fingerprint[..], &encode_path(&acct.zip32_path()).map_err(|e| e.to_string())?].concat();
    let mut p = vec![compact(b.actions().len() as u64)];
    let mut real = vec![];
    for (i, a) in b.actions().iter().enumerate() {
        let missing = |what: &str| format!("{pool} action {i} lacks its {what} (a redacted PCZT?)");
        let s = a.spend();
        let spend_value = s.value().ok_or_else(|| missing("spent value"))?.inner();
        if spend_value != 0 {
            // A real spend must be of the account the device signs for.
            if let Some(d) = s.zip32_derivation() {
                let path: Vec<u32> = d.derivation_path().iter().map(|c| c.index()).collect();
                if *d.seed_fingerprint() != acct.seed_fingerprint || path != acct.zip32_path() {
                    return Err(format!("{pool} action {i} spends a note of another seed or account"));
                }
            }
            real.push(i);
        }
        let mut small = a.cv_net().to_bytes().to_vec();
        small.extend(s.nullifier().to_bytes());
        small.extend(<[u8; 32]>::from(s.rk()));
        small.extend(s.recipient().ok_or_else(|| missing("spent note's recipient"))?.to_raw_address_bytes());
        small.extend(spend_value.to_le_bytes());
        small.extend(s.rho().ok_or_else(|| missing("spent note's rho"))?.to_bytes());
        small.extend(s.rseed().as_ref().ok_or_else(|| missing("spent note's rseed"))?.as_bytes());
        small.extend(s.alpha().ok_or_else(|| missing("alpha"))?.to_bytes());
        p.push(small);
        p.push(zip32.clone());
        let o = a.output();
        let note = o.encrypted_note();
        p.push([o.cmx().to_bytes(), note.epk_bytes].concat());
        p.extend(field(&note.enc_ciphertext));
        p.extend(field(&note.out_ciphertext));
        let recipient = o.recipient().ok_or_else(|| missing("output recipient"))?.to_raw_address_bytes();
        let mut meta = recipient.to_vec();
        let value = o.value().ok_or_else(|| missing("output value"))?.inner();
        meta.extend(value.to_le_bytes());
        meta.extend(o.rseed().as_ref().ok_or_else(|| missing("output rseed"))?.as_bytes());
        meta.extend(a.rcv().as_ref().ok_or_else(|| missing("rcv"))?.to_bytes());
        if ironwood {
            // notePlaintextVersion: the Ironwood pool carries V3 plaintexts.
            meta.push(0x03);
        }
        if value != 0 {
            meta.extend(user_address_ext(o.user_address().as_ref(), 0x03, &recipient, &[0x00, 0x01, 0x02]));
        }
        p.push(meta);
    }
    if !b.actions().is_empty() {
        let (magnitude, sign) = b.value_sum().magnitude_sign();
        let mut t = vec![b.flag_byte()];
        t.extend(magnitude.to_le_bytes());
        t.push(matches!(sign, Sign::Negative) as u8);
        t.extend(b.anchor().to_bytes());
        p.push(t);
    }
    if p.iter().any(|x| x.len() > MAX_DATA) {
        return Err(format!("a {pool} packet exceeds one APDU"));
    }
    Ok((p, real))
}

/// The whole APDU stream for `pczt`, and which inputs and actions the device
/// will be asked to sign.
pub fn packets(pczt: &pczt::Pczt, acct: &SignerAccount) -> Result<(Vec<Packet>, Signed), LedgerError> {
    if pczt.has_data_in_pool(PoolType::SAPLING) {
        return Err(unsupported("Sapling spends and outputs (the app signs transparent, Orchard and Ironwood)"));
    }
    let (h, tx_version) = header(pczt)?;
    let mut out = frame(ins::PCZT_HEADER, vec![one(h, "the header")?], false);
    let (t_in, t_out) = transparent_packets(pczt, acct)?;
    let mut signed = Signed::default();
    Verifier::new(pczt.clone())
        .with_transparent::<(), _>(|b| {
            signed.transparent = (0..b.inputs().len()).collect();
            Ok(())
        })
        .map_err(|e| unsupported(format!("{e:?}")))?;
    out.extend(t_in);
    out.extend(t_out);

    let mut orchard = None;
    let mut ironwood = None;
    Verifier::new(pczt.clone())
        .with_orchard(|b| {
            orchard = Some(action_payloads(b, acct, false).map_err(OrchardError::Custom)?);
            Ok(())
        })
        .and_then(|v| {
            v.with_ironwood(|b| {
                ironwood = Some(action_payloads(b, acct, true).map_err(OrchardError::Custom)?);
                Ok(())
            })
        })
        .map_err(|e| match e {
            OrchardError::Custom(m) => unsupported(m),
            e => unsupported(format!("shielded part: {e:?}")),
        })?;
    let (o_payloads, o_real) = orchard.ok_or_else(|| unsupported("no Orchard bundle"))?;
    let (i_payloads, i_real) = ironwood.ok_or_else(|| unsupported("no Ironwood bundle"))?;
    signed.orchard = o_real;
    if tx_version == 5 {
        if i_payloads.len() > 1 {
            return Err(unsupported("Ironwood actions in a V5 transaction"));
        }
        out.extend(frame(ins::PCZT_ORCHARD_ACTION, o_payloads, true));
    } else {
        out.extend(frame(ins::PCZT_ORCHARD_ACTION, o_payloads, false));
        out.extend(frame(ins::PCZT_IRONWOOD_ACTION, i_payloads, true));
        signed.ironwood = i_real;
    }
    Ok((out, signed))
}

/// A device DER signature as `secp256k1` takes it (low S).
fn parse_der(sig: &[u8]) -> Result<secp256k1::ecdsa::Signature, LedgerError> {
    let mut der = sig.to_vec();
    // Some Ledger apps flag the parity of R in the first byte.
    if der.first() == Some(&0x31) {
        der[0] = 0x30;
    }
    let mut s = secp256k1::ecdsa::Signature::from_der(&der)
        .map_err(|e| LedgerError::BadSignature(format!("not a DER signature: {e}")))?;
    s.normalize_s();
    Ok(s)
}

impl<T: Transport> LedgerZcash<T> {
    /// Stream `pczt` to the device, which shows it for review; once the user
    /// approves, collect a signature for every transparent input and every
    /// real shielded spend, verify each against the transaction and apply it.
    ///
    /// The device checks the transaction itself (re-derives spends, decrypts
    /// outputs, binds change to the account), so this does not repeat the
    /// software signer's checks; callers still show their own summary.
    pub fn sign_pczt(&mut self, pczt: pczt::Pczt, acct: &SignerAccount) -> Result<pczt::Pczt, LedgerError> {
        if acct.coin_type != self.coin_type() {
            return Err(unsupported("the account's network is not the app's"));
        }
        let (stream, which) = packets(&pczt, acct)?;
        for p in &stream {
            self.call(CLA, p.ins, p.p1, p.p2, &p.data)?;
        }

        // The device's transparent signatures verify against the key named by
        // each input's derivation; the PCZT signer finds that key through the
        // P2PKH preimage.
        let mut keys = vec![];
        Verifier::new(pczt.clone())
            .with_transparent::<(), _>(|b| {
                for input in b.inputs() {
                    keys.push(
                        derivs(input.bip32_derivation())
                            .into_iter()
                            .find(|(_, fp, path)| *fp == acct.seed_fingerprint && path.len() == 5)
                            .map(|(pk, _, _)| pk),
                    );
                }
                Ok(())
            })
            .map_err(|e| unsupported(format!("{e:?}")))?;
        let pczt = pczt::roles::updater::Updater::new(pczt)
            .update_transparent_with(|mut u| {
                for (i, pk) in keys.iter().enumerate() {
                    if let Some(pk) = pk {
                        u.update_input_with(i, |mut inp| {
                            inp.set_hash160_preimage(pk.to_vec());
                            Ok(())
                        })?;
                    }
                }
                Ok(())
            })
            .map_err(|e| unsupported(format!("naming the input keys: {e:?}")))?
            .finish();

        let mut signer =
            pczt::roles::signer::Signer::new(pczt).map_err(|e| unsupported(format!("not signable: {e:?}")))?;
        for &i in &which.transparent {
            let r = self.call(CLA, ins::PCZT_SIGN_TRANSPARENT, 0, i as u8, &[])?;
            let (der, sighash) = r.split_at(r.len().saturating_sub(1));
            if sighash != [0x01] {
                return Err(LedgerError::BadSignature(format!("input {i}: sighash type {sighash:?}, not SIGHASH_ALL")));
            }
            signer
                .append_transparent_signature(i, parse_der(der)?)
                .map_err(|e| LedgerError::BadSignature(format!("transparent input {i}: {e:?}")))?;
        }
        for (pool_ins, list, ironwood) in
            [(ins::PCZT_SIGN_ORCHARD, &which.orchard, false), (ins::PCZT_SIGN_IRONWOOD, &which.ironwood, true)]
        {
            for &i in list {
                let r = self.call(CLA, pool_ins, 0, i as u8, &[])?;
                let bytes: [u8; 64] = r
                    .try_into()
                    .map_err(|r: Vec<u8>| LedgerError::BadSignature(format!("signature of {} bytes", r.len())))?;
                let sig = redpallas::Signature::<redpallas::SpendAuth>::from(bytes);
                let applied = if ironwood {
                    signer.apply_ironwood_signature(i, sig)
                } else {
                    signer.apply_orchard_signature(i, sig)
                };
                applied.map_err(|e| {
                    LedgerError::BadSignature(format!(
                        "{} action {i}: {e:?}",
                        if ironwood { "Ironwood" } else { "Orchard" }
                    ))
                })?;
            }
        }
        Ok(signer.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_sizes() {
        assert_eq!(compact(0), vec![0]);
        assert_eq!(compact(252), vec![252]);
        assert_eq!(compact(580), vec![0xfd, 0x44, 0x02]);
        assert_eq!(compact(0x1_0000), vec![0xfe, 0, 0, 1, 0]);
    }

    #[test]
    fn a_580_byte_ciphertext_is_cut_into_apdus() {
        let f = field(&[7u8; 580]);
        assert_eq!(f.iter().map(Vec::len).collect::<Vec<_>>(), vec![255, 255, 73]);
        assert_eq!(&f[0][..3], &[0xfd, 0x44, 0x02]);
    }

    #[test]
    fn framing_marks_first_next_last_and_finished() {
        let ps = frame(0x56, vec![vec![1], vec![2], vec![3]], true);
        assert_eq!(
            ps.iter().map(|p| (p.p1, p.p2)).collect::<Vec<_>>(),
            vec![(P1_FIRST, P2_CONTINUE), (P1_NEXT, P2_CONTINUE), (P1_LAST, P2_FINISHED)]
        );
        // A one-packet command (e.g. an empty bundle) is FIRST, and may finish.
        let ps = frame(0x58, vec![vec![0]], true);
        assert_eq!((ps[0].p1, ps[0].p2), (P1_FIRST, P2_FINISHED));
    }
}
