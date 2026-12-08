//! `signmessage` / `verifymessage`, compatible with zcashd.
//!
//! A message is hashed as zcashd does: double SHA-256 of the length-prefixed
//! magic `"Zcash Signed Message:\n"` followed by the length-prefixed message.
//! The signature is the 65-byte recoverable compact form (header byte
//! `27 + recovery id`, `+ 4` for a compressed key) in base64, so a signature
//! from zcashd verifies here and the other way round. Only transparent P2PKH
//! addresses can sign, as in zcashd.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ripemd::Ripemd160;
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, PublicKey, SecretKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_protocol::consensus::Network;
use zcash_transparent::address::TransparentAddress;

use crate::rpc::{AppState, RpcError, code};

type RpcResult = Result<Value, RpcError>;

const MAGIC: &str = "Zcash Signed Message:\n";

fn push_compact_size(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
    }
}

/// The digest zcashd signs for `message`.
pub fn message_hash(message: &str) -> [u8; 32] {
    let mut data = Vec::with_capacity(MAGIC.len() + message.len() + 10);
    push_compact_size(&mut data, MAGIC.len());
    data.extend_from_slice(MAGIC.as_bytes());
    push_compact_size(&mut data, message.len());
    data.extend_from_slice(message.as_bytes());
    Sha256::digest(Sha256::digest(&data)).into()
}

/// Sign with a compressed key, as zcashd's wallet keys are.
pub fn sign(sk: &SecretKey, message: &str) -> String {
    let sig = RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(message_hash(message)), sk);
    let (recid, bytes) = sig.serialize_compact();
    let mut out = [0u8; 65];
    out[0] = 27 + 4 + u8::from(recid);
    out[1..].copy_from_slice(&bytes);
    B64.encode(out)
}

fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

#[derive(Debug, PartialEq)]
pub enum Recovered {
    Malformed,
    Address(TransparentAddress),
    /// Well-formed base64 that is not a valid signature for any key.
    Invalid,
}

/// The P2PKH address whose key made `signature` over `message`.
pub fn recover(signature: &str, message: &str) -> Recovered {
    let Ok(raw) = B64.decode(signature.trim()) else {
        return Recovered::Malformed;
    };
    let Ok(raw) = <[u8; 65]>::try_from(raw.as_slice()) else {
        return Recovered::Invalid;
    };
    let header = raw[0];
    if !(27..=34).contains(&header) {
        return Recovered::Invalid;
    }
    let compressed = header >= 31;
    let Ok(recid) = RecoveryId::try_from(i32::from((header - 27) & 3)) else {
        return Recovered::Invalid;
    };
    let Ok(sig) = RecoverableSignature::from_compact(&raw[1..], recid) else {
        return Recovered::Invalid;
    };
    let Ok(pk): Result<PublicKey, _> = sig.recover_ecdsa(Message::from_digest(message_hash(message))) else {
        return Recovered::Invalid;
    };
    let hash = if compressed { hash160(&pk.serialize()) } else { hash160(&pk.serialize_uncompressed()) };
    Recovered::Address(TransparentAddress::PublicKeyHash(hash))
}

fn str_param<'a>(params: &'a [Value], i: usize, name: &str) -> Result<&'a str, RpcError> {
    params
        .get(i)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("{name} must be a string")))
}

/// A transparent key (P2PKH) address; `invalid` is zcashd's error for an
/// undecodable one, which differs between the two methods.
fn key_address(network: &Network, addr: &str, invalid: RpcError) -> Result<TransparentAddress, RpcError> {
    match Address::decode(network, addr) {
        Some(Address::Transparent(t @ TransparentAddress::PublicKeyHash(_))) => Ok(t),
        Some(Address::Transparent(_)) => Err(RpcError::new(code::TYPE_ERROR, "Address does not refer to key")),
        _ => Err(invalid),
    }
}

/// `verifymessage "address" "signature" "message"`
pub fn verifymessage(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let network = state.config.chain.network();
    let addr =
        key_address(&network, str_param(params, 0, "address")?, RpcError::new(code::TYPE_ERROR, "Invalid address"))?;
    let signature = str_param(params, 1, "signature")?;
    let message = str_param(params, 2, "message")?;
    match recover(signature, message) {
        Recovered::Malformed => Err(RpcError::new(code::INVALID_ADDRESS, "Malformed base64 encoding")),
        Recovered::Invalid => Ok(json!(false)),
        Recovered::Address(a) => Ok(json!(a == addr)),
    }
}

/// `signmessage "address" "message"`: the wallet must be unlocked.
pub async fn signmessage(state: &Arc<AppState>, params: &[Value]) -> RpcResult {
    let network = state.config.chain.network();
    let address = str_param(params, 0, "address")?;
    let message = str_param(params, 1, "message")?.to_string();
    // zcashd checks the unlock before the address.
    let Some(seed) = state.keystore.seed().await else {
        return Err(RpcError::new(
            code::UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    };
    let addr = key_address(
        &network,
        address,
        RpcError::new(code::INVALID_ADDRESS, format!("Invalid Zcash transparent address: {address}")),
    )?;
    let not_available = || RpcError::new(code::WALLET_ERROR, "Private key not available");
    let path = crate::rpc::with_w(state, move |w| Ok(w.transparent_receivers()?.get(&addr).copied())).await?;
    let (scope, index) = path.ok_or_else(not_available)?;
    tokio::task::spawn_blocking(move || -> RpcResult {
        let usk = UnifiedSpendingKey::from_seed(
            &network,
            secrecy::ExposeSecret::expose_secret(&seed),
            zip32::AccountId::ZERO,
        )
        .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("key derivation failed: {e:?}")))?;
        let sk = usk.transparent().derive_secret_key(scope, index).map_err(|_| not_available())?;
        // The derived key must be the address's key (and so the wallet's seed).
        let pk = PublicKey::from_secret_key(&sk);
        if TransparentAddress::from_pubkey(&pk) != addr {
            return Err(RpcError::new(code::WALLET_ERROR, "the unlocked seed does not match this wallet"));
        }
        Ok(json!(sign(&sk, &message)))
    })
    .await
    .map_err(|e| RpcError::new(code::MISC_ERROR, format!("internal task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_secret_bytes([byte; 32]).unwrap()
    }

    #[test]
    fn signatures_recover_the_signing_address() {
        let sk = key(7);
        let addr = TransparentAddress::from_pubkey(&PublicKey::from_secret_key(&sk));
        let sig = sign(&sk, "hello zcash");
        assert_eq!(B64.decode(&sig).unwrap().len(), 65);
        assert_eq!(recover(&sig, "hello zcash"), Recovered::Address(addr));
        // A different message recovers some other key.
        assert_ne!(recover(&sig, "hello zcash!"), Recovered::Address(addr));
        assert_eq!(recover("not base64!!", "m"), Recovered::Malformed);
        assert_eq!(recover(&B64.encode([0u8; 10]), "m"), Recovered::Invalid);
        assert_eq!(recover(&B64.encode([0u8; 65]), "m"), Recovered::Invalid);
    }

    // Produced independently with @noble/curves 1.9.7 (RFC 6979 nonces, low S,
    // as libsecp256k1), for key 0x07 * 32: the signatures must match byte for byte.
    #[test]
    fn signatures_match_an_independent_implementation() {
        let sk = key(7);
        let addr = TransparentAddress::from_pubkey(&PublicKey::from_secret_key(&sk));
        assert_eq!(
            addr,
            TransparentAddress::PublicKeyHash(
                hex::decode("a3c6b1ee4a49d9f2af3b3802974744fba924164a").unwrap().try_into().unwrap()
            )
        );
        let vectors = [
            (
                "hello zcash".to_string(),
                "H5xwxtKCyy1VS/DIAiSbKqpdtUcy8NCig70L7j8ZaYLxNTtXqmJj0pr6p1TJnS20AoWf4hyO7U+3rfDZdY7gFIA=",
            ),
            (
                "x".repeat(300),
                "H3u4xseS24aP+vjcjYqrJFWF943N7qgtMDp1e4FOupnUOAwA7ZedwmJqo/fj0SOJBjSKGKd20zBufy3fyxFn0Ko=",
            ),
        ];
        for (message, expected) in vectors {
            assert_eq!(sign(&sk, &message), expected);
            assert_eq!(recover(expected, &message), Recovered::Address(addr));
        }
    }

    #[test]
    fn message_hash_uses_the_zcash_magic_and_compact_sizes() {
        // Compact sizes cross the 0xfd boundary for long messages.
        let long = "x".repeat(300);
        let mut data = vec![22];
        data.extend_from_slice(MAGIC.as_bytes());
        data.extend_from_slice(&[0xfd, 0x2c, 0x01]);
        data.extend_from_slice(long.as_bytes());
        let expected: [u8; 32] = Sha256::digest(Sha256::digest(&data)).into();
        assert_eq!(message_hash(&long), expected);
    }
}
