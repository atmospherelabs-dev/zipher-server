//! The byte layout Zakura Common defines for post-quantum signing requests and
//! their signatures (`transaction::builder::pq_signing_encoding`, version 1,
//! Common 7.0.0-alpha.7 and later): a request batch begins with `ZPQR`, a
//! signature batch with `ZPQG`. A signer outside Rust (an HSM approval
//! pipeline) can parse it from that specification alone.
//!
//! The wallet libraries zipherd builds on (wallet-libraries main) still pin a
//! Common without this module, and the CI refuses two Zakura families in one
//! build, so the layout is written here from Common's specification and
//! checked byte for byte against vectors from Common's own encoder and decoder
//! (`testdata/pq_signing_vectors.json`). When the wallet libraries move to that
//! Common, these functions give way to Common's.
//!
//! Request batch: `ZPQR`, version `0x01`, count (u32 LE), then per request:
//! identifier (u32 LE, the input's index among the post-quantum inputs),
//! scheme (1 byte; Bonsai = 1), public key (40 bytes for Bonsai), digest (32
//! bytes), context length (1 byte) and context (`ZcashT`).
//!
//! Signature batch: `ZPQG`, version `0x01`, count (u32 LE), then per signature:
//! identifier (u32 LE, copied from the request), scheme, bare signature (7,812
//! bytes for Bonsai, no hash-type byte).
//!
//! A decoder refuses the whole batch for a wrong magic or version, a batch
//! that ends inside its header or an entry, bytes after the last entry, an
//! unknown scheme, a context other than the scheme's, or a repeated identifier.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use zcash_transparent::pq::ParameterSet;

pub const REQUESTS_MAGIC: [u8; 4] = *b"ZPQR";
pub const SIGNATURES_MAGIC: [u8; 4] = *b"ZPQG";
pub const VERSION: u8 = 1;

/// The context every Bonsai spend is signed under (`ZcashT`).
pub const SIGNING_CONTEXT: &[u8] = zcash_transparent::pq::output::SIGNING_CONTEXT;

/// One signature a transaction needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The input's index among the transaction's post-quantum inputs.
    pub id: u32,
    pub public_key: Vec<u8>,
    pub digest: [u8; 32],
}

/// The only scheme zipherd signs.
fn scheme_byte() -> u8 {
    ParameterSet::Bonsai.address_scheme().byte()
}

fn header(magic: [u8; 4], count: usize) -> Result<Vec<u8>> {
    let mut out = magic.to_vec();
    out.push(VERSION);
    out.extend_from_slice(&u32::try_from(count)?.to_le_bytes());
    Ok(out)
}

/// A request batch for `requests` (Bonsai, context `ZcashT`), in order.
pub fn encode_requests(requests: &[Request]) -> Result<Vec<u8>> {
    let mut out = header(REQUESTS_MAGIC, requests.len())?;
    let mut seen = BTreeSet::new();
    for r in requests {
        if !seen.insert(r.id) {
            bail!("two requests carry identifier {}", r.id);
        }
        if r.public_key.len() != ParameterSet::Bonsai.public_key_bytes() {
            bail!("request {}: a Bonsai public key is {} bytes", r.id, ParameterSet::Bonsai.public_key_bytes());
        }
        out.extend_from_slice(&r.id.to_le_bytes());
        out.push(scheme_byte());
        out.extend_from_slice(&r.public_key);
        out.extend_from_slice(&r.digest);
        out.push(u8::try_from(SIGNING_CONTEXT.len())?);
        out.extend_from_slice(SIGNING_CONTEXT);
    }
    Ok(out)
}

/// A signature batch answering requests by identifier, in order.
pub fn encode_signatures(signatures: &[(u32, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut out = header(SIGNATURES_MAGIC, signatures.len())?;
    let mut seen = BTreeSet::new();
    for (id, sig) in signatures {
        if !seen.insert(*id) {
            bail!("two signatures answer identifier {id}");
        }
        if sig.len() != ParameterSet::Bonsai.signature_bytes() {
            bail!("signature {id} is {} bytes, not {}", sig.len(), ParameterSet::Bonsai.signature_bytes());
        }
        out.extend_from_slice(&id.to_le_bytes());
        out.push(scheme_byte());
        out.extend_from_slice(sig);
    }
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!("the batch ends inside an entry");
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    /// The parameter set of a scheme byte; only Bonsai is defined.
    fn scheme(&mut self) -> Result<ParameterSet> {
        match self.u8()? {
            b if b == scheme_byte() => Ok(ParameterSet::Bonsai),
            b => bail!("unknown signature scheme {b}"),
        }
    }
}

fn read_header(bytes: &[u8], magic: [u8; 4]) -> Result<(u32, Reader<'_>)> {
    let mut r = Reader(bytes);
    if r.take(4).map_err(|_| anyhow::anyhow!("the batch ends inside its header"))? != magic {
        bail!("the batch does not begin with {}", String::from_utf8_lossy(&magic));
    }
    let version = r.u8().map_err(|_| anyhow::anyhow!("the batch ends inside its header"))?;
    if version != VERSION {
        bail!("batch layout version {version} is not {VERSION}");
    }
    let count = r.u32().map_err(|_| anyhow::anyhow!("the batch ends inside its header"))?;
    Ok((count, r))
}

/// Decode a request batch, refusing it whole if any part breaks the layout.
pub fn decode_requests(bytes: &[u8]) -> Result<Vec<Request>> {
    let (count, mut r) = read_header(bytes, REQUESTS_MAGIC)?;
    let mut out = vec![];
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let id = r.u32()?;
        let params = r.scheme()?;
        let public_key = r.take(params.public_key_bytes())?.to_vec();
        let digest: [u8; 32] = r.take(32)?.try_into()?;
        let n = usize::from(r.u8()?);
        if r.take(n)? != SIGNING_CONTEXT {
            bail!("request {id} names a signing context other than ZcashT");
        }
        if !seen.insert(id) {
            bail!("two requests carry identifier {id}");
        }
        out.push(Request { id, public_key, digest });
    }
    if !r.0.is_empty() {
        bail!("{} bytes follow the last request", r.0.len());
    }
    Ok(out)
}

/// Decode a signature batch, refusing it whole if any part breaks the layout.
/// Whether each signature answers a request and verifies is checked apart.
pub fn decode_signatures(bytes: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    let (count, mut r) = read_header(bytes, SIGNATURES_MAGIC)?;
    let mut out = vec![];
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let id = r.u32()?;
        let params = r.scheme()?;
        let sig = r.take(params.signature_bytes())?.to_vec();
        if !seen.insert(id) {
            bail!("two signatures answer identifier {id}");
        }
        out.push((id, sig));
    }
    if !r.0.is_empty() {
        bail!("{} bytes follow the last signature", r.0.len());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../testdata/pq_signing_vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn requests(v: &Value) -> Vec<Request> {
        v["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Request {
                id: r["id"].as_u64().unwrap() as u32,
                public_key: hex::decode(r["public_key_hex"].as_str().unwrap()).unwrap(),
                digest: hex::decode(r["digest_hex"].as_str().unwrap()).unwrap().try_into().unwrap(),
            })
            .collect()
    }

    #[test]
    fn requests_match_commons_encoder_byte_for_byte() {
        let v = vectors();
        assert_eq!(hex::encode(SIGNING_CONTEXT), v["signing_context_hex"].as_str().unwrap());
        let ours = encode_requests(&requests(&v)).unwrap();
        assert_eq!(hex::encode(&ours), v["requests_hex"].as_str().unwrap());
        assert_eq!(decode_requests(&ours).unwrap(), requests(&v));
        // 84 bytes per Bonsai request, after the 9-byte header.
        assert_eq!(ours.len(), 9 + 3 * 84);
    }

    #[test]
    fn signatures_match_commons_encoder_and_verify() {
        let v = vectors();
        let sigs: Vec<(u32, Vec<u8>)> = v["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s["id"].as_u64().unwrap() as u32, hex::decode(s["signature_hex"].as_str().unwrap()).unwrap()))
            .collect();
        let ours = encode_signatures(&sigs).unwrap();
        assert_eq!(hex::encode(&ours), v["signatures_hex"].as_str().unwrap());
        assert_eq!(decode_signatures(&ours).unwrap(), sigs);
        // Each signature verifies against its request's key and digest under ZcashT.
        for (r, (id, sig)) in requests(&v).iter().zip(&sigs) {
            assert_eq!(r.id, *id);
            zcash_transparent::pq::verify(ParameterSet::Bonsai, &r.public_key, &r.digest, SIGNING_CONTEXT, sig)
                .unwrap();
        }
    }

    #[test]
    fn batches_common_refuses_are_refused() {
        let v = vectors();
        for case in v["refused"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            let common_accepts = case["common"] == "ok";
            let ours = match case["kind"].as_str().unwrap() {
                "requests" => decode_requests(&bytes).map(|_| ()),
                _ => decode_signatures(&bytes).map(|_| ()),
            };
            assert_eq!(ours.is_ok(), common_accepts, "{name}: ours {ours:?}, Common {}", case["common"]);
        }
    }

    #[test]
    fn encoders_refuse_what_no_decoder_reads() {
        let r = Request { id: 1, public_key: vec![0; 40], digest: [0; 32] };
        assert!(encode_requests(&[r.clone(), r.clone()]).is_err());
        assert!(encode_requests(&[Request { public_key: vec![0; 39], ..r }]).is_err());
        assert!(encode_signatures(&[(1, vec![0; 7_811])]).is_err());
        assert!(encode_signatures(&[(1, vec![0; 7_812]), (1, vec![0; 7_812])]).is_err());
    }
}
