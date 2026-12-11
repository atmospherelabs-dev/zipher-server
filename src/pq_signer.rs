//! Signers for post-quantum transparent (Bonsai) spends. Test networks only,
//! like the rest of Bonsai.
//!
//! A Bonsai spend needs one signature per input, over that input's signature
//! digest. [`PqSigner`] has two backends:
//!
//! - [`SeedSigner`] derives each key from the unlocked seed (the default);
//! - [`ExternalSigner`] asks a signer elsewhere over HTTP, for keys
//!   registered with `zipherd_pqimportkey`: a custody service where no
//!   single party holds the whole key (threshold or multi-party signing), a
//!   hardware module, or [`crate::pq_signer_ref`] for tests and demos.
//!
//! The external protocol (version 3) is one JSON request per payment (see
//! [`SignRequest`]). What must be signed travels in Zakura Common's byte
//! layout for post-quantum signing requests (`ZPQR`, [`crate::pq_wire`]),
//! and the reply carries the signatures in Common's signature layout
//! (`ZPQG`), so an HSM pipeline that already speaks Common's format needs no
//! zipherd-specific parsing. Around them the request adds what that layout
//! leaves to the transport: the key's identifier, each input's amount and
//! prevout, a summary of the outputs, the fee, and the unsigned PCZT with its
//! funding transactions, from which a policy engine on the signer side can
//! recompute every digest and check what it signs.
//!
//! Whatever the backend, [`verify`] checks every signature against the
//! key's registered public key, the exact digest and the fixed signing
//! context [`SIGNING_CONTEXT`] before anything is attached; the wallet libraries check them again when
//! they are attached and when the transaction is extracted. A missing,
//! extra, duplicated, wrong-length or invalid signature, a reply for another
//! request, an error reply or a timeout aborts the payment: nothing is
//! recorded or broadcast.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use secrecy::{ExposeSecret, SecretString, SecretVec};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use zcash_protocol::consensus::{BlockHeight, NetworkType};

use crate::lean::Bytes32;
use crate::net::Network;

/// The protocol version a request carries. Version 3: requests and
/// signatures in Common's `ZPQR`/`ZPQG` byte layout (version 1 of that
/// layout). Version 2 carried them as per-input JSON; both sign Bonsai
/// `zpq-blake2-160` 0.4.0-rc.2 under the fixed context `ZcashT`.
pub const PROTOCOL_VERSION: u32 = 3;
/// The context every Bonsai spend is signed under, on every network:
/// `ZcashT` (the wallet libraries' `pq::output::SIGNING_CONTEXT`).
pub const SIGNING_CONTEXT: &[u8] = crate::pq_wire::SIGNING_CONTEXT;
/// The path, under `pq_external_signer`, that takes a signing request.
pub const SIGN_PATH: &str = "/v1/sign";
/// Largest reply read from an external signer (a Bonsai signature is 7,812
/// bytes, 15,624 hex characters; one transaction holds about 40 inputs).
const MAX_RESPONSE_BYTES: usize = 4 << 20;
/// Default time an external signer has to answer (a quorum may need people).
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;

/// The external key a payment spends from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub commitment: Bytes32,
}

/// One Bonsai signature a payment needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInput {
    /// Index among the transaction's post-quantum inputs.
    pub index: usize,
    /// The encoded public key that must sign.
    pub public_key: Vec<u8>,
    /// The input's signature digest (it commits to the spent output's
    /// format and scheme; the context is [`SIGNING_CONTEXT`]).
    pub digest: [u8; 32],
    pub amount_zat: u64,
    /// The coin it spends: (txid in internal byte order, output index).
    pub prevout: (Bytes32, u32),
}

/// Everything a signer needs for one payment.
#[derive(Clone, Debug)]
pub struct SignJob {
    pub network: NetworkType,
    pub target_height: u32,
    /// The external key all inputs spend from (`None`: seed keys).
    pub external: Option<ExternalKey>,
    pub inputs: Vec<SignInput>,
    pub outputs: Vec<OutputSummary>,
    pub fee_zat: u64,
    /// The payment as a PCZT (v3) before its Bonsai signatures.
    pub unsigned_pczt: Vec<u8>,
    /// Raw funding transactions of the coins it spends.
    pub funding: Vec<Vec<u8>>,
}

impl SignJob {
    /// The request's identifier: SHA-256 of the unsigned PCZT. The same
    /// payment always gets the same identifier, so a signer can answer a
    /// retry with the signatures it already made.
    pub fn request_id(&self) -> String {
        hex::encode(sha2::Sha256::digest(&self.unsigned_pczt))
    }

    /// What must be signed, in Common's request layout (`ZPQR`): one
    /// request per input, identified by its index among the post-quantum
    /// inputs.
    pub fn requests_batch(&self) -> Result<Vec<u8>> {
        let requests: Vec<crate::pq_wire::Request> = self
            .inputs
            .iter()
            .map(|i| {
                Ok(crate::pq_wire::Request {
                    id: u32::try_from(i.index)?,
                    public_key: i.public_key.clone(),
                    digest: i.digest,
                })
            })
            .collect::<Result<_>>()?;
        crate::pq_wire::encode_requests(&requests)
    }

    /// The JSON request for an external signer.
    pub fn to_request(&self) -> Result<SignRequest> {
        let key = self.external.as_ref().ok_or_else(|| anyhow!("not an external key's payment"))?;
        Ok(SignRequest {
            version: PROTOCOL_VERSION,
            request_id: self.request_id(),
            network: network_name(self.network).into(),
            key_id: key.key_id.clone(),
            public_key: hex::encode(&key.public_key),
            commitment: hex::encode(key.commitment),
            target_height: self.target_height,
            requests: hex::encode(self.requests_batch()?),
            inputs: self
                .inputs
                .iter()
                .map(|i| WireInput {
                    index: i.index as u32,
                    amount_zat: i.amount_zat,
                    prevout: Prevout { txid: crate::history::display_hex(&i.prevout.0), index: i.prevout.1 },
                })
                .collect(),
            outputs: self.outputs.clone(),
            fee_zat: self.fee_zat,
            unsigned_pczt: hex::encode(&self.unsigned_pczt),
            funding_txs: self.funding.iter().map(hex::encode).collect(),
        })
    }
}

pub fn network_name(n: NetworkType) -> &'static str {
    match n {
        NetworkType::Main => "main",
        NetworkType::Test => "test",
        NetworkType::Regtest => "regtest",
    }
}

/// `POST <pq_external_signer>/v1/sign`: one payment's Bonsai signatures.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignRequest {
    /// [`PROTOCOL_VERSION`].
    pub version: u32,
    /// SHA-256 of the unsigned PCZT, hex. A retry of the same payment has
    /// the same identifier.
    pub request_id: String,
    /// "test" or "regtest".
    pub network: String,
    /// The key's identifier at the signer, as registered with `zipherd_pqimportkey`.
    pub key_id: String,
    /// The key's encoded Bonsai public key (40 bytes), hex.
    pub public_key: String,
    /// The receiver commitment of that key, hex.
    pub commitment: String,
    /// The height the payment is built for.
    pub target_height: u32,
    /// What to sign, hex: Common's request batch (`ZPQR`, layout version 1),
    /// one request per input with its public key, digest and the context
    /// `ZcashT`. The signer passes each digest as the message and the context
    /// to Bonsai's `sign(message, context)` (`zpq-blake2-160` 0.4.0-rc.2).
    pub requests: String,
    /// Each input's coin, for review (the digest commits to it).
    pub inputs: Vec<WireInput>,
    pub outputs: Vec<OutputSummary>,
    pub fee_zat: u64,
    /// The payment as a PCZT (v3), hex: the transaction without its Bonsai
    /// signatures, from which a signer can recompute every digest.
    pub unsigned_pczt: String,
    /// The raw funding transactions of the coins it spends, hex.
    pub funding_txs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WireInput {
    /// Index among the transaction's post-quantum inputs: the identifier of
    /// its request in the batch.
    pub index: u32,
    pub amount_zat: u64,
    pub prevout: Prevout,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Prevout {
    /// The funding transaction's id, hex in display order.
    pub txid: String,
    /// The output's consensus index (legacy outputs first, then post-quantum ones).
    pub index: u32,
}

/// One output of the payment, as the PCZT has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSummary {
    /// "transparent", "post_quantum" or "ironwood".
    pub pool: String,
    /// The address paid (an Ironwood output: its raw address bytes, hex).
    pub recipient: String,
    pub amount_zat: u64,
    /// It pays back the key the payment spends from.
    pub change: bool,
}

/// The signer's reply.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignResponse {
    /// The request's identifier.
    pub request_id: String,
    /// Common's signature batch (`ZPQG`, layout version 1), hex: one bare
    /// Bonsai signature (7,812 bytes, no hash-type byte) per request, under
    /// the request's identifier.
    pub signatures: String,
}

/// A refusal: any non-2xx status, with this body when the signer has one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// The outputs of `pczt`, for a signer's review. `own` are the commitments of
/// the keys the payment spends from (its change).
pub fn outputs_summary(pczt: &pczt::v3::Pczt, network: NetworkType, own: &[Bytes32]) -> Result<Vec<OutputSummary>> {
    use zcash_address::{ToAddress, ZcashAddress};
    use zcash_transparent::address::TransparentAddress;
    let mut out = vec![];
    for o in pczt.transparent().outputs() {
        let recipient = match TransparentAddress::from_script_pubkey(o.script_pubkey()) {
            Some(TransparentAddress::PublicKeyHash(h)) => ZcashAddress::from_transparent_p2pkh(network, h).encode(),
            Some(TransparentAddress::ScriptHash(h)) => ZcashAddress::from_transparent_p2sh(network, h).encode(),
            None => "nonstandard script".into(),
        };
        out.push(OutputSummary {
            pool: "transparent".into(),
            recipient,
            amount_zat: o.value().into_u64(),
            change: false,
        });
    }
    for o in pczt.pq_transparent().outputs() {
        let t = o.txout();
        let receiver = zcash_client_backend::pq_transparent::PqTransparentReceiver::from_commitment(
            network,
            t.parameters().address_scheme(),
            *t.commitment(),
        );
        out.push(OutputSummary {
            pool: "post_quantum".into(),
            recipient: receiver.address(),
            amount_zat: t.value().into_u64(),
            change: own.contains(t.commitment()),
        });
    }
    for o in pczt.ironwood_outputs().map_err(|e| anyhow!("reading the Ironwood outputs: {e:?}"))? {
        out.push(OutputSummary {
            pool: "ironwood".into(),
            recipient: hex::encode(o.recipient.to_raw_address_bytes()),
            amount_zat: o.value.into_u64(),
            change: false,
        });
    }
    Ok(out)
}

/// Check signatures from any signer before they are attached: exactly one
/// per input of `job`, each of the Bonsai length and valid under the input's
/// public key and digest, under [`SIGNING_CONTEXT`] (`transparent::pq::verify`).
/// Returns them by input.
pub fn verify(job: &SignJob, signatures: Vec<(usize, Vec<u8>)>) -> Result<BTreeMap<usize, Vec<u8>>> {
    use zcash_transparent::pq::ParameterSet;
    let expected = ParameterSet::Bonsai.signature_bytes();
    let mut out = BTreeMap::new();
    for (index, sig) in signatures {
        let input = job
            .inputs
            .iter()
            .find(|i| i.index == index)
            .ok_or_else(|| anyhow!("signature for unknown input {index}"))?;
        if out.contains_key(&index) {
            bail!("two signatures for input {index}");
        }
        if let Some(key) = &job.external
            && key.public_key != input.public_key
        {
            bail!("input {index} is not spent by the registered key {}", key.key_id);
        }
        if sig.len() != expected {
            bail!("the signature for input {index} is {} bytes, not {expected}", sig.len());
        }
        zcash_transparent::pq::verify(ParameterSet::Bonsai, &input.public_key, &input.digest, SIGNING_CONTEXT, &sig)
            .map_err(|_| anyhow!("the signature for input {index} does not verify against its key and digest"))?;
        out.insert(index, sig);
    }
    if let Some(missing) = job.inputs.iter().find(|i| !out.contains_key(&i.index)) {
        bail!("no signature for input {}", missing.index);
    }
    Ok(out)
}

/// Decode an external signer's reply to `job` (checked by [`verify`] next).
pub fn decode_response(job: &SignJob, response: SignResponse) -> Result<Vec<(usize, Vec<u8>)>> {
    let id = job.request_id();
    if response.request_id != id {
        bail!("the signer answered request {}, not {id}", response.request_id);
    }
    let bytes = hex::decode(&response.signatures).map_err(|_| anyhow!("the signature batch is not hex"))?;
    let signatures = crate::pq_wire::decode_signatures(&bytes).context("the signature batch")?;
    Ok(signatures.into_iter().map(|(id, sig)| (id as usize, sig)).collect())
}

/// A Bonsai signer for a payment's inputs.
#[async_trait::async_trait]
pub trait PqSigner: Send + Sync {
    /// "seed" or "external".
    fn name(&self) -> &'static str;
    /// One signature per input of `job`, by input. Not yet verified: callers
    /// use [`sign_verified`].
    async fn sign(&self, job: &SignJob) -> Result<Vec<(usize, Vec<u8>)>>;
}

/// Sign `job` with `signer` and [`verify`] the result.
pub async fn sign_verified(signer: &dyn PqSigner, job: &SignJob) -> Result<BTreeMap<usize, Vec<u8>>> {
    if job.inputs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let signatures = signer.sign(job).await.with_context(|| format!("{} signer", signer.name()))?;
    verify(job, signatures).with_context(|| format!("checking the {} signer's signatures", signer.name()))
}

/// Keys derived from the unlocked seed.
pub struct SeedSigner<'a> {
    pub seed: &'a SecretVec<u8>,
    pub network: Network,
    pub target: BlockHeight,
    /// Each input key's origin, by public key.
    pub origins: &'a HashMap<Vec<u8>, zakura_pq_keys::PqKeyOrigin>,
}

#[async_trait::async_trait]
impl PqSigner for SeedSigner<'_> {
    fn name(&self) -> &'static str {
        "seed"
    }

    async fn sign(&self, job: &SignJob) -> Result<Vec<(usize, Vec<u8>)>> {
        use zakura_pq_keys::PqSigner as _;
        let requests = job
            .inputs
            .iter()
            .map(|i| {
                let origin =
                    self.origins.get(&i.public_key).ok_or_else(|| anyhow!("input {} is not a seed key's", i.index))?;
                Ok(zakura_pq_keys::PqSignRequest {
                    origin: *origin,
                    message: i.digest.to_vec(),
                    ctx: SIGNING_CONTEXT.to_vec(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut signer = zakura_pq_keys::SeedPqSigner::new(self.seed, &self.network, self.target)
            .map_err(|e| anyhow!("post-quantum signer: {e:?}"))?;
        // One batch: consecutive inputs of one key reuse it (a custody key
        // takes about 0.4 s to build).
        let signatures = signer.sign(&requests).map_err(|e| anyhow!("signing post-quantum inputs: {e:?}"))?;
        if signatures.len() != requests.len() {
            bail!("the seed signer returned {} signatures for {} inputs", signatures.len(), requests.len());
        }
        Ok(job.inputs.iter().zip(signatures).map(|(i, s)| (i.index, s.0)).collect())
    }
}

/// `pq_external_signer` and its options.
#[derive(Clone)]
pub struct ExternalSignerConfig {
    pub url: reqwest::Url,
    /// PEM CA certificate(s) an https signer's certificate must chain to.
    pub ca_pem: Option<Vec<u8>>,
    /// Bearer token sent with each request.
    pub token: Option<std::sync::Arc<SecretString>>,
    pub timeout: Duration,
}

impl std::fmt::Debug for ExternalSignerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalSignerConfig")
            .field("url", &self.url.as_str())
            .field("ca_pem", &self.ca_pem.as_ref().map(|_| "<set>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ExternalSignerConfig {
    /// Validate the configuration keys. Plain http is accepted on a loopback
    /// address only; https needs `pq_external_signer_ca` (the system roots
    /// are not used, so only the CA you name can vouch for the signer).
    pub fn from_file(
        url: Option<&str>,
        ca_file: Option<&Path>,
        token_file: Option<&Path>,
        timeout_secs: Option<u64>,
    ) -> Result<Option<Self>> {
        let Some(url) = url else {
            if ca_file.is_some() || token_file.is_some() || timeout_secs.is_some() {
                bail!("pq_external_signer_ca, _token_file and _timeout_secs go with pq_external_signer");
            }
            return Ok(None);
        };
        let parsed = reqwest::Url::parse(url).with_context(|| format!("invalid pq_external_signer URL {url}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!("pq_external_signer must not carry credentials; put a bearer token in pq_external_signer_token_file");
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            bail!("pq_external_signer must be a base URL without a query or fragment");
        }
        let loopback = parsed.host_str().is_some_and(crate::proxy::is_loopback);
        let ca_pem = match (parsed.scheme(), ca_file) {
            ("http", None) if loopback => None,
            ("http", None) => bail!(
                "pq_external_signer {url}: plain http is allowed on a loopback address only; for another host use \
                 https and set pq_external_signer_ca to the PEM certificate of the CA that issued the signer's"
            ),
            ("http", Some(_)) => {
                bail!("pq_external_signer_ca goes with an https pq_external_signer; plain http on loopback takes none")
            }
            ("https", None) => bail!(
                "pq_external_signer {url}: https needs pq_external_signer_ca, the PEM certificate of the CA that \
                 issued the signer's certificate (system roots are not trusted for the signer)"
            ),
            ("https", Some(path)) => {
                let pem =
                    std::fs::read(path).with_context(|| format!("reading pq_external_signer_ca {}", path.display()))?;
                reqwest::Certificate::from_pem_bundle(&pem)
                    .ok()
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| anyhow!("pq_external_signer_ca {} holds no PEM certificate", path.display()))?;
                Some(pem)
            }
            (s, _) => bail!(
                "pq_external_signer must be http:// on a loopback address or https:// with pq_external_signer_ca, \
                 not {s}://"
            ),
        };
        let token = match token_file {
            None => None,
            Some(path) => {
                crate::config::check_secret_file(path)?;
                let t = std::fs::read_to_string(path)
                    .with_context(|| format!("reading pq_external_signer_token_file {}", path.display()))?;
                let t = t.trim();
                if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
                    bail!("pq_external_signer_token_file {} must hold one token of visible ASCII", path.display());
                }
                Some(std::sync::Arc::new(SecretString::new(t.to_string())))
            }
        };
        let timeout = match timeout_secs {
            None => DEFAULT_TIMEOUT_SECS,
            Some(t @ 1..=600) => t,
            Some(t) => bail!("pq_external_signer_timeout_secs must be from 1 to 600, not {t}"),
        };
        Ok(Some(Self { url: parsed, ca_pem, token, timeout: Duration::from_secs(timeout) }))
    }

    /// Where requests go.
    pub fn sign_url(&self) -> String {
        format!("{}{SIGN_PATH}", self.url.as_str().trim_end_matches('/'))
    }
}

/// A signer reached over HTTP (`pq_external_signer`).
pub struct ExternalSigner {
    config: ExternalSignerConfig,
    client: reqwest::Client,
}

impl ExternalSigner {
    /// `proxy` (SOCKS5) is used for a remote signer, never on loopback.
    pub fn new(config: ExternalSignerConfig, proxy: Option<&str>) -> Result<Self> {
        let builder = match &config.ca_pem {
            None => reqwest::Client::builder().no_proxy(),
            Some(pem) => {
                let mut b = crate::proxy::http_builder(proxy)?.tls_built_in_root_certs(false).https_only(true);
                for cert in reqwest::Certificate::from_pem_bundle(pem)? {
                    b = b.add_root_certificate(cert);
                }
                b
            }
        };
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.timeout.min(Duration::from_secs(10)))
            .timeout(config.timeout)
            .build()?;
        Ok(Self { config, client })
    }

    async fn post(&self, request: &SignRequest) -> Result<SignResponse> {
        let url = self.config.sign_url();
        // A refused connection is retried (same request id); anything else is final.
        let mut attempt = 0;
        let response = loop {
            let mut req = self.client.post(&url).json(request);
            if let Some(t) = &self.config.token {
                req = req.bearer_auth(t.expose_secret());
            }
            match req.send().await {
                Ok(r) => break r,
                Err(e) if e.is_connect() && attempt < 2 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
                }
                Err(e) if e.is_timeout() => {
                    bail!("the external signer did not answer within {:?}", self.config.timeout)
                }
                Err(e) => return Err(anyhow!(e).context(format!("reaching the external signer at {url}"))),
            }
        };
        let status = response.status();
        let body = read_capped(response).await?;
        if !status.is_success() {
            let reason = serde_json::from_slice::<ErrorResponse>(&body)
                .map(|e| e.error)
                .unwrap_or_else(|_| String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned());
            bail!("the external signer refused request {}: {status}: {reason}", request.request_id);
        }
        serde_json::from_slice(&body).context("the external signer's reply is not a signing response")
    }
}

async fn read_capped(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut body = vec![];
    while let Some(chunk) = response.chunk().await.context("reading the external signer's reply")? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            bail!("the external signer's reply is larger than {MAX_RESPONSE_BYTES} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[async_trait::async_trait]
impl PqSigner for ExternalSigner {
    fn name(&self) -> &'static str {
        "external"
    }

    async fn sign(&self, job: &SignJob) -> Result<Vec<(usize, Vec<u8>)>> {
        let request = job.to_request()?;
        let response = self.post(&request).await?;
        decode_response(job, response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_transparent::pq::bonsai;

    fn key(seed: u8) -> bonsai::SigningKey {
        bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[seed; bonsai::SEED_BYTES])
    }

    fn job(k: &bonsai::SigningKey, digests: &[[u8; 32]]) -> SignJob {
        SignJob {
            network: NetworkType::Test,
            target_height: 1000,
            external: Some(ExternalKey {
                key_id: "k1".into(),
                public_key: k.public_key().to_vec(),
                commitment: [3; 32],
            }),
            inputs: digests
                .iter()
                .enumerate()
                .map(|(i, d)| SignInput {
                    index: i,
                    public_key: k.public_key().to_vec(),
                    digest: *d,
                    amount_zat: 1_000 * (i as u64 + 1),
                    prevout: ([i as u8; 32], i as u32),
                })
                .collect(),
            outputs: vec![OutputSummary {
                pool: "transparent".into(),
                recipient: "tmExample".into(),
                amount_zat: 500,
                change: false,
            }],
            fee_zat: 10_000,
            unsigned_pczt: vec![1, 2, 3],
            funding: vec![vec![4, 5]],
        }
    }

    fn sign_all(k: &bonsai::SigningKey, job: &SignJob) -> Vec<(usize, Vec<u8>)> {
        sign_under(k, job, SIGNING_CONTEXT)
    }

    fn sign_under(k: &bonsai::SigningKey, job: &SignJob, context: &[u8]) -> Vec<(usize, Vec<u8>)> {
        job.inputs.iter().map(|i| (i.index, k.sign(&i.digest, context).unwrap())).collect()
    }

    #[test]
    fn good_signatures_verify() {
        let k = key(2);
        let j = job(&k, &[[7; 32], [8; 32]]);
        let ok = verify(&j, sign_all(&k, &j)).unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[&0].len(), bonsai::SIGNATURE_BYTES);
    }

    #[test]
    fn verification_refuses_bad_signatures() {
        let k = key(2);
        let j = job(&k, &[[7; 32], [8; 32]]);
        let good = sign_all(&k, &j);
        // A flipped bit.
        let mut bad = good.clone();
        bad[0].1[100] ^= 1;
        assert!(verify(&j, bad).unwrap_err().to_string().contains("does not verify"));
        // A signature over another digest (swapped between inputs).
        let swapped = vec![(0, good[1].1.clone()), (1, good[0].1.clone())];
        assert!(verify(&j, swapped).unwrap_err().to_string().contains("does not verify"));
        // The right digest under another key.
        let other = key(9);
        assert!(verify(&j, sign_all(&other, &j)).unwrap_err().to_string().contains("does not verify"));
        // The right digest and key under another context: the version 1
        // per-network contexts, or none.
        for context in [&b"ZCASH/PQ/OUT/test\x00\x01"[..], b"ZCASH/PQ/OUT/main\x00\x01", b""] {
            assert!(verify(&j, sign_under(&k, &j, context)).unwrap_err().to_string().contains("does not verify"));
        }
        // A missing input.
        assert!(verify(&j, good[..1].to_vec()).unwrap_err().to_string().contains("no signature for input 1"));
        // A duplicate and an unknown input.
        let dup = vec![good[0].clone(), good[0].clone(), good[1].clone()];
        assert!(verify(&j, dup).unwrap_err().to_string().contains("two signatures"));
        let mut extra = good.clone();
        extra.push((5, good[0].1.clone()));
        assert!(verify(&j, extra).unwrap_err().to_string().contains("unknown input 5"));
        // Wrong lengths: short, and with a hash-type byte appended.
        let mut short = good.clone();
        short[0].1.pop();
        assert!(verify(&j, short).unwrap_err().to_string().contains("bytes, not 7812"));
        let mut long = good.clone();
        long[0].1.push(1);
        assert!(verify(&j, long).unwrap_err().to_string().contains("bytes, not 7812"));
        // An input whose key is not the registered external key.
        let mut foreign = j.clone();
        foreign.inputs[1].public_key = other.public_key().to_vec();
        let sigs = vec![good[0].clone(), (1, other.sign(&j.inputs[1].digest, SIGNING_CONTEXT).unwrap())];
        assert!(verify(&foreign, sigs).unwrap_err().to_string().contains("not spent by the registered key"));
    }

    #[test]
    fn protocol_round_trips_and_checks_the_request_id() {
        let k = key(2);
        let j = job(&k, &[[7; 32]]);
        let req = j.to_request().unwrap();
        let text = serde_json::to_string(&req).unwrap();
        let back: SignRequest = serde_json::from_str(&text).unwrap();
        assert_eq!(back, req);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["version"], 3);
        // What to sign is Common's request batch: one Bonsai request, ZcashT on every network.
        let batch = hex::decode(v["requests"].as_str().unwrap()).unwrap();
        assert_eq!(&batch[..5], b"ZPQR\x01");
        assert_eq!(batch.len(), 9 + 84);
        assert_eq!(
            crate::pq_wire::decode_requests(&batch).unwrap(),
            vec![crate::pq_wire::Request { id: 0, public_key: k.public_key().to_vec(), digest: [7; 32] }]
        );
        assert_eq!(v["network"], "test");
        assert_eq!(v["key_id"], "k1");
        assert_eq!(v["request_id"].as_str().unwrap().len(), 64);
        assert_eq!(v["public_key"].as_str().unwrap().len(), 80);
        assert_eq!(v["inputs"][0]["amount_zat"], 1000);
        assert_eq!(v["inputs"][0]["prevout"]["index"], 0);
        assert_eq!(v["outputs"][0]["recipient"], "tmExample");
        assert_eq!(v["unsigned_pczt"], "010203");
        assert_eq!(v["funding_txs"][0], "0405");
        // The same payment always has the same id.
        assert_eq!(j.request_id(), job(&k, &[[7; 32]]).request_id());

        let sig = k.sign(&[7; 32], SIGNING_CONTEXT).unwrap();
        let reply = SignResponse {
            request_id: req.request_id.clone(),
            signatures: hex::encode(crate::pq_wire::encode_signatures(&[(0, sig.clone())]).unwrap()),
        };
        let reply: SignResponse = serde_json::from_str(&serde_json::to_string(&reply).unwrap()).unwrap();
        let decoded = decode_response(&j, reply.clone()).unwrap();
        assert_eq!(verify(&j, decoded).unwrap()[&0], sig);
        // A reply to another request is refused.
        let other = SignResponse { request_id: "00".repeat(32), ..reply.clone() };
        assert!(decode_response(&j, other).unwrap_err().to_string().contains("answered request"));
        // Non-hex.
        let junk = SignResponse { signatures: "zz".into(), ..reply.clone() };
        assert!(decode_response(&j, junk).is_err());
        // A batch that is not Common's signature layout.
        let mut bytes = hex::decode(&reply.signatures).unwrap();
        bytes[0] = b'X';
        let wrong = SignResponse { signatures: hex::encode(bytes), ..reply.clone() };
        assert!(decode_response(&j, wrong).is_err());
        // A seed payment has no external request.
        let mut seed = j.clone();
        seed.external = None;
        assert!(seed.to_request().is_err());
    }

    #[test]
    fn external_signer_configuration_is_validated() {
        let dir = tempfile::tempdir().unwrap();
        let ok = |u: &str| ExternalSignerConfig::from_file(Some(u), None, None, None);
        // Loopback http, any port, with or without a path.
        for u in ["http://127.0.0.1:18299", "http://[::1]:18299/", "http://localhost:9/signer"] {
            let c = ok(u).unwrap().unwrap();
            assert_eq!(c.timeout, Duration::from_secs(DEFAULT_TIMEOUT_SECS));
            assert!(c.sign_url().ends_with("/v1/sign"), "{}", c.sign_url());
        }
        assert_eq!(ok("http://127.0.0.1:18299/").unwrap().unwrap().sign_url(), "http://127.0.0.1:18299/v1/sign");
        // Plain http elsewhere is refused with the fix named.
        let e = ok("http://signer.example:18299").unwrap_err().to_string();
        assert!(e.contains("loopback") && e.contains("pq_external_signer_ca"), "{e}");
        assert!(ok("http://signer.example:80").is_err());
        // https without a CA is refused, naming the key to set.
        let e = ok("https://signer.example").unwrap_err().to_string();
        assert!(e.contains("pq_external_signer_ca"), "{e}");
        // Other schemes, credentials, queries.
        assert!(ok("ftp://127.0.0.1").is_err());
        assert!(ok("http://user:pw@127.0.0.1:1").unwrap_err().to_string().contains("token_file"));
        assert!(ok("http://127.0.0.1:1/?x=1").is_err());
        assert!(ok("not a url").is_err());
        // A CA file that holds no certificate.
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "not a certificate").unwrap();
        let e = ExternalSignerConfig::from_file(Some("https://signer.example"), Some(&ca), None, None).unwrap_err();
        assert!(e.to_string().contains("no PEM certificate"), "{e}");
        // A CA with plain http, options without a signer, timeouts.
        assert!(ExternalSignerConfig::from_file(Some("http://127.0.0.1:1"), Some(&ca), None, None).is_err());
        assert!(ExternalSignerConfig::from_file(None, Some(&ca), None, None).is_err());
        assert!(ExternalSignerConfig::from_file(None, None, None, Some(5)).is_err());
        assert!(ExternalSignerConfig::from_file(None, None, None, None).unwrap().is_none());
        assert!(ExternalSignerConfig::from_file(Some("http://127.0.0.1:1"), None, None, Some(0)).is_err());
        assert!(ExternalSignerConfig::from_file(Some("http://127.0.0.1:1"), None, None, Some(601)).is_err());
        let c = ExternalSignerConfig::from_file(Some("http://127.0.0.1:1"), None, None, Some(30)).unwrap().unwrap();
        assert_eq!(c.timeout, Duration::from_secs(30));
        // A token file: private, one token, never printed.
        let tok = dir.path().join("token");
        std::fs::write(&tok, "s3cret-token\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(ExternalSignerConfig::from_file(Some("http://127.0.0.1:1"), None, Some(&tok), None).is_err());
            std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let c = ExternalSignerConfig::from_file(Some("http://127.0.0.1:1"), None, Some(&tok), None).unwrap().unwrap();
        assert_eq!(c.token.as_ref().unwrap().expose_secret(), "s3cret-token");
        assert!(!format!("{c:?}").contains("s3cret"));
    }
}
