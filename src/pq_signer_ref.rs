//! `zipherd pq-signer-ref`: a reference external signer for post-quantum
//! (Bonsai) spends, for tests and demos of the protocol in
//! [`crate::pq_signer`]. Test networks only.
//!
//! It is not a custody product: one process holds the whole key, derived
//! from a seed as zipherd derives its own Bonsai keys. It shows what a
//! signer should do before it signs: recompute every digest from the
//! unsigned PCZT and the funding transactions, check the request's input
//! and output summary against the payment itself, log what it signs, and
//! answer a retry of the same request with the same signatures.
//!
//! `--parties n --quorum k --approve 1,3` simulates k-of-n approval by n
//! local "parties". It is a demonstration of the protocol's shape only, NOT
//! multi-party computation: no party holds a key share, and the one process
//! signs alone once enough simulated approvals are present.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use axum::http::{HeaderMap, StatusCode};
use secrecy::{ExposeSecret, SecretString, SecretVec};
use sha2::Digest as _;
use zakura_pq_keys::{PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqProfile, PqScheme, PqSigner as _, SeedPqSigner};
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade, Parameters};

use crate::lean::Bytes32;
use crate::pq_signer::{ErrorResponse, SIGN_PATH, SIGNING_CONTEXT, SignRequest, SignResponse, network_name};

/// Consensus parameters for the signer: every upgrade active from height 1.
/// The network type is what binds keys, signatures and PCZTs; the signer
/// never judges chain heights, the wallet does.
#[derive(Clone, Copy, Debug)]
pub struct RefParams(pub NetworkType);

impl Parameters for RefParams {
    fn network_type(&self) -> NetworkType {
        self.0
    }
    fn activation_height(&self, _: NetworkUpgrade) -> Option<BlockHeight> {
        Some(BlockHeight::from_u32(1))
    }
}

/// Simulated k-of-n approval (see the module documentation).
#[derive(Clone, Debug)]
pub struct Quorum {
    pub parties: u32,
    pub required: u32,
    /// The simulated parties (1-based) that approve every request.
    pub approving: BTreeSet<u32>,
}

impl Quorum {
    pub fn new(parties: u32, required: u32, approving: BTreeSet<u32>) -> Result<Self> {
        if parties == 0 || required == 0 || required > parties {
            bail!("a quorum needs 1 <= k <= n (got {required} of {parties})");
        }
        if let Some(p) = approving.iter().find(|p| **p == 0 || **p > parties) {
            bail!("party {p} does not exist (parties are 1 to {parties})");
        }
        Ok(Self { parties, required, approving })
    }
}

/// The reference signer: one key, derived from a seed.
pub struct RefSigner {
    network: NetworkType,
    seed: SecretVec<u8>,
    key_id: String,
    origin: PqKeyOrigin,
    public_key: Vec<u8>,
    commitment: Bytes32,
    quorum: Option<Quorum>,
    token: Option<SecretString>,
    /// Answers already given, by request id: (hash of the request, answer).
    answered: Mutex<HashMap<String, ([u8; 32], SignResponse)>>,
}

/// A refusal: HTTP status and reason.
pub type Refusal = (StatusCode, String);

fn bad(reason: impl Into<String>) -> Refusal {
    (StatusCode::BAD_REQUEST, reason.into())
}

impl RefSigner {
    #[allow(clippy::too_many_arguments)]
    /// The key of `account` at `index` under `profile` (as zipherd derives a
    /// seed key), served as `key_id`.
    pub fn new(
        network: NetworkType,
        seed: SecretVec<u8>,
        key_id: &str,
        account: u32,
        profile: PqProfile,
        index: u32,
        quorum: Option<Quorum>,
        token: Option<SecretString>,
    ) -> Result<Self> {
        if network == NetworkType::Main {
            bail!("the reference signer runs on test networks only");
        }
        crate::lean_pq::check_key_id(key_id)?;
        let account_id = zip32::AccountId::try_from(account).map_err(|_| anyhow!("bad account index {account}"))?;
        let i = PqKeyIndex::new(index).ok_or_else(|| anyhow!("key index {index} out of range"))?;
        let next = PqKeyIndex::new(index + 1).ok_or_else(|| anyhow!("key index {index} out of range"))?;
        let record = {
            let mut signer = SeedPqSigner::new(&seed, &RefParams(network), BlockHeight::from_u32(1))
                .map_err(|e| anyhow!("post-quantum signer: {e:?}"))?;
            signer
                .keygen_public(account_id, PqKeyPolicy { scheme: PqScheme::Bonsai, profile }, i..next)
                .map_err(|e| anyhow!("deriving the key: {e:?}"))?
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no key derived"))?
        };
        let public_key = record.public_key.to_vec();
        let commitment =
            zcash_transparent::pq::single_key::commitment(zcash_transparent::pq::ParameterSet::Bonsai, &public_key)
                .map_err(|e| anyhow!("commitment: {e:?}"))?;
        Ok(Self {
            network,
            seed,
            key_id: key_id.into(),
            origin: record.origin,
            public_key,
            commitment,
            quorum,
            token,
            answered: Mutex::new(HashMap::new()),
        })
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn commitment(&self) -> &Bytes32 {
        &self.commitment
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The key's `tu…` address.
    pub fn address(&self) -> String {
        zcash_client_backend::pq_transparent::PqTransparentReceiver::from_commitment(
            self.network,
            zcash_address::unified::PqScheme::Bonsai,
            self.commitment,
        )
        .address()
    }

    /// Check the request against the payment it carries, then sign it.
    pub fn handle(&self, req: &SignRequest) -> Result<SignResponse, Refusal> {
        if req.version != crate::pq_signer::PROTOCOL_VERSION {
            return Err(bad(format!("unsupported protocol version {}", req.version)));
        }
        if req.network != network_name(self.network) {
            return Err(bad(format!("this signer is on {}, not {}", network_name(self.network), req.network)));
        }
        if req.key_id != self.key_id {
            return Err((StatusCode::NOT_FOUND, format!("no key {:?} here", req.key_id)));
        }
        if req.public_key != hex::encode(&self.public_key) || req.commitment != hex::encode(self.commitment) {
            return Err(bad(format!("key {} has another public key", self.key_id)));
        }
        let request_hash: [u8; 32] =
            sha2::Sha256::digest(serde_json::to_vec(req).map_err(|e| bad(e.to_string()))?).into();
        if let Some((hash, answer)) = self.answered.lock().unwrap_or_else(|e| e.into_inner()).get(&req.request_id) {
            if *hash != request_hash {
                return Err((StatusCode::CONFLICT, "this request id was used for another request".into()));
            }
            tracing::info!("request {}: a retry, answered with the same signatures", req.request_id);
            return Ok(answer.clone());
        }
        let pczt_bytes = hex::decode(&req.unsigned_pczt).map_err(|_| bad("unsigned_pczt is not hex"))?;
        if hex::encode(sha2::Sha256::digest(&pczt_bytes)) != req.request_id {
            return Err(bad("request_id is not the SHA-256 of unsigned_pczt"));
        }
        let params = RefParams(self.network);
        let target = BlockHeight::from_u32(req.target_height);
        let mut pczt =
            pczt::v3::Pczt::parse(&pczt_bytes, &params, target).map_err(|e| bad(format!("unsigned_pczt: {e:?}")))?;
        let branch = BranchId::for_height(&params, target);
        let funding = req
            .funding_txs
            .iter()
            .map(|h| {
                let raw = hex::decode(h).map_err(|_| bad("a funding transaction is not hex"))?;
                zcash_primitives::transaction::Transaction::read(&raw[..], branch)
                    .map_err(|e| bad(format!("a funding transaction: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // The digests, recomputed by the libraries from the payment itself.
        let mut needed = vec![];
        pczt.sign_bonsai(&funding, |r| {
            needed.push(r.clone());
            Ok::<_, std::convert::Infallible>(None)
        })
        .map_err(|e| bad(format!("the payment does not check out: {e:?}")))?;
        // What it is asked to sign, in Common's request layout.
        let asked = hex::decode(&req.requests)
            .map_err(|_| bad("requests is not hex"))
            .and_then(|b| crate::pq_wire::decode_requests(&b).map_err(|e| bad(format!("requests: {e:#}"))))?;
        if asked.len() != needed.len() {
            return Err(bad(format!(
                "the request asks for {} signatures, the payment needs {}",
                asked.len(),
                needed.len()
            )));
        }
        if needed.len() != req.inputs.len() {
            return Err(bad(format!(
                "the request lists {} inputs, the payment needs {}",
                req.inputs.len(),
                needed.len()
            )));
        }
        let pq_inputs = pczt.pq_transparent().inputs();
        let mut total_in = 0u64;
        for r in &needed {
            let i = r.pq_input();
            let w = req
                .inputs
                .iter()
                .find(|w| w.index as usize == i)
                .ok_or_else(|| bad(format!("the request does not list input {i}")))?;
            let input = &pq_inputs[i];
            let txid = crate::history::display_hex(input.prevout_txid().as_ref());
            if r.public_key() != self.public_key.as_slice() {
                return Err(bad(format!("input {i} is not spent by key {}", self.key_id)));
            }
            // Only the fixed context is ever signed under (the layout's decoder
            // refuses any other in the request).
            if r.signing_context() != SIGNING_CONTEXT {
                return Err(bad(format!("input {i}: the signing context is not ZcashT")));
            }
            let a = asked
                .iter()
                .find(|a| a.id as usize == i)
                .ok_or_else(|| bad(format!("the request batch does not ask for input {i}")))?;
            if a.digest != *r.digest() || a.public_key != r.public_key() {
                return Err(bad(format!("input {i}: the digest or key does not match the payment")));
            }
            if w.amount_zat != input.coin().value().into_u64()
                || w.prevout.txid != txid
                || w.prevout.index != input.prevout_index()
            {
                return Err(bad(format!("input {i}: the amount or prevout does not match the payment")));
            }
            total_in += w.amount_zat;
        }
        let outputs = crate::pq_signer::outputs_summary(&pczt, self.network, &[self.commitment])
            .map_err(|e| bad(e.to_string()))?;
        if outputs != req.outputs {
            return Err(bad("the output summary does not match the payment"));
        }
        let fee = pczt.fee().map_err(|e| bad(format!("fee: {e:?}")))?.into_u64();
        if fee != req.fee_zat {
            return Err(bad(format!("the fee is {fee} zat, not {}", req.fee_zat)));
        }
        let pays: Vec<String> = outputs
            .iter()
            .map(|o| format!("{} zat to {}{}", o.amount_zat, o.recipient, if o.change { " (change)" } else { "" }))
            .collect();
        tracing::info!(
            "request {}: key {}, {} input(s) of {total_in} zat, fee {fee} zat; pays {}",
            req.request_id,
            self.key_id,
            needed.len(),
            pays.join(", ")
        );
        if let Some(q) = &self.quorum {
            for p in 1..=q.parties {
                let verdict = if q.approving.contains(&p) { "approves" } else { "does not approve" };
                tracing::info!("request {}: simulated party {p} of {} {verdict}", req.request_id, q.parties);
            }
            let approvals = q.approving.len() as u32;
            if approvals < q.required {
                tracing::warn!("request {}: refused, {approvals} of {} approvals", req.request_id, q.required);
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "quorum not reached: {approvals} of {} parties approved, {} required (simulation)",
                        q.parties, q.required
                    ),
                ));
            }
        }
        let requests: Vec<_> = needed
            .iter()
            .map(|r| zakura_pq_keys::PqSignRequest {
                origin: self.origin,
                message: r.digest().to_vec(),
                ctx: SIGNING_CONTEXT.to_vec(),
            })
            .collect();
        let mut signer = SeedPqSigner::new(&self.seed, &params, target)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("signer: {e:?}")))?;
        let signatures =
            signer.sign(&requests).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("signing: {e:?}")))?;
        let batch: Vec<(u32, Vec<u8>)> =
            needed.iter().zip(signatures).map(|(r, s)| (r.pq_input() as u32, s.0)).collect();
        let encoded = crate::pq_wire::encode_signatures(&batch)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encoding: {e:#}")))?;
        let answer = SignResponse { request_id: req.request_id.clone(), signatures: hex::encode(encoded) };
        tracing::info!("request {}: signed {} input(s)", req.request_id, batch.len());
        self.answered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(req.request_id.clone(), (request_hash, answer.clone()));
        Ok(answer)
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let Some(token) = &self.token else { return true };
        let given = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let expected = format!("Bearer {}", token.expose_secret());
        given.is_some_and(|g| subtle::ConstantTimeEq::ct_eq(g.as_bytes(), expected.as_bytes()).into())
    }
}

/// The HTTP routes: `POST /v1/sign`.
pub fn router(signer: Arc<RefSigner>) -> axum::Router {
    use axum::Json;
    use axum::response::IntoResponse;
    async fn sign(
        axum::extract::State(signer): axum::extract::State<Arc<RefSigner>>,
        headers: HeaderMap,
        body: Result<Json<SignRequest>, axum::extract::rejection::JsonRejection>,
    ) -> axum::response::Response {
        let refuse = |status: StatusCode, error: String| (status, Json(ErrorResponse { error })).into_response();
        if !signer.authorized(&headers) {
            return refuse(StatusCode::UNAUTHORIZED, "missing or wrong bearer token".into());
        }
        let Json(req) = match body {
            Ok(b) => b,
            Err(e) => return refuse(StatusCode::BAD_REQUEST, e.body_text()),
        };
        // Deriving a custody key and signing take CPU seconds.
        match tokio::task::spawn_blocking(move || signer.handle(&req)).await {
            Ok(Ok(answer)) => Json(answer).into_response(),
            Ok(Err((status, error))) => {
                tracing::warn!("refused: {error}");
                refuse(status, error)
            }
            Err(e) => refuse(StatusCode::INTERNAL_SERVER_ERROR, format!("signer task failed: {e}")),
        }
    }
    axum::Router::new()
        .route(SIGN_PATH, axum::routing::post(sign))
        .layer(axum::extract::DefaultBodyLimit::max(32 << 20))
        .with_state(signer)
}

/// Serve `signer` on `listener` (loopback only) until the process ends.
pub async fn serve(signer: Arc<RefSigner>, listener: tokio::net::TcpListener) -> Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        bail!("the reference signer listens on a loopback address only, not {addr}");
    }
    axum::serve(listener, router(signer)).await.context("serving")
}

/// Read a seed from `path`: a 24-word recovery phrase, or hex.
pub fn read_seed(path: &std::path::Path) -> Result<SecretVec<u8>> {
    use bip0039::{English, Mnemonic};
    crate::config::check_secret_file(path)?;
    let text =
        zeroize::Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?);
    let text = text.trim();
    if text.contains(' ') {
        let m = Mnemonic::<English>::from_phrase(text).context("invalid recovery phrase")?;
        return Ok(SecretVec::new(m.to_seed("").to_vec()));
    }
    let seed = hex::decode(text).map_err(|_| anyhow!("{} holds neither a recovery phrase nor hex", path.display()))?;
    if !(32..=252).contains(&seed.len()) {
        bail!("a seed is 32 to 252 bytes");
    }
    Ok(SecretVec::new(seed))
}

/// `zipherd pq-signer-ref`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    listen: SocketAddr,
    regtest: bool,
    seed_file: &std::path::Path,
    key_id: &str,
    account: u32,
    key_index: u32,
    profile: &str,
    quorum: Option<Quorum>,
    token_file: Option<&std::path::Path>,
) -> Result<()> {
    if !listen.ip().is_loopback() {
        bail!("the reference signer listens on a loopback address only, not {listen}");
    }
    let profile =
        crate::lean_pq::parse_profile(profile).ok_or_else(|| anyhow!("profile must be \"custody\" or \"regular\""))?;
    let token = match token_file {
        None => None,
        Some(p) => {
            crate::config::check_secret_file(p)?;
            Some(SecretString::new(std::fs::read_to_string(p)?.trim().to_string()))
        }
    };
    let network = if regtest { NetworkType::Regtest } else { NetworkType::Test };
    let seed = read_seed(seed_file)?;
    eprintln!("REFERENCE SIGNER, for tests and demos: one process holds the whole key. Not for real funds.");
    if let Some(q) = &quorum {
        eprintln!(
            "Simulated {}-of-{} approval (parties approving: {:?}). This is NOT multi-party computation.",
            q.required, q.parties, q.approving
        );
    }
    let signer = tokio::task::block_in_place(|| {
        RefSigner::new(network, seed, key_id, account, profile, key_index, quorum, token)
    })?;
    println!("key_id      {}", signer.key_id());
    println!("public_key  {}", hex::encode(signer.public_key()));
    println!("commitment  {}", hex::encode(signer.commitment()));
    println!("address     {}", signer.address());
    println!("register it in zipherd with:");
    println!("  zipherd_pqimportkey \"{}\" \"{}\"", hex::encode(signer.public_key()), signer.key_id());
    println!("and set in zipherd.toml: pq_external_signer = \"http://{listen}\"");
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!("reference signer listening on http://{listen}{SIGN_PATH}");
    serve(Arc::new(signer), listener).await
}
