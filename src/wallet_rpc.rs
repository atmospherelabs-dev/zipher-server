//! Wallet management RPCs: `createwallet`, `loadwallet`, `unloadwallet`,
//! `listwallets`, `listwalletdir` (Bitcoin Core names and error codes).

use std::sync::Arc;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::rpc::{AppState, RpcError, code};
use crate::wallets::{self, Registry};

/// Bitcoin Core: the requested wallet is not loaded or does not exist.
const WALLET_NOT_FOUND: i64 = -18;
/// Bitcoin Core: the wallet is already loaded.
const WALLET_ALREADY_LOADED: i64 = -35;

fn registry(state: &Arc<AppState>) -> Result<Arc<Registry>, RpcError> {
    state.wallets.upgrade().ok_or_else(|| RpcError::new(code::MISC_ERROR, "Wallet management is unavailable"))
}

fn name_arg(v: Option<&Value>, what: &str) -> Result<String, RpcError> {
    v.and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| RpcError::new(code::TYPE_ERROR, format!("{what} must be a string")))
}

fn flag(v: Option<&Value>) -> bool {
    v.and_then(Value::as_bool).unwrap_or(false)
}

/// `createwallet "wallet_name" ( disable_private_keys blank "passphrase" avoid_reuse descriptors load_on_startup )`
///
/// With `disable_private_keys` the wallet is watch-only: no seed, no
/// passphrase, and a viewing key is imported next with `z_importviewingkey`.
/// Otherwise the wallet holds a sealed seed, so a passphrase of at least 12
/// characters is required. The new seed's recovery phrase is not returned over
/// RPC; back up the wallet directory's `seed.json` (sealed with the
/// passphrase).
pub async fn createwallet(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let registry = registry(state)?;
    let name = name_arg(params.first(), "wallet_name")?;
    wallets::check_name(&name).map_err(|e| RpcError::new(code::INVALID_PARAMETER, e.to_string()))?;
    if flag(params.get(1)) {
        if flag(params.get(2)) {
            return Err(RpcError::new(code::INVALID_PARAMETER, "blank has no meaning for a watch-only wallet"));
        }
        if matches!(params.get(3), Some(Value::String(p)) if !p.is_empty()) {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                "A watch-only wallet holds no private keys, so it takes no passphrase",
            ));
        }
        if registry.on_disk().map_err(RpcError::from)?.contains(&name) {
            return Err(RpcError::new(code::WALLET_ERROR, format!("Wallet \"{name}\" already exists")));
        }
        registry.create_watch_only(&name).await.map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?;
        return Ok(json!({
            "name": name,
            "warning": format!(
                "Watch-only wallet created. Import its Unified Full Viewing Key with z_importviewingkey on /wallet/{name}."
            ),
        }));
    }
    if flag(params.get(2)) {
        return Err(RpcError::new(code::INVALID_PARAMETER, "Blank wallets are not supported; every wallet has a seed"));
    }
    let passphrase = match params.get(3) {
        Some(Value::String(p)) if !p.is_empty() => Zeroizing::new(p.clone()),
        _ => {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                "zipherd wallets are always encrypted: pass a passphrase of at least 12 characters",
            ));
        }
    };
    crate::secrets::check_new_passphrase(&passphrase)
        .map_err(|e| RpcError::new(code::INVALID_PARAMETER, e.to_string()))?;
    if registry.on_disk().map_err(RpcError::from)?.contains(&name) {
        return Err(RpcError::new(code::WALLET_ERROR, format!("Wallet \"{name}\" already exists")));
    }
    let dir =
        registry.create(&name, passphrase).await.map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?;
    Ok(json!({
        "name": name,
        "warning": format!(
            "Back up {} (the wallet's recovery phrase, sealed with its passphrase). Unlock with walletpassphrase \
             on /wallet/{name} before sending.",
            dir.join("seed.json").display()
        ),
    }))
}

/// `loadwallet "filename" ( load_on_startup )`
pub async fn loadwallet(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let registry = registry(state)?;
    let name = name_arg(params.first(), "filename")?;
    if registry.get(&name).await.is_some() {
        return Err(RpcError::new(WALLET_ALREADY_LOADED, format!("Wallet \"{name}\" is already loaded")));
    }
    if !registry.on_disk().map_err(RpcError::from)?.contains(&name) {
        return Err(RpcError::new(WALLET_NOT_FOUND, format!("Wallet \"{name}\" not found")));
    }
    registry.load_and_remember(&name).await.map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?;
    Ok(json!({ "name": name, "warning": "" }))
}

/// `unloadwallet ( "wallet_name" load_on_startup )`: the named wallet, or the
/// one in the request's `/wallet/<name>` path.
pub async fn unloadwallet(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    let registry = registry(state)?;
    let name = match params.first() {
        None | Some(Value::Null) => state.wallet_name.clone(),
        v => name_arg(v, "wallet_name")?,
    };
    if registry.get(&name).await.is_none() {
        return Err(RpcError::new(
            WALLET_NOT_FOUND,
            format!("Requested wallet does not exist or is not loaded: {name}"),
        ));
    }
    registry.unload(&name).await.map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?;
    Ok(json!({ "warning": "" }))
}

/// `listwallets` → names of the loaded wallets.
pub async fn listwallets(state: &Arc<AppState>) -> Result<Value, RpcError> {
    match state.wallets.upgrade() {
        Some(r) => Ok(json!(r.names().await)),
        None => Ok(json!([state.wallet_name])),
    }
}

/// `listwalletdir` → every wallet on disk, loaded or not.
pub fn listwalletdir(state: &Arc<AppState>) -> Result<Value, RpcError> {
    let names = registry(state)?.on_disk().map_err(RpcError::from)?;
    Ok(json!({ "wallets": names.into_iter().map(|n| json!({ "name": n })).collect::<Vec<_>>() }))
}

/// `z_importviewingkey "vkey" ( rescan startHeight )`: track a Unified Full
/// Viewing Key in this (watch-only, empty) wallet.
///
/// `rescan` is `"whenkeyisnew"` (default) or `"yes"` to scan from
/// `startHeight` (default 0, raised to Sapling activation), or `"no"` to start
/// at the current tip.
pub async fn z_importviewingkey(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};
    if !state.config.is_watch_only() {
        return Err(RpcError::new(
            code::WALLET_ERROR,
            "This wallet holds a seed; import viewing keys into a wallet created with disable_private_keys",
        ));
    }
    let network = state.config.chain.network();
    let text = Zeroizing::new(name_arg(params.first(), "vkey")?);
    // Same length guard as addresses: the unified decoder is quadratic in its input.
    let bounded = Some(text.as_str()).filter(|t| t.len() <= crate::wallet::MAX_ADDRESS_CHARS).unwrap_or("");
    let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(&network, bounded).map_err(|_| {
        RpcError::new(code::INVALID_ADDRESS, "Not a Unified Full Viewing Key of this network (uview…/uviewtest…)")
    })?;
    let rescan = match params.get(1) {
        None | Some(Value::Null) => "whenkeyisnew",
        Some(Value::String(s)) if matches!(s.as_str(), "yes" | "no" | "whenkeyisnew") => s.as_str(),
        Some(_) => {
            return Err(RpcError::new(code::INVALID_PARAMETER, "rescan must be \"yes\", \"no\" or \"whenkeyisnew\""));
        }
    };
    let requested = match params.get(2) {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::new(code::TYPE_ERROR, "startHeight must be a non-negative integer"))?,
    };
    let path = state.config.wallet_db_path();
    let has = crate::rpc::with_w(state, |w| w.has_account()).await?;
    if has {
        return Err(RpcError::new(code::WALLET_ERROR, "This wallet already tracks a viewing key"));
    }
    let backend = crate::chain::Backend::from_config(&state.config).map_err(RpcError::from)?;
    let tip = backend.tip().await.map_err(RpcError::from)?;
    let start = if rescan == "no" {
        tip
    } else {
        let sapling = network.activation_height(NetworkUpgrade::Sapling).map(u32::from).unwrap_or(0);
        let h = requested.max(sapling);
        if h > u32::from(tip) {
            return Err(RpcError::new(
                code::INVALID_PARAMETER,
                format!("startHeight {h} is above the chain tip {tip}"),
            ));
        }
        BlockHeight::from_u32(h)
    };
    let birthday = backend.birthday(start).await.map_err(RpcError::from)?;
    let ufvk_text = crate::wallet::UfvkText::text(&ufvk, &network)
        .map_err(|e| RpcError::new(code::INVALID_ADDRESS, format!("{e:#}")))?;
    tokio::task::spawn_blocking(move || {
        crate::wallet::retry_busy(
            |e: &anyhow::Error| format!("{e:#}"),
            || {
                let mut db = crate::wallet::open(&path, network)?;
                crate::wallet::import_viewing_key(&mut db, &ufvk, &birthday, None)
            },
        )
    })
    .await
    .map_err(|e| RpcError::new(code::MISC_ERROR, e.to_string()))?
    .map_err(|e| RpcError::new(code::WALLET_ERROR, format!("{e:#}")))?;
    // The node store scans for the same key from the same birthday: a store
    // already scanned past it (shared with other wallets) catches up first.
    if let (Some(h), crate::chain::Backend::Node(client)) = (state.backend.handle(), &backend) {
        let owner = h.owner.clone();
        let birthday = u32::from(start);
        crate::lean_a::add_account_shared(client, network, &h.store, |s| {
            let row = s.ufvk_account_row(&network, &ufvk_text, Some(owner.clone()), birthday)?;
            // A store of its own keeps the default wallet's account at id 0.
            let id = if s.accounts.is_empty() && owner == crate::wallet::DEFAULT_ACCOUNT {
                crate::wstore::LEAN_ACCOUNT
            } else {
                row.id
            };
            Ok(crate::lean::AccountRow { id, ..row })
        })
        .await
        .map_err(RpcError::from)?;
    }
    Ok(json!({ "type": "unified", "birthday": u32::from(start) }))
}

/// `z_exportviewingkey ( "address" )` → the wallet's Unified Full Viewing Key
/// (for a watch-only copy elsewhere). With an address, it must be this
/// wallet's.
pub async fn z_exportviewingkey(state: &Arc<AppState>, params: &[Value]) -> Result<Value, RpcError> {
    if let Some(Value::String(a)) = params.first() {
        let mine =
            crate::send_rpc::owns_address(state, a).await? || crate::extra_rpc::owns_transparent(state, a).await?;
        if !mine {
            return Err(RpcError::new(code::INVALID_ADDRESS, "Address is not part of this wallet"));
        }
    }
    let network = state.config.chain.network();
    crate::rpc::with_w(state, move |w| {
        let ufvk = w.ufvk()?.ok_or_else(|| anyhow::anyhow!("this wallet has no full viewing key"))?;
        Ok(Value::from(crate::wallet::UfvkText::text(&ufvk, &network)?))
    })
    .await
}
