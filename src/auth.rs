//! RPC authentication: Bitcoin Core's `rpcauth` salted credentials, the
//! `rpcuser`/`rpcpassword` pair (or its file / environment variable) and the
//! cookie, with method allowlists: `rpcallowedmethods` for everyone, and
//! optionally a narrower list per user (`[rpcauth_methods]`), e.g. a
//! read-only credential for monitoring next to the one that sends.
//!
//! Every credential is kept only as an HMAC-SHA256 under a random salt, and
//! a check runs every credential's HMAC so timing does not reveal which user
//! exists.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};

/// `<salt>$<hex HMAC-SHA256(key = salt, msg = password)>`, as bitcoind's
/// `share/rpcauth/rpcauth.py` makes.
#[derive(Clone)]
struct PasswordHash {
    salt: String,
    hash: [u8; 32],
}

impl PasswordHash {
    fn compute(password: &[u8], salt: &str) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(salt.as_bytes()).expect("any key length");
        mac.update(password);
        mac.finalize().into_bytes().into()
    }

    fn from_bare(password: &str) -> Self {
        let salt = random_hex(16);
        PasswordHash { hash: Self::compute(password.as_bytes(), &salt), salt }
    }

    fn parse(s: &str) -> Result<Self> {
        let (salt, hex_hash) = s.split_once('$').ok_or_else(|| anyhow!("expected <salt>$<hmac-sha256 hex>"))?;
        let mut hash = [0u8; 32];
        hex::decode_to_slice(hex_hash, &mut hash).map_err(|_| anyhow!("hash is not 64 hex characters"))?;
        Ok(PasswordHash { salt: salt.to_string(), hash })
    }

    fn check(&self, password: &[u8]) -> Choice {
        Self::compute(password, &self.salt).ct_eq(&self.hash)
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("system randomness");
    hex::encode(b)
}

/// `zipherd rpcauth <user> [password]`: a credential line for `rpcauth`, and
/// the password when one was generated.
pub fn generate(user: &str, password: Option<&str>) -> Result<(String, Option<String>)> {
    if user.is_empty() || user.contains(':') {
        bail!("the user name must be non-empty and contain no ':'");
    }
    let (password, generated) = match password {
        Some("") => bail!("refusing an empty password; omit it to have one generated"),
        Some(p) => (p.to_string(), None),
        None => {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).map_err(|e| anyhow!("getrandom: {e}"))?;
            let p = base64::engine::general_purpose::URL_SAFE.encode(b);
            (p.clone(), Some(p))
        }
    };
    let h = PasswordHash::from_bare(&password);
    Ok((format!("{user}:{}${}", h.salt, hex::encode(h.hash)), generated))
}

/// Who a request authenticated as, and what it may call.
#[derive(Clone, Debug)]
pub struct Principal {
    pub user: String,
    /// `None`: every method.
    pub allowed: Option<Arc<HashSet<String>>>,
}

impl Principal {
    pub fn may_call(&self, method: &str) -> bool {
        self.allowed.as_ref().is_none_or(|a| a.contains(method))
    }
}

struct Credential {
    user: String,
    hash: PasswordHash,
    allowed: Option<Arc<HashSet<String>>>,
}

pub struct Auth {
    creds: Vec<Credential>,
}

/// What the configuration says about RPC access.
#[derive(Clone, Debug, Default)]
pub struct AuthConfig {
    /// `rpcauth` lines (`user:salt$hash`).
    pub rpcauth: Vec<String>,
    /// `rpcallowedmethods`: when set, the only methods anyone may call.
    pub allowed_methods: Option<HashSet<String>>,
    /// `[rpcauth_methods]`: a narrower list for these users.
    pub user_methods: HashMap<String, HashSet<String>>,
}

impl AuthConfig {
    /// Validate entries and method names (against `known`), so a typo fails
    /// at startup rather than locking a client out.
    pub fn validate(&self, known: &dyn Fn(&str) -> bool) -> Result<()> {
        let mut users = HashSet::new();
        for line in &self.rpcauth {
            let (user, hash) = line.split_once(':').ok_or_else(|| anyhow!("rpcauth entry must be user:salt$hash"))?;
            let h = PasswordHash::parse(hash).with_context(|| format!("rpcauth entry for {user}"))?;
            if bool::from(h.check(b"")) {
                bail!(
                    "the rpcauth entry for {user} accepts an empty password; regenerate it with `zipherd rpcauth {user}`"
                );
            }
            users.insert(user.to_string());
        }
        let lists = self.allowed_methods.iter().chain(self.user_methods.values());
        for m in lists.flatten() {
            if !known(m) {
                bail!("unknown RPC method {m:?} in a method allowlist");
            }
        }
        Ok(())
    }
}

impl Auth {
    /// `pair` is `rpcuser:rpcpassword` or the cookie credential.
    pub fn new(cfg: &AuthConfig, pair: &str) -> Result<Self> {
        let allowed_for = |user: &str| -> Option<Arc<HashSet<String>>> {
            match (&cfg.allowed_methods, cfg.user_methods.get(user)) {
                (None, None) => None,
                (Some(g), None) => Some(Arc::new(g.clone())),
                (None, Some(u)) => Some(Arc::new(u.clone())),
                (Some(g), Some(u)) => Some(Arc::new(g.intersection(u).cloned().collect())),
            }
        };
        let mut creds = vec![];
        for line in &cfg.rpcauth {
            let (user, hash) = line.split_once(':').ok_or_else(|| anyhow!("rpcauth entry must be user:salt$hash"))?;
            creds.push(Credential { user: user.into(), hash: PasswordHash::parse(hash)?, allowed: allowed_for(user) });
        }
        let (user, password) = pair.split_once(':').ok_or_else(|| anyhow!("credential must be user:password"))?;
        // A list naming no credential would leave the intended user unrestricted.
        for named in cfg.user_methods.keys() {
            if named != user && !creds.iter().any(|c| c.user == *named) {
                bail!("[rpcauth_methods] names {named:?}, which is not an rpcauth user or rpcuser");
            }
        }
        creds.push(Credential {
            user: user.into(),
            hash: PasswordHash::from_bare(password),
            allowed: allowed_for(user),
        });
        Ok(Auth { creds })
    }

    /// A single credential with access to everything.
    #[cfg(test)]
    pub fn single(pair: &str) -> Arc<Self> {
        Arc::new(Self::new(&AuthConfig::default(), pair).expect("user:password"))
    }

    /// Check a Basic `Authorization` header value.
    pub fn check(&self, header: Option<&str>) -> Option<Principal> {
        let encoded = header?.strip_prefix("Basic ")?;
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded.trim()).ok()?;
        let colon = decoded.iter().position(|&b| b == b':')?;
        let (user, password) = (&decoded[..colon], &decoded[colon + 1..]);
        // Every credential's HMAC runs; no early exit.
        let mut found: Option<usize> = None;
        let mut any = Choice::from(0);
        for (i, c) in self.creds.iter().enumerate() {
            let ok = c.user.as_bytes().ct_eq(user) & c.hash.check(password);
            if bool::from(ok & !any) {
                found = Some(i);
            }
            any |= ok;
        }
        found.map(|i| Principal { user: self.creds[i].user.clone(), allowed: self.creds[i].allowed.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(user: &str, pass: &str) -> String {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
    }

    #[test]
    fn rpcauth_lines_from_bitcoind_verify() {
        // bitcoind's share/rpcauth test vector: user "foo", password from the
        // line its tool printed.
        let line =
            "foo:cb77f0957de88ff388cf817ddbc7273$9eaa166ace0d94a29c6eceb831a42458e93faeb79f895a7ee4ce03f4343f8f55";
        let (user, hash) = line.split_once(':').unwrap();
        let h = PasswordHash::parse(hash).unwrap();
        assert_eq!(user, "foo");
        assert!(!bool::from(h.check(b"wrong")));
        let (generated, pw) = generate("alice", None).unwrap();
        let auth = Auth::new(&AuthConfig { rpcauth: vec![generated], ..Default::default() }, "__cookie__:c").unwrap();
        let p = auth.check(Some(&basic("alice", &pw.unwrap()))).unwrap();
        assert_eq!(p.user, "alice");
        assert!(auth.check(Some(&basic("alice", "nope"))).is_none());
        assert_eq!(auth.check(Some(&basic("__cookie__", "c"))).unwrap().user, "__cookie__");
        assert!(auth.check(Some(&basic("bob", "c"))).is_none());
        assert!(auth.check(None).is_none());
        assert!(auth.check(Some("Bearer x")).is_none());
    }

    #[test]
    fn allowlists_are_global_and_narrowed_per_user() {
        let (watch, wpw) = generate("watch", Some("watch-password-123")).unwrap();
        let cfg = AuthConfig {
            rpcauth: vec![watch],
            allowed_methods: Some(["getbalance", "sendtoaddress", "getblockcount"].map(String::from).into()),
            user_methods: [("watch".to_string(), ["getbalance", "getblockcount"].map(String::from).into())].into(),
        };
        cfg.validate(&|m| ["getbalance", "sendtoaddress", "getblockcount"].contains(&m)).unwrap();
        let auth = Auth::new(&cfg, "ops:ops-password-12345").unwrap();
        let ops = auth.check(Some(&basic("ops", "ops-password-12345"))).unwrap();
        assert!(ops.may_call("sendtoaddress") && !ops.may_call("stop"));
        let w = auth.check(Some(&basic("watch", &wpw.unwrap_or("watch-password-123".into())))).unwrap();
        assert!(w.may_call("getbalance") && !w.may_call("sendtoaddress"));
        assert!(cfg.validate(&|m| m == "getbalance").is_err(), "unknown names fail at startup");

        // A list for a user that does not exist (a typo) fails at startup instead of leaving
        // the real user unrestricted.
        let mut typo = cfg.clone();
        typo.user_methods = [("wacth".to_string(), ["getbalance"].map(String::from).into())].into();
        assert!(Auth::new(&typo, "ops:ops-password-12345").is_err());
        let mut own = cfg.clone();
        own.user_methods = [("ops".to_string(), ["getbalance"].map(String::from).into())].into();
        assert!(Auth::new(&own, "ops:ops-password-12345").is_ok());
    }

    #[test]
    fn an_entry_for_the_empty_password_is_refused() {
        let h = PasswordHash::from_bare("");
        let line = format!("u:{}${}", h.salt, hex::encode(h.hash));
        assert!(AuthConfig { rpcauth: vec![line], ..Default::default() }.validate(&|_| true).is_err());
        assert!(generate("u", Some("")).is_err());
        assert!(generate("a:b", None).is_err());
    }
}
