//! The address a received shielded note is reported at.
//!
//! A note pays one receiver (Sapling, or Orchard for Orchard and Ironwood
//! notes). The address shown for it is a Unified Address at that receiver's
//! diversifier index, and several strings name the same index: one per set of
//! receivers. The store picks, in this order:
//!
//! 1. the string this wallet handed out at that index (`ua_addrs`), exactly;
//! 2. otherwise the address with every receiver the viewing key has at that
//!    index: Orchard, Sapling when the index is a valid Sapling diversifier,
//!    and P2PKH when the key has a transparent part and the index is a valid
//!    transparent child index (below 2^31).
//!
//! Rule 2 is what the SDK store writes when it first sees a payment at an
//! index it has no address for (`UnifiedAddressRequest::ALLOW_ALL`), so it is
//! also what zecd reports for an address it did not issue itself. An address
//! another wallet issued with fewer receivers (zecd issues Orchard-only ones
//! by default) cannot be told apart from the viewing key alone: that wallet
//! reports the string it issued, this store reports rule 2. The receivers are
//! the same; only the string differs. [`Store::import_handed_out`] takes that
//! wallet's list of addresses and records them under rule 1.
//!
//! A request naming an address (a filter, an ownership check) is matched by
//! diversifier index, not by string: [`Store::reported_form`] turns any
//! address made of this account's receivers at one index into the string the
//! store reports there.

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::Result;
use zcash_keys::address::Address;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey};
use zip32::{DiversifierIndex, Scope};

use crate::lean::Store;
use crate::lean_h::{P_PQ, P_TRANSPARENT, RECEIVE};
use crate::net::Network;

/// `meta` key recording that the rows written before rule 2 were rewritten.
const DONE: &str = "received_address_form";

/// One account's viewing key, to derive and recognise its addresses.
pub(crate) struct AddrKeys {
    pub account: u32,
    ufvk: UnifiedFullViewingKey,
    /// Rule 2's address by diversifier index: deposits repeat at an address.
    full: Mutex<HashMap<[u8; 11], Option<String>>>,
}

impl AddrKeys {
    pub fn new(account: u32, ufvk: UnifiedFullViewingKey) -> Self {
        AddrKeys { account, ufvk, full: Mutex::default() }
    }

    /// The address with every receiver the key has at `j` (rule 2).
    pub fn full_address(&self, network: &Network, j: &DiversifierIndex) -> Option<String> {
        let mut cache = self.full.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .entry(*j.as_bytes())
            .or_insert_with(|| {
                self.ufvk.address(*j, UnifiedAddressRequest::ALLOW_ALL).ok().map(|ua| ua.encode(network))
            })
            .clone()
    }

    /// The diversifier index of one of this account's external Sapling receivers.
    pub fn sapling_index(&self, receiver: &sapling::PaymentAddress) -> Option<DiversifierIndex> {
        match self.ufvk.sapling()?.decrypt_diversifier(receiver)? {
            (j, Scope::External) => Some(j),
            _ => None,
        }
    }

    /// The diversifier index of one of this account's external Orchard receivers.
    pub fn orchard_index(&self, receiver: &orchard::Address) -> Option<DiversifierIndex> {
        let j = self.ufvk.orchard()?.to_ivk(Scope::External).diversifier_index(receiver)?;
        Some(DiversifierIndex::from(*j.as_bytes()))
    }

    /// The diversifier index `address` sits at, when every shielded receiver
    /// in it is this account's and they share one index. An address mixing
    /// our receivers from two indices, or ours with someone else's, is not
    /// one of ours.
    pub fn index_of(&self, network: &Network, address: &str) -> Option<DiversifierIndex> {
        match Address::decode(network, address)? {
            Address::Sapling(pa) => self.sapling_index(&pa),
            Address::Unified(ua) => {
                let sapling = ua.sapling().map(|r| self.sapling_index(r));
                let orchard = ua.orchard().map(|r| self.orchard_index(r));
                match (sapling, orchard) {
                    (None, None) => None,
                    (Some(j), None) | (None, Some(j)) => j,
                    (Some(a), Some(b)) => a.filter(|a| Some(*a) == b),
                }
            }
            _ => None,
        }
    }
}

impl Store {
    /// The address a note received by `account` at diversifier index `j` is
    /// reported at (see the module documentation), and whether this wallet
    /// handed it out.
    pub(crate) fn address_at(
        &self,
        network: &Network,
        account: u32,
        j: &DiversifierIndex,
    ) -> Result<(Option<String>, bool)> {
        if let Some(ua) = self.handed_out_ua(account, j)? {
            return Ok((Some(ua), true));
        }
        let keys = self.tx_keys(network)?;
        Ok((keys.addr(account).and_then(|k| k.full_address(network, j)), false))
    }

    /// The string this store reports for `address`, when it is made of
    /// `account`'s receivers at one diversifier index; any other address
    /// (transparent, Bonsai, someone else's, malformed) comes back unchanged.
    /// So a caller may name one of our addresses with any set of receivers.
    pub fn reported_form(&self, network: &Network, account: u32, address: &str) -> Result<String> {
        let keys = self.tx_keys(network)?;
        let Some(j) = keys.addr(account).and_then(|k| k.index_of(network, address)) else {
            return Ok(address.to_string());
        };
        Ok(self.address_at(network, account, &j)?.0.unwrap_or_else(|| address.to_string()))
    }

    /// Record addresses another wallet handed out for `account`'s key (a
    /// zecd wallet being moved here), so payments to them are listed under
    /// those exact strings, and the receives already stored are rewritten.
    ///
    /// Each must be a Unified Address made of this account's receivers at
    /// one diversifier index. One the store already reports that way changes
    /// nothing; where this wallet handed out a different string itself, its
    /// own stays. Anything that is not a Unified Address is skipped, so the
    /// other wallet's whole address list can be given.
    pub fn import_handed_out(
        &mut self,
        network: &Network,
        account: u32,
        addresses: &[String],
    ) -> Result<ImportedAddresses> {
        let keys = self.tx_keys(network)?;
        let mine = keys.addr(account);
        self.in_transaction(|s| {
            let mut out = ImportedAddresses::default();
            for a in addresses {
                if !matches!(Address::decode(network, a), Some(Address::Unified(_))) {
                    out.skipped += 1;
                    continue;
                }
                // The miner address's reserved range is never handed out.
                let j = mine
                    .and_then(|k| k.index_of(network, a))
                    .filter(|j| crate::parity_rpc::div_u128(j) < crate::parity_rpc::MINER_INDEX);
                let Some(j) = j else {
                    out.not_ours.push(a.clone());
                    continue;
                };
                match s.address_at(network, account, &j)? {
                    (Some(now), _) if now == *a => out.already_reported += 1,
                    (_, true) => out.kept.push(a.clone()),
                    _ => {
                        s.remember_ua(account, &j, a)?;
                        out.imported += 1;
                    }
                }
            }
            out.rows_rewritten = s.reattribute_received(network)?;
            Ok(out)
        })
    }

    /// Rewrite every stored receive address that is no longer the string the
    /// store reports for it (inside the caller's transaction). Sends keep
    /// the address that was asked for. Returns the number of rows changed.
    fn reattribute_received(&self, network: &Network) -> Result<usize> {
        let stored: Vec<(u32, String)> = self
            .conn
            .prepare(
                "SELECT DISTINCT account, address FROM tx_outputs
                 WHERE pool NOT IN (?1, ?2) AND kind = ?3 AND address IS NOT NULL",
            )?
            .query_map(rusqlite::params![P_TRANSPARENT, P_PQ, RECEIVE], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut rows = 0;
        for (account, old) in stored {
            let new = self.reported_form(network, account, &old)?;
            if new != old {
                rows += self.conn.execute(
                    "UPDATE tx_outputs SET address = ?3
                     WHERE account = ?1 AND address = ?2 AND pool NOT IN (?4, ?5) AND kind = ?6",
                    rusqlite::params![account, old, new, P_TRANSPARENT, P_PQ, RECEIVE],
                )?;
            }
        }
        Ok(rows)
    }

    /// Once per store: rewrite the receive addresses written before rule 2
    /// (an Orchard-only address, or a bare Sapling one) to the string the
    /// store reports now. Returns the number of rows changed, `None` when
    /// the store was already done.
    pub(crate) fn rewrite_received_addresses(&mut self, network: &Network) -> Result<Option<usize>> {
        use rusqlite::OptionalExtension;
        let done = self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [DONE], |r| r.get::<_, i64>(0));
        if done.optional()? == Some(1) {
            return Ok(None);
        }
        self.in_transaction(|s| {
            let rows = s.reattribute_received(network)?;
            s.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?1, 1)", [DONE])?;
            Ok(Some(rows))
        })
    }
}

/// What [`Store::import_handed_out`] did with the addresses it was given.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ImportedAddresses {
    /// Recorded: payments to them are listed under these strings.
    pub imported: usize,
    /// Already the string the store reports at that index: nothing to do.
    pub already_reported: usize,
    /// Not recorded: this wallet handed out another string at that index.
    pub kept: Vec<String>,
    /// Not Unified Addresses (transparent, bare Sapling, ...): not looked at.
    pub skipped: usize,
    /// Unified Addresses that are not this wallet's receivers at one index.
    pub not_ours: Vec<String>,
    /// Stored receives now listed under an imported address.
    pub rows_rewritten: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::big::{self, FIRST, NET};
    use crate::lean_h::{Decrypted, Mined, OutAddress, SEND};
    use crate::parity_rpc::SHIELDED_FLOOR;
    use zcash_client_backend::TransferType;
    use zcash_keys::address::UnifiedAddress;

    fn at(j: u128) -> DiversifierIndex {
        DiversifierIndex::try_from(j).unwrap()
    }

    /// A store whose next block is past NU8: new addresses are Orchard-only (ZIP 219).
    fn open(dir: &tempfile::TempDir) -> Store {
        use zcash_protocol::consensus::{NetworkUpgrade, Parameters};
        let mut s = Store::open(&dir.path().join("lean.sqlite")).unwrap();
        s.add_account(big::account_row()).unwrap();
        s.chain_tip = Some(u32::from(NET.activation_height(NetworkUpgrade::Nu8).unwrap()) + 10);
        s
    }

    fn ufvk() -> UnifiedFullViewingKey {
        UnifiedFullViewingKey::decode(&NET, &big::account_row().ufvk).unwrap()
    }

    fn orchard_at(j: u128) -> orchard::Address {
        ufvk().orchard().unwrap().address_at(at(j), Scope::External)
    }

    fn sapling_at(j: u128) -> Option<sapling::PaymentAddress> {
        ufvk().sapling().unwrap().address(at(j))
    }

    /// The address with every receiver the key has at `j`, as the SDK store
    /// (and so zecd) writes it for an address it did not issue.
    fn full(j: u128) -> String {
        ufvk().address(at(j), UnifiedAddressRequest::ALLOW_ALL).unwrap().encode(&NET)
    }

    fn unified(orchard: Option<orchard::Address>, sapling: Option<sapling::PaymentAddress>) -> String {
        UnifiedAddress::from_receivers(orchard, sapling, None, None, None).unwrap().encode(&NET)
    }

    fn zs(j: u128) -> String {
        Address::Sapling(Box::new(sapling_at(j).unwrap())).encode(&NET)
    }

    /// The first index from `from` where the Sapling diversifier is valid (or not).
    fn index_with_sapling(from: u128, valid: bool) -> u128 {
        (from..from + 64).find(|&j| sapling_at(j).is_some() == valid).unwrap()
    }

    /// An Ironwood payment of `value` to our Orchard receiver at index `j`.
    fn pay(s: &mut Store, j: u128, value: u64) {
        let (tx, raw) = big::ironwood_tx(&[(None, orchard_at(j), value)]);
        s.apply_tx(&NET, &tx, &raw, &Mined { height: Some(FIRST + 1), ..Default::default() }, &[]).unwrap();
    }

    /// A Sapling note of `value` received at our Sapling receiver at index
    /// `j`, as `TxKeys::decrypt` hands it over.
    fn pay_sapling(s: &mut Store, j: u128, value: u64) {
        let keys = s.tx_keys(&NET).unwrap();
        let pa = sapling_at(j).unwrap();
        let out = Decrypted {
            pool: crate::lean::Pool::Sapling,
            index: 0,
            account: 0,
            tt: TransferType::Incoming,
            value_zat: value,
            memo: None,
            address: OutAddress::Sapling { index: keys.addr(0).unwrap().sapling_index(&pa), alone: zs(j) },
        };
        let (tx, raw) = big::transparent_tx(u32::try_from(value).unwrap(), &[], &[]);
        s.apply_decrypted(&NET, &tx, &raw, &Mined { height: Some(FIRST + 1), ..Default::default() }, &[], vec![out])
            .unwrap();
    }

    /// The address the receive of `value` is listed at.
    fn received(s: &Store, value: u64) -> Option<String> {
        s.conn
            .query_row(
                "SELECT address FROM tx_outputs WHERE kind = ?1 AND value_zat = ?2",
                [u64::from(RECEIVE), value],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn receivers(address: &str) -> (bool, bool, bool) {
        match Address::decode(&NET, address) {
            Some(Address::Unified(ua)) => (ua.orchard().is_some(), ua.sapling().is_some(), ua.transparent().is_some()),
            other => panic!("not a unified address: {other:?}"),
        }
    }

    /// An address this wallet handed out is reported exactly as handed out,
    /// whatever receivers the key has at that index, and whichever of its
    /// receivers was paid.
    #[test]
    fn an_address_this_wallet_handed_out_is_reported_as_handed_out() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        // After NU8 a new address is Orchard-only (ZIP 219), also where the
        // key has a Sapling receiver.
        let j = index_with_sapling(SHIELDED_FLOOR, true);
        let (issued, got) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, Some(j)).unwrap();
        assert_eq!(got, j);
        assert_eq!(receivers(&issued), (true, false, false));
        assert_ne!(issued, full(j), "the key has more receivers at this index");
        pay(&mut s, j, 5_000);
        assert_eq!(received(&s, 5_000), Some(issued));

        // An older address with a Sapling receiver: a payment to either
        // receiver is listed at the address handed out.
        let k = index_with_sapling(j + 1, true);
        let both = unified(Some(orchard_at(k)), sapling_at(k));
        s.remember_ua(0, &at(k), &both).unwrap();
        pay(&mut s, k, 6_000);
        pay_sapling(&mut s, k, 7_000);
        assert_eq!(received(&s, 6_000), Some(both.clone()));
        assert_eq!(received(&s, 7_000), Some(both));
    }

    /// A payment at an address this wallet did not hand out is listed at the
    /// address with every receiver the key has at that index: what the SDK
    /// store, and so zecd, writes for an address it did not issue.
    #[test]
    fn an_address_it_did_not_hand_out_carries_every_receiver() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        // Below 2^31 the index is a transparent child index too.
        let with_sapling = index_with_sapling(0, true);
        let without = index_with_sapling(0, false);
        // Above it there is no transparent receiver.
        let high = index_with_sapling(SHIELDED_FLOOR + 7, true);
        for (i, (j, expect)) in
            [(with_sapling, (true, true, true)), (without, (true, false, true)), (high, (true, true, false))]
                .into_iter()
                .enumerate()
        {
            let value = 10_000 + i as u64;
            pay(&mut s, j, value);
            let listed = received(&s, value).unwrap();
            assert_eq!(listed, full(j), "index {j}");
            assert_eq!(receivers(&listed), expect, "index {j}");
            assert_ne!(listed, unified(Some(orchard_at(j)), None), "not the Orchard-only address");
            // Not recorded as handed out: a request for that index still decides.
            assert_eq!(s.handed_out_ua(0, &at(j)).unwrap(), None);
        }
    }

    /// A Sapling note is listed at the Unified Address of its diversifier
    /// index, not at the bare Sapling address.
    #[test]
    fn a_sapling_note_is_listed_at_its_unified_address() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        let j = index_with_sapling(3, true);
        let keys = s.tx_keys(&NET).unwrap();
        let k = keys.addr(0).unwrap();
        assert_eq!(k.sapling_index(&sapling_at(j).unwrap()), Some(at(j)));
        // The internal (change) key's addresses are not ours to list.
        let (_, change) = ufvk().sapling().unwrap().change_address();
        assert_eq!(k.sapling_index(&change), None);
        pay_sapling(&mut s, j, 8_000);
        let listed = received(&s, 8_000).unwrap();
        assert_eq!(listed, full(j));
        assert_eq!(receivers(&listed), (true, true, true));
        assert!(
            matches!(Address::decode(&NET, &listed), Some(Address::Unified(ua)) if ua.sapling() == sapling_at(j).as_ref())
        );
    }

    /// Any address made of our receivers at one index names the address the
    /// store reports there; anything else is left as given.
    #[test]
    fn an_address_is_recognised_in_every_form() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        let forms = |j: u128| {
            [
                unified(Some(orchard_at(j)), None),
                unified(None, sapling_at(j)),
                unified(Some(orchard_at(j)), sapling_at(j)),
                zs(j),
                full(j),
            ]
        };
        // Not handed out: every form is the address with every receiver.
        let j = index_with_sapling(0, true);
        for form in forms(j) {
            assert_eq!(s.reported_form(&NET, 0, &form).unwrap(), full(j), "{form}");
        }
        // Handed out: every form is the address handed out.
        let k = index_with_sapling(SHIELDED_FLOOR, true);
        let (issued, _) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, Some(k)).unwrap();
        for form in forms(k) {
            assert_eq!(s.reported_form(&NET, 0, &form).unwrap(), issued, "{form}");
        }
        // Receivers from two indices, someone else's address, a transparent
        // one and nonsense are not ours: unchanged.
        let other = index_with_sapling(j + 1, true);
        let spliced = unified(Some(orchard_at(j)), sapling_at(other));
        let theirs = {
            let usk =
                zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
            usk.to_unified_full_viewing_key().address(at(j), UnifiedAddressRequest::ALLOW_ALL).unwrap().encode(&NET)
        };
        for a in [spliced.as_str(), theirs.as_str(), "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU", "nonsense"] {
            assert_eq!(s.reported_form(&NET, 0, a).unwrap(), a);
        }
        assert_eq!(s.reported_form(&NET, 9, &full(j)).unwrap(), full(j), "an account this store does not have");
    }

    /// Receive rows an earlier build wrote (an Orchard-only address, a bare
    /// Sapling one) are rewritten once; sends and handed-out addresses stay.
    #[test]
    fn rows_written_before_are_rewritten_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        let j = index_with_sapling(0, true);
        let k = index_with_sapling(SHIELDED_FLOOR, true);
        let (issued, _) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, Some(k)).unwrap();
        let alone = unified(Some(orchard_at(j)), None);
        let rows: [(u8, u8, u8, String); 6] = [
            (1, 3, RECEIVE, alone.clone()),
            (2, 4, RECEIVE, alone.clone()),
            (3, 2, RECEIVE, zs(j)),
            (4, 4, RECEIVE, issued.clone()),
            (5, 3, SEND, alone.clone()),
            (6, P_TRANSPARENT, RECEIVE, "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU".into()),
        ];
        for (i, pool, kind, address) in &rows {
            s.conn
                .execute(
                    "INSERT INTO tx_outputs(txid, pool, idx, account, kind, address, value_zat, memo)
                     VALUES (?1, ?2, 0, 0, ?3, ?4, ?5, NULL)",
                    rusqlite::params![vec![*i; 32], pool, kind, address, i],
                )
                .unwrap();
        }
        assert_eq!(s.rewrite_received_addresses(&NET).unwrap(), Some(3));
        let listed = |s: &Store, i: u8| -> String {
            s.conn.query_row("SELECT address FROM tx_outputs WHERE value_zat = ?1", [i], |r| r.get(0)).unwrap()
        };
        for i in 1..=3 {
            assert_eq!(listed(&s, i), full(j), "row {i}");
        }
        assert_eq!(listed(&s, 4), issued);
        assert_eq!(listed(&s, 5), alone, "a send keeps the address that was asked for");
        assert_eq!(listed(&s, 6), "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU");
        // Recorded: not run again.
        assert_eq!(s.rewrite_received_addresses(&NET).unwrap(), None);
    }

    /// Addresses another wallet handed out (zecd's Orchard-only ones) are
    /// imported: receives there, stored and later, are listed under them.
    #[test]
    fn addresses_another_wallet_handed_out_are_imported() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        // zecd handed out the Orchard-only address at `j`; `k` was only ever
        // paid (zecd lists it with every receiver); we handed out `own`.
        let j = index_with_sapling(SHIELDED_FLOOR + 100, true);
        let k = index_with_sapling(0, true);
        let own = index_with_sapling(SHIELDED_FLOOR, true);
        let theirs = unified(Some(orchard_at(j)), None);
        let (issued, _) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, Some(own)).unwrap();
        pay(&mut s, j, 5_000);
        assert_eq!(received(&s, 5_000), Some(full(j)), "before the import: every receiver");
        let stranger = {
            let usk =
                zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
            usk.to_unified_full_viewing_key().address(at(j), UnifiedAddressRequest::ALLOW_ALL).unwrap().encode(&NET)
        };
        let list = [
            theirs.clone(),
            full(k),
            unified(Some(orchard_at(own)), sapling_at(own)),
            "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU".to_string(),
            zs(k),
            stranger.clone(),
        ];
        let done = s.import_handed_out(&NET, 0, &list).unwrap();
        assert_eq!(
            done,
            ImportedAddresses {
                imported: 1,
                already_reported: 1,
                kept: vec![list[2].clone()],
                skipped: 2,
                not_ours: vec![stranger],
                rows_rewritten: 1,
            }
        );
        assert_eq!(received(&s, 5_000), Some(theirs.clone()), "the stored receive");
        pay(&mut s, j, 6_000);
        assert_eq!(received(&s, 6_000), Some(theirs.clone()), "a later receive");
        assert_eq!(s.reported_form(&NET, 0, &full(j)).unwrap(), theirs);
        assert_eq!(s.handed_out_ua(0, &at(k)).unwrap(), None, "nothing recorded where the store agrees already");
        assert_eq!(s.handed_out_ua(0, &at(own)).unwrap(), Some(issued), "our own address stays");
        // New addresses continue after the imported one.
        let (_, next) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, None).unwrap();
        assert!(next > j, "{next} {j}");
        // Again: nothing left to do.
        let again = s.import_handed_out(&NET, 0, &list[..1]).unwrap();
        assert_eq!((again.imported, again.already_reported, again.rows_rewritten), (0, 1, 0));
    }
}
