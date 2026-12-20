//! The address `listunspent` and `z_listunspent` list a shielded note at.
//!
//! A note pays one receiver (Sapling, or Orchard for Orchard and Ironwood
//! notes) at one diversifier index, and several strings name that index: one
//! Unified Address per set of receivers, and the bare Sapling address.
//!
//! History (`tx_outputs.address`, `apply_decrypted`) keeps the address this
//! wallet handed out at that index, else the receiver that was paid on its
//! own: an Orchard-only Unified Address or a bare Sapling address. zecd's
//! history methods write the paid receiver the same way.
//!
//! zecd's `listunspent` does not: it prints the address its database holds
//! for the note, and that is whichever was written first, the address zecd
//! handed out at that index or, when the note arrived at an index it had not
//! handed out, the address with every receiver the viewing key has there
//! (`UnifiedAddressRequest::ALLOW_ALL`). A service that matches unspent
//! notes by address string needs the same string here, so the note listings
//! use, in this order:
//!
//! 1. the string this wallet handed out at that index (`ua_addrs`), exactly;
//! 2. otherwise the address with every receiver the key has at that index:
//!    Orchard, Sapling when the index is a valid Sapling diversifier, and
//!    P2PKH when the key has a transparent part and the index is a valid
//!    transparent child index (below 2^31).
//!
//! Which addresses another wallet handed out cannot be told from the viewing
//! key. [`Store::import_handed_out`] takes that list and records it under
//! rule 1, as if this wallet had handed those addresses out.
//!
//! An address filter is matched by diversifier index, not by string:
//! [`Store::stored_forms`] turns any address made of this account's
//! receivers at one index into the strings history may hold there.

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::Result;
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey};
use zip32::{DiversifierIndex, Scope};

use crate::lean::Pool;
use crate::lean::Store;
use crate::lean_h::{RECEIVE, pool_code};
use crate::net::Network;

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

    /// The receivers at `j` each on their own, as history writes a payment
    /// at an address this wallet did not hand out: the Orchard-only Unified
    /// Address and the bare Sapling address.
    pub fn paid_forms(&self, network: &Network, j: &DiversifierIndex) -> Vec<String> {
        let Some(Some(Address::Unified(ua))) = self.full_address(network, j).map(|a| Address::decode(network, &a))
        else {
            return vec![];
        };
        let orchard =
            UnifiedAddress::from_receivers(ua.orchard().copied(), None, None, None, None).map(|o| o.encode(network));
        let sapling = ua.sapling().map(|s| Address::Sapling(Box::new(*s)).encode(network));
        orchard.into_iter().chain(sapling).collect()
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

    /// The diversifier index `address` sits at, when it is made of this
    /// account's external receivers at one index: every shielded receiver
    /// decrypts there and a transparent receiver is the key's at that index
    /// (as [`own_index`] decides ownership). An address mixing our receivers
    /// from two indices, or ours with someone else's (a transparent one
    /// included), or with a post-quantum receiver, is not one of ours.
    pub fn index_of(&self, network: &Network, address: &str) -> Option<DiversifierIndex> {
        match Address::decode(network, address)? {
            Address::Sapling(pa) => self.sapling_index(&pa),
            Address::Unified(ua) => {
                if ua.pq_transparent().is_some() {
                    return None;
                }
                let sapling = ua.sapling().map(|r| self.sapling_index(r));
                let orchard = ua.orchard().map(|r| self.orchard_index(r));
                let j = match (sapling, orchard) {
                    (None, None) => None,
                    (Some(j), None) | (None, Some(j)) => j,
                    (Some(a), Some(b)) => a.filter(|a| Some(*a) == b),
                }?;
                if let Some(t) = ua.transparent() {
                    let full = self.full_address(network, &j)?;
                    let Some(Address::Unified(full)) = Address::decode(network, &full) else { return None };
                    if full.transparent() != Some(t) {
                        return None;
                    }
                }
                Some(j)
            }
            _ => None,
        }
    }
}

/// The diversifier index and scope `address` sits at when it is made of
/// `ufvk`'s receivers: what lets a restored wallet recognise an address
/// another wallet issued from the same seed without importing it.
///
/// Every shielded receiver must decrypt to this key at one index and scope
/// (an address that splices ours with someone else's, or ours from two
/// indices, is not ours). A transparent receiver must be the key's P2PKH
/// receiver at that index (external scope, index below 2^31). A Unified
/// Address with no shielded receiver, or with a post-quantum receiver, is
/// never recognised here: those are only ours when handed out.
pub fn own_index(ufvk: &UnifiedFullViewingKey, address: &Address) -> Option<(DiversifierIndex, Scope)> {
    let sapling_at = |r: &sapling::PaymentAddress| ufvk.sapling()?.decrypt_diversifier(r);
    let orchard_at = |r: &orchard::Address| {
        let fvk = ufvk.orchard()?;
        [Scope::External, Scope::Internal].into_iter().find_map(|scope| {
            let j = fvk.to_ivk(scope).diversifier_index(r)?;
            Some((DiversifierIndex::from(*j.as_bytes()), scope))
        })
    };
    match address {
        Address::Sapling(pa) => sapling_at(pa),
        Address::Unified(ua) => {
            if ua.pq_transparent().is_some() {
                return None;
            }
            let found = match (ua.sapling().map(sapling_at), ua.orchard().map(orchard_at)) {
                (None, None) => None,
                (Some(j), None) | (None, Some(j)) => j,
                (Some(a), Some(b)) => a.filter(|a| Some(*a) == b),
            }?;
            if let Some(t) = ua.transparent() {
                let (j, scope) = found;
                if scope != Scope::External {
                    return None;
                }
                let full = ufvk.address(j, UnifiedAddressRequest::ALLOW_ALL).ok()?;
                if full.transparent() != Some(t) {
                    return None;
                }
            }
            Some(found)
        }
        _ => None,
    }
}

impl Store {
    /// The address the note listings give a note `account` received at
    /// diversifier index `j` (see the module documentation).
    fn listed_at(&self, network: &Network, account: u32, j: &DiversifierIndex) -> Result<Option<String>> {
        if let Some(ua) = self.handed_out_ua(account, j)? {
            return Ok(Some(ua));
        }
        let keys = self.tx_keys(network)?;
        Ok(keys.addr(account).and_then(|k| k.full_address(network, j)))
    }

    /// The string the note listings give for `address`, when it is made of
    /// `account`'s receivers at one diversifier index; any other address
    /// (transparent, Bonsai, someone else's, malformed) comes back unchanged.
    pub fn listed_form(&self, network: &Network, account: u32, address: &str) -> Result<String> {
        Ok(self.receipt_key(network, account, address)?.unwrap_or_else(|| address.to_string()))
    }

    /// The one string every form of `address` maps to, when it is made of
    /// `account`'s receivers at one diversifier index: the form the note
    /// listings give (see the module documentation). `None` for any other
    /// address (transparent, Bonsai, someone else's, malformed), which is its
    /// own key. The received-by-address RPCs match an address and the
    /// addresses history recorded by this key, as zecd matches them by
    /// diversifier index.
    pub fn receipt_key(&self, network: &Network, account: u32, address: &str) -> Result<Option<String>> {
        let keys = self.tx_keys(network)?;
        let Some(j) = keys.addr(account).and_then(|k| k.index_of(network, address)) else {
            return Ok(None);
        };
        Ok(Some(self.listed_at(network, account, &j)?.unwrap_or_else(|| address.to_string())))
    }

    /// Every string history may hold for a payment at `address`: the address
    /// as given and, when it is made of `account`'s receivers at one
    /// diversifier index, the address handed out there and each receiver on
    /// its own. So a filter may name one of our addresses in any form.
    pub fn stored_forms(&self, network: &Network, account: u32, address: &str) -> Result<Vec<String>> {
        let mut forms = vec![address.to_string()];
        let keys = self.tx_keys(network)?;
        if let Some((k, j)) = keys.addr(account).and_then(|k| Some((k, k.index_of(network, address)?))) {
            forms.extend(self.handed_out_ua(account, &j)?);
            forms.extend(k.paid_forms(network, &j));
        }
        forms.sort();
        forms.dedup();
        Ok(forms)
    }

    /// Record Unified Addresses another wallet handed out for `account`'s
    /// key (a zecd wallet being moved here) as handed out by this one: the
    /// note listings then give those exact strings, history lists payments
    /// to them as to any address handed out, and their indices are not
    /// handed out again.
    ///
    /// Each must be made of this account's receivers at one diversifier
    /// index. Where this wallet handed out a string itself, its own stays.
    /// Anything that is not a Unified Address is skipped, so a whole address
    /// list can be given.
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
                match s.handed_out_ua(account, &j)? {
                    Some(known) if known == *a => out.already_known += 1,
                    Some(_) => out.kept.push(a.clone()),
                    None => {
                        s.remember_ua(account, &j, a)?;
                        out.imported += 1;
                    }
                }
            }
            if out.imported > 0 {
                out.rows_rewritten = s.relist_received(network, account)?;
            }
            Ok(out)
        })
    }

    /// After an import (inside its transaction): history rows of Orchard and
    /// Ironwood receives written before it name the receiver on its own;
    /// give them the address now handed out at their index, as a rescan
    /// would. Returns the number of rows changed.
    fn relist_received(&self, network: &Network, account: u32) -> Result<usize> {
        let keys = self.tx_keys(network)?;
        let Some(mine) = keys.addr(account) else { return Ok(0) };
        let (orchard, ironwood) = (pool_code(Pool::Orchard), pool_code(Pool::Ironwood));
        let stored: Vec<String> = self
            .conn
            .prepare(
                "SELECT DISTINCT address FROM tx_outputs
                 WHERE account = ?1 AND pool IN (?2, ?3) AND kind = ?4 AND address IS NOT NULL",
            )?
            .query_map(rusqlite::params![account, orchard, ironwood, RECEIVE], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut rows = 0;
        for old in stored {
            let Some(j) = mine.index_of(network, &old) else { continue };
            match self.handed_out_ua(account, &j)? {
                Some(new) if new != old => {
                    rows += self.conn.execute(
                        "UPDATE tx_outputs SET address = ?3
                         WHERE account = ?1 AND address = ?2 AND pool IN (?4, ?5) AND kind = ?6",
                        rusqlite::params![account, old, new, orchard, ironwood, RECEIVE],
                    )?;
                }
                _ => {}
            }
        }
        Ok(rows)
    }
}

/// What [`Store::import_handed_out`] did with the addresses it was given.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ImportedAddresses {
    /// Recorded as handed out.
    pub imported: usize,
    /// Already recorded as handed out, with the same string.
    pub already_known: usize,
    /// Not recorded: this wallet handed out another string at that index.
    pub kept: Vec<String>,
    /// Not Unified Addresses (transparent, bare Sapling, ...): not looked at.
    pub skipped: usize,
    /// Unified Addresses that are not this wallet's receivers at one index.
    pub not_ours: Vec<String>,
    /// History rows now listed under an imported address.
    pub rows_rewritten: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::big::{self, FIRST, NET};
    use crate::lean_h::{Decrypted, Mined, OutAddress};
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
        let out = Decrypted {
            pool: crate::lean::Pool::Sapling,
            index: 0,
            account: 0,
            tt: TransferType::Incoming,
            value_zat: value,
            memo: None,
            address: OutAddress::Sapling(zs(j)),
        };
        let (tx, raw) = big::transparent_tx(u32::try_from(value).unwrap(), &[], &[]);
        s.apply_decrypted(&NET, &tx, &raw, &Mined { height: Some(FIRST + 1), ..Default::default() }, &[], vec![out])
            .unwrap();
    }

    /// The address history holds for the receive of `value`.
    fn received(s: &Store, value: u64) -> Option<String> {
        s.conn
            .query_row(
                "SELECT address FROM tx_outputs WHERE kind = ?1 AND value_zat = ?2",
                [u64::from(RECEIVE), value],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// The address the note listings give the receive of `value`.
    fn listed(s: &Store, value: u64) -> String {
        s.listed_form(&NET, 0, &received(s, value).unwrap()).unwrap()
    }

    fn orchard_only(j: u128) -> String {
        unified(Some(orchard_at(j)), None)
    }

    /// Another wallet's address at index `j`.
    fn stranger(j: u128) -> String {
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(&NET, &[8u8; 32], zip32::AccountId::ZERO).unwrap();
        usk.to_unified_full_viewing_key().address(at(j), UnifiedAddressRequest::ALLOW_ALL).unwrap().encode(&NET)
    }

    fn receivers(address: &str) -> (bool, bool, bool) {
        match Address::decode(&NET, address) {
            Some(Address::Unified(ua)) => (ua.orchard().is_some(), ua.sapling().is_some(), ua.transparent().is_some()),
            other => panic!("not a unified address: {other:?}"),
        }
    }

    /// An address this wallet handed out is listed exactly as handed out,
    /// whatever receivers the key has at that index.
    #[test]
    fn an_address_this_wallet_handed_out_is_listed_as_handed_out() {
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
        assert_eq!(received(&s, 5_000), Some(issued.clone()));
        assert_eq!(listed(&s, 5_000), issued);

        // An older address with a Sapling receiver: a payment to either
        // receiver is listed at the address handed out.
        let k = index_with_sapling(j + 1, true);
        let both = unified(Some(orchard_at(k)), sapling_at(k));
        s.remember_ua(0, &at(k), &both).unwrap();
        pay(&mut s, k, 6_000);
        pay_sapling(&mut s, k, 7_000);
        assert_eq!(listed(&s, 6_000), both);
        assert_eq!(received(&s, 7_000), Some(zs(k)), "history names the Sapling receiver that was paid");
        assert_eq!(listed(&s, 7_000), both);
    }

    /// A note at an address this wallet did not hand out is listed at the
    /// address with every receiver the key has at that index, as zecd's
    /// `listunspent` gives it; history keeps the receiver that was paid.
    #[test]
    fn an_address_it_did_not_hand_out_is_listed_with_every_receiver() {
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
            assert_eq!(received(&s, value), Some(orchard_only(j)), "history: the paid receiver, index {j}");
            let listed = listed(&s, value);
            assert_eq!(listed, full(j), "index {j}");
            assert_eq!(receivers(&listed), expect, "index {j}");
            // Not recorded as handed out: a request for that index still decides.
            assert_eq!(s.handed_out_ua(0, &at(j)).unwrap(), None);
        }
    }

    /// A Sapling note is listed at the Unified Address of its diversifier
    /// index; history keeps the bare Sapling address.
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
        assert_eq!(received(&s, 8_000), Some(zs(j)));
        let listed = listed(&s, 8_000);
        assert_eq!(listed, full(j));
        assert_eq!(receivers(&listed), (true, true, true));
        assert!(
            matches!(Address::decode(&NET, &listed), Some(Address::Unified(ua)) if ua.sapling() == sapling_at(j).as_ref())
        );
    }

    /// Any address made of our receivers at one index names that index: it
    /// is listed as one string and found under every string history may
    /// hold. Anything else is left as given.
    #[test]
    fn an_address_is_recognised_in_every_form() {
        let dir = tempfile::tempdir().unwrap();
        let s = open(&dir);
        let forms = |j: u128| {
            [orchard_only(j), unified(None, sapling_at(j)), unified(Some(orchard_at(j)), sapling_at(j)), zs(j), full(j)]
        };
        // Not handed out: listed with every receiver; history holds the
        // Orchard-only address or the bare Sapling one.
        let j = index_with_sapling(0, true);
        for form in forms(j) {
            assert_eq!(s.listed_form(&NET, 0, &form).unwrap(), full(j), "{form}");
            let stored = s.stored_forms(&NET, 0, &form).unwrap();
            assert!(stored.contains(&form) && stored.contains(&orchard_only(j)) && stored.contains(&zs(j)), "{form}");
            assert!(stored.len() <= 3, "{stored:?}");
        }
        // Handed out (an older address with both receivers): listed as
        // handed out, and history may hold that string too.
        let k = index_with_sapling(SHIELDED_FLOOR, true);
        let issued = unified(Some(orchard_at(k)), sapling_at(k));
        s.remember_ua(0, &at(k), &issued).unwrap();
        for form in forms(k) {
            assert_eq!(s.listed_form(&NET, 0, &form).unwrap(), issued, "{form}");
            let stored = s.stored_forms(&NET, 0, &form).unwrap();
            for held in [&issued, &orchard_only(k), &zs(k)] {
                assert!(stored.contains(held), "{form}: {held}");
            }
        }
        // An index without a Sapling receiver.
        let n = index_with_sapling(SHIELDED_FLOOR + 50, false);
        assert_eq!(s.listed_form(&NET, 0, &orchard_only(n)).unwrap(), full(n));
        assert_eq!(full(n), orchard_only(n), "above 2^31 the key has only the Orchard receiver there");
        assert_eq!(s.stored_forms(&NET, 0, &orchard_only(n)).unwrap(), [orchard_only(n)]);
        // Receivers from two indices, someone else's address, a transparent
        // one and nonsense are not ours: unchanged.
        let other = index_with_sapling(j + 1, true);
        let spliced = unified(Some(orchard_at(j)), sapling_at(other));
        let theirs = stranger(j);
        for a in [spliced.as_str(), theirs.as_str(), "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU", "nonsense"] {
            assert_eq!(s.listed_form(&NET, 0, a).unwrap(), a);
            assert_eq!(s.stored_forms(&NET, 0, a).unwrap(), [a]);
        }
        assert_eq!(s.listed_form(&NET, 9, &full(j)).unwrap(), full(j), "an account this store does not have");
    }

    /// Addresses another wallet handed out (zecd's Orchard-only ones, say)
    /// are imported as handed out: notes there are listed under them.
    #[test]
    fn addresses_another_wallet_handed_out_are_imported() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(&dir);
        // The other wallet handed out the Orchard-only address at `j` and an
        // address with both shielded receivers at `m`; `k` was only ever
        // paid; we handed out `own`.
        let j = index_with_sapling(SHIELDED_FLOOR + 100, true);
        let m = index_with_sapling(j + 1, true);
        let k = index_with_sapling(0, true);
        let own = index_with_sapling(SHIELDED_FLOOR, true);
        let both = unified(Some(orchard_at(m)), sapling_at(m));
        let (issued, _) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, Some(own)).unwrap();
        pay(&mut s, j, 5_000);
        pay(&mut s, m, 5_500);
        pay_sapling(&mut s, m, 5_600);
        pay(&mut s, k, 5_700);
        assert_eq!(listed(&s, 5_000), full(j), "before the import: every receiver");
        assert_ne!(full(j), orchard_only(j));
        let list = [
            orchard_only(j),
            both.clone(),
            unified(Some(orchard_at(own)), sapling_at(own)),
            issued.clone(),
            "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU".to_string(),
            zs(k),
            stranger(j),
            unified(Some(orchard_at(j)), sapling_at(m)),
        ];
        let done = s.import_handed_out(&NET, 0, &list).unwrap();
        assert_eq!(
            done,
            ImportedAddresses {
                imported: 2,
                already_known: 1,
                kept: vec![unified(Some(orchard_at(own)), sapling_at(own))],
                skipped: 2,
                not_ours: vec![stranger(j), unified(Some(orchard_at(j)), sapling_at(m))],
                // The Orchard receive at `m` now names the address handed
                // out there; the one at `j` already did (the same string).
                rows_rewritten: 1,
            }
        );
        assert_eq!(listed(&s, 5_000), orchard_only(j));
        assert_eq!(received(&s, 5_500), Some(both.clone()));
        assert_eq!(listed(&s, 5_500), both);
        assert_eq!(received(&s, 5_600), Some(zs(m)), "a Sapling receive keeps the receiver that was paid");
        assert_eq!(listed(&s, 5_600), both);
        assert_eq!(listed(&s, 5_700), full(k), "not in the list: every receiver");
        assert_eq!(s.handed_out_ua(0, &at(own)).unwrap(), Some(issued));
        // Later payments too, and the imported indices are not handed out again.
        pay(&mut s, j, 6_000);
        assert_eq!(listed(&s, 6_000), orchard_only(j));
        let (_, next) = s.shielded_ua_at(&NET, 0, UnifiedAddressRequest::SHIELDED, None).unwrap();
        assert!(next > m, "{next}");
        // Importing the same list again changes nothing.
        let again = s.import_handed_out(&NET, 0, &list).unwrap();
        assert_eq!((again.imported, again.already_known, again.rows_rewritten), (0, 3, 0));
        // An account this store does not have owns none of them.
        let none = s.import_handed_out(&NET, 9, &list[..1]).unwrap();
        assert_eq!(none.not_ours, [orchard_only(j)]);
    }
}
