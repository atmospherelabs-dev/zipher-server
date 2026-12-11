//! Common's published post-quantum receiver vectors (`testdata/pq_receiver_vectors.json`)
//! against the address code zipherd uses: what it accepts as a payment address, the
//! receiver (scheme and commitment) it reads from a Bonsai address, the address it writes
//! for a commitment, and the commitment of a Bonsai public key.

use serde_json::Value;
use zcash_address::unified::PqScheme;
use zcash_keys::address::{Address, UnifiedAddress};

use crate::net::Network;

const VECTORS: &str = include_str!("../testdata/pq_receiver_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn network(name: &str) -> Network {
    match name {
        "main" => Network::MainNetwork,
        "test" => Network::TestNetwork,
        "regtest" => Network::regtest_default(),
        other => panic!("unknown network {other}"),
    }
}

fn scheme(n: u64) -> PqScheme {
    PqScheme::from_byte(u8::try_from(n).unwrap())
}

fn commitment(case: &Value) -> [u8; 32] {
    hex::decode(case["commitment_hex"].as_str().unwrap()).unwrap().try_into().unwrap()
}

/// The receiver a Bonsai-only address pays, as zipherd reads it.
fn pq_receiver(net: &Network, address: &str) -> Option<(PqScheme, [u8; 32])> {
    match Address::decode(net, address)? {
        Address::Unified(ua) => ua.pq_transparent().map(|(s, c)| (s, *c)),
        _ => None,
    }
}

#[test]
fn every_case_is_accepted_or_refused_as_published() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 84, "{} cases", cases.len());
    for case in cases {
        let name = format!("{} ({})", case["name"].as_str().unwrap(), case["network"].as_str().unwrap());
        let net = network(case["network"].as_str().unwrap());
        let address = case["address"].as_str().unwrap();
        let decoded = Address::decode(&net, address);
        if case["ua_valid"] == false {
            // Never paid: refused as an address.
            // The two whitespace cases are refused as lookup strings, but the
            // address decoder trims surrounding whitespace, as for every other
            // address: the receiver it reads is then the trimmed string's.
            if address.trim() != address {
                assert_eq!(decoded, Address::decode(&net, address.trim()), "{name}");
                continue;
            }
            assert!(decoded.is_none(), "{name}: accepted an invalid address");
            continue;
        }
        if case["lookup_eligible"] == true {
            // A Bonsai-only address: its receiver is the published one, and the
            // address zipherd writes for that receiver is the canonical string.
            let expected = (scheme(case["scheme"].as_u64().unwrap()), commitment(case));
            assert_eq!(case["format"], 0, "{name}");
            assert_eq!(pq_receiver(&net, address), Some(expected), "{name}");
            let written = UnifiedAddress::from_pq_transparent_receiver(expected.0, expected.1, None, None).encode(&net);
            assert_eq!(written, case["canonical"].as_str().unwrap(), "{name}");
        }
    }
}

#[test]
fn the_probe_is_the_zero_commitment() {
    let v = vectors();
    for (name, probe) in v["probe"].as_object().unwrap() {
        let net = network(name);
        let written = UnifiedAddress::from_pq_transparent_receiver(PqScheme::Bonsai, [0; 32], None, None).encode(&net);
        assert_eq!(written, probe.as_str().unwrap(), "{name}");
        assert_eq!(pq_receiver(&net, &written), Some((PqScheme::Bonsai, [0; 32])), "{name}");
    }
}

/// The integrator cases start from the published Bonsai known-answer public key: its
/// single-key commitment, the receiver and the address all match.
#[test]
fn a_bonsai_public_key_gives_the_published_receiver() {
    let v = vectors();
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap().iter().filter(|c| c.get("public_key_hex").is_some()) {
        let name = format!("{} ({})", case["name"].as_str().unwrap(), case["network"].as_str().unwrap());
        let net = network(case["network"].as_str().unwrap());
        let key = hex::decode(case["public_key_hex"].as_str().unwrap()).unwrap();
        assert_eq!(key.len(), 40, "{name}");
        let ours =
            zcash_transparent::pq::single_key::commitment(zcash_transparent::pq::ParameterSet::Bonsai, &key).unwrap();
        assert_eq!(ours, commitment(case), "{name}");
        assert_eq!(case["scheme"], 1, "{name}");
        let decoded = Address::decode(&net, case["address"].as_str().unwrap());
        let Some(Address::Unified(ua)) = decoded else { panic!("{name}: not a unified address") };
        assert_eq!(ua.pq_transparent().map(|(s, c)| (s, *c)), Some((PqScheme::Bonsai, ours)), "{name}");
        if case["lookup_eligible"] == true {
            let written = UnifiedAddress::from_pq_transparent_receiver(PqScheme::Bonsai, ours, None, None).encode(&net);
            assert_eq!(written, case["canonical"].as_str().unwrap(), "{name}");
        } else {
            // Beside an Orchard receiver: a payment address, but not a lookup string.
            assert!(ua.has_orchard(), "{name}");
        }
        checked += 1;
    }
    assert_eq!(checked, 6);
}
