//! The Ledger Zcash app's commands other than PCZT signing (`docs/APDU.md`).

use super::LedgerError;
use super::transport::{Apdu, SW_OK, Transport};

/// The app's instruction class.
pub const CLA: u8 = 0xE0;
/// The OS (BOLOS) class, for the commands every app answers.
pub const CLA_BOLOS: u8 = 0xB0;

pub const HARDENED: u32 = 0x8000_0000;

pub mod ins {
    pub const GET_APP_AND_VERSION: u8 = 0x01; // CLA_BOLOS
    pub const GET_WALLET_PUBLIC_KEY: u8 = 0x40;
    pub const GET_VK: u8 = 0x50;
    pub const GET_SHIELD_ADDR: u8 = 0x51;
    pub const PCZT_HEADER: u8 = 0x52;
    pub const PCZT_TRANSPARENT_INPUT: u8 = 0x53;
    pub const PCZT_TRANSPARENT_OUTPUT: u8 = 0x54;
    pub const PCZT_SIGN_TRANSPARENT: u8 = 0x55;
    pub const PCZT_ORCHARD_ACTION: u8 = 0x56;
    pub const PCZT_SIGN_ORCHARD: u8 = 0x57;
    pub const PCZT_IRONWOOD_ACTION: u8 = 0x58;
    pub const PCZT_SIGN_IRONWOOD: u8 = 0x59;
    pub const GET_VERSION: u8 = 0xC4;
}

/// Name and version of the running app, as the OS reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
}

/// The app's own configuration (`INS_GET_FIRMWARE_VERSION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppConfig {
    pub version: (u8, u8, u8),
    pub sdk: (u8, u8),
    pub api_level: u8,
}

/// A transparent public key with its address and chain code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparentKey {
    /// Uncompressed SEC1 (65 bytes).
    pub pubkey: Vec<u8>,
    /// The t-address the app shows for it.
    pub address: String,
    pub chain_code: [u8; 32],
}

impl TransparentKey {
    /// The compressed SEC1 form (33 bytes).
    pub fn compressed(&self) -> Result<[u8; 33], LedgerError> {
        if self.pubkey.len() != 65 || self.pubkey[0] != 0x04 {
            return Err(LedgerError::Protocol("public key is not uncompressed SEC1".into()));
        }
        let mut out = [0u8; 33];
        out[0] = if self.pubkey[64] & 1 == 0 { 0x02 } else { 0x03 };
        out[1..].copy_from_slice(&self.pubkey[1..33]);
        Ok(out)
    }
}

/// `path_len u8` then each component as big-endian `u32`.
pub fn encode_path(path: &[u32]) -> Result<Vec<u8>, LedgerError> {
    if path.len() > 10 {
        return Err(LedgerError::Protocol(format!("derivation path of {} components", path.len())));
    }
    let mut out = vec![path.len() as u8];
    for c in path {
        out.extend_from_slice(&c.to_be_bytes());
    }
    Ok(out)
}

/// A client for the Zcash app on one device.
pub struct LedgerZcash<T> {
    transport: T,
    coin_type: u32,
}

impl<T: Transport> LedgerZcash<T> {
    /// `coin_type` is the network's SLIP 44 coin type (133 mainnet, 1 testnet):
    /// a mainnet build of the app accepts only 133, its testnet build only 1.
    pub fn new(transport: T, coin_type: u32) -> Self {
        LedgerZcash { transport, coin_type }
    }

    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    /// Send one command; a status other than success is an error.
    pub fn call(&mut self, cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>, LedgerError> {
        let reply = self.transport.exchange(&Apdu { cla, ins, p1, p2, data: data.to_vec() })?;
        if reply.sw != SW_OK {
            return Err(LedgerError::Status { sw: reply.sw });
        }
        Ok(reply.data)
    }

    /// `m/32'/coin'/account'`, the ZIP 32 account path.
    pub fn zip32_account_path(&self, account: u32) -> Vec<u32> {
        vec![32 | HARDENED, self.coin_type | HARDENED, account | HARDENED]
    }

    /// `m/44'/coin'/account'`, the BIP 44 account path.
    pub fn bip44_account_path(&self, account: u32) -> Vec<u32> {
        vec![44 | HARDENED, self.coin_type | HARDENED, account | HARDENED]
    }

    /// Which app is open, and its version (answered by the OS).
    pub fn app_info(&mut self) -> Result<AppInfo, LedgerError> {
        let r = self.call(CLA_BOLOS, ins::GET_APP_AND_VERSION, 0, 0, &[])?;
        let mut rd = Rd(&r);
        if rd.u8()? != 1 {
            return Err(LedgerError::Protocol("unknown app-and-version format".into()));
        }
        let n = rd.u8()? as usize;
        let name = String::from_utf8_lossy(rd.take(n)?).into_owned();
        let n = rd.u8()? as usize;
        let version = String::from_utf8_lossy(rd.take(n)?).into_owned();
        Ok(AppInfo { name, version })
    }

    /// The Zcash app's version, SDK version and API level.
    pub fn app_config(&mut self) -> Result<AppConfig, LedgerError> {
        let r = self.call(CLA, ins::GET_VERSION, 0, 0, &[])?;
        if r.len() != 8 {
            return Err(LedgerError::Protocol(format!("app configuration of {} bytes, not 8", r.len())));
        }
        Ok(AppConfig { version: (r[2], r[3], r[4]), sdk: (r[5], r[6]), api_level: r[7] })
    }

    /// The transparent key at `path` (under `m/44'/coin'`). With `display`
    /// the device shows its address and waits for the user to approve it.
    pub fn transparent_key(&mut self, path: &[u32], display: bool) -> Result<TransparentKey, LedgerError> {
        let r = self.call(CLA, ins::GET_WALLET_PUBLIC_KEY, display as u8, 0, &encode_path(path)?)?;
        let mut rd = Rd(&r);
        let n = rd.u8()? as usize;
        let pubkey = rd.take(n)?.to_vec();
        let n = rd.u8()? as usize;
        let address = String::from_utf8(rd.take(n)?.to_vec())
            .map_err(|_| LedgerError::Protocol("address is not ASCII".into()))?;
        let chain_code = rd.array::<32>()?;
        rd.end()?;
        Ok(TransparentKey { pubkey, address, chain_code })
    }

    /// The raw Orchard receiver of `account`'s default address (index 0),
    /// without anything shown on the device.
    pub fn orchard_address(&mut self, account: u32) -> Result<[u8; 43], LedgerError> {
        let path = encode_path(&self.zip32_account_path(account))?;
        let r = self.call(CLA, ins::GET_SHIELD_ADDR, 0, 1, &path)?;
        r.try_into().map_err(|r: Vec<u8>| LedgerError::Protocol(format!("Orchard address of {} bytes", r.len())))
    }

    /// `account`'s Orchard-only unified address; with `display` the device
    /// shows it (with the transparent address of `m/44'/coin'/account'/0/0`)
    /// for the user to approve.
    pub fn unified_address(&mut self, account: u32, display: bool) -> Result<String, LedgerError> {
        let mut data = encode_path(&self.zip32_account_path(account))?;
        let mut t = self.bip44_account_path(account);
        t.extend([0, 0]);
        data.extend(encode_path(&t)?);
        let r = self.call(CLA, ins::GET_SHIELD_ADDR, display as u8, 0, &data)?;
        string_response(&r)
    }

    /// `account`'s unified full viewing key (Orchard and transparent). The
    /// device shows it and asks the user to share it.
    pub fn ufvk(&mut self, account: u32) -> Result<String, LedgerError> {
        let mut data = encode_path(&self.zip32_account_path(account))?;
        data.extend(encode_path(&self.bip44_account_path(account))?);
        let first = self.call(CLA, ins::GET_VK, 0x00, 0x00, &data)?;
        if first.len() < 2 {
            return Err(LedgerError::Protocol("viewing-key reply too short".into()));
        }
        let total = 2 + u16::from_be_bytes([first[0], first[1]]) as usize;
        let mut all = first;
        while all.len() < total {
            let more = self.call(CLA, ins::GET_VK, 0x80, 0x00, &[])?;
            if more.is_empty() || all.len() + more.len() > total {
                return Err(LedgerError::Protocol("viewing-key continuation does not add up".into()));
            }
            all.extend(more);
        }
        string_response(&all)
    }

    /// `account`'s Orchard full viewing key (96 bytes), after the user
    /// approves sharing it on the device.
    pub fn orchard_fvk(&mut self, account: u32) -> Result<[u8; 96], LedgerError> {
        let path = encode_path(&self.zip32_account_path(account))?;
        let r = self.call(CLA, ins::GET_VK, 0x00, 0x01, &path)?;
        r.try_into().map_err(|r: Vec<u8>| LedgerError::Protocol(format!("Orchard FVK of {} bytes", r.len())))
    }
}

/// `len u16` big-endian then UTF-8.
fn string_response(r: &[u8]) -> Result<String, LedgerError> {
    let mut rd = Rd(r);
    let n = rd.u16_be()? as usize;
    let s = String::from_utf8(rd.take(n)?.to_vec()).map_err(|_| LedgerError::Protocol("string is not UTF-8".into()))?;
    rd.end()?;
    Ok(s)
}

/// A cursor over a reply.
pub(super) struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if self.0.len() < n {
            return Err(LedgerError::Protocol("reply too short".into()));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn u8(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16_be(&mut self) -> Result<u16, LedgerError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], LedgerError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    pub fn end(&self) -> Result<(), LedgerError> {
        if self.0.is_empty() { Ok(()) } else { Err(LedgerError::Protocol("trailing bytes in reply".into())) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::transport::Reply;

    /// Answers each command from a script and records what was sent.
    pub struct Scripted {
        pub sent: Vec<Apdu>,
        pub replies: std::collections::VecDeque<Reply>,
    }

    impl Transport for Scripted {
        fn exchange(&mut self, apdu: &Apdu) -> Result<Reply, LedgerError> {
            self.sent.push(apdu.clone());
            Ok(self.replies.pop_front().expect("a scripted reply"))
        }
    }

    fn ok(data: &[u8]) -> Reply {
        Reply { data: data.to_vec(), sw: SW_OK }
    }

    #[test]
    fn paths_encode_big_endian_with_a_length() {
        assert_eq!(
            encode_path(&[44 | HARDENED, 133 | HARDENED, 0]).unwrap(),
            vec![3, 0x80, 0, 0, 44, 0x80, 0, 0, 133, 0, 0, 0, 0]
        );
    }

    #[test]
    fn a_ufvk_is_collected_across_continuations() {
        let s = "uview1".to_string() + &"q".repeat(300);
        let mut whole = (s.len() as u16).to_be_bytes().to_vec();
        whole.extend(s.as_bytes());
        let (a, b) = whole.split_at(255);
        let t = Scripted { sent: vec![], replies: [ok(a), ok(b)].into() };
        let mut l = LedgerZcash::new(t, 133);
        assert_eq!(l.ufvk(0).unwrap(), s);
        let sent = &l.transport.sent;
        assert_eq!((sent[0].ins, sent[0].p1, sent[0].p2), (ins::GET_VK, 0x00, 0x00));
        assert_eq!(
            sent[0].data,
            [
                encode_path(&[0x8000_0020, 0x8000_0085, HARDENED]).unwrap(),
                encode_path(&[0x8000_002C, 0x8000_0085, HARDENED]).unwrap()
            ]
            .concat()
        );
        assert_eq!((sent[1].ins, sent[1].p1, sent[1].data.len()), (ins::GET_VK, 0x80, 0));
    }

    #[test]
    fn a_refusal_is_reported_with_its_status() {
        let t = Scripted { sent: vec![], replies: [Reply { data: vec![], sw: 0x6985 }].into() };
        let e = LedgerZcash::new(t, 133).orchard_fvk(0).unwrap_err();
        assert!(e.is_denied(), "{e}");
    }
}
