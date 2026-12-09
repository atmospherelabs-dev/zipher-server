//! A Ledger hardware signer: a client for the official Ledger Zcash app
//! (LedgerHQ/app-zcash), following its `docs/APDU.md` and
//! `docs/PCZT_APDU.md`.
//!
//! - [`transport`]: the APDU transport trait, with a TCP implementation for
//!   Speculos (Ledger's emulator). USB HID for real devices is the next
//!   implementation of the same trait.
//! - [`app`]: app identification, transparent public keys, the account's
//!   viewing key (UFVK / Orchard FVK) and addresses.
//! - [`pczt`]: streams a PCZT to the device, which re-derives and checks every
//!   spend and output, shows the transaction for review, and signs; the
//!   signatures are verified and applied to the PCZT.
//!
//! The device signs only what it can check itself: Sapling is refused, and an
//! output it cannot decrypt (that is not a dummy) makes it refuse the review.

pub mod app;
pub mod pczt;
pub mod transport;

#[cfg(test)]
mod speculos;
#[cfg(test)]
mod tests;

/// Why a Ledger operation failed.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("Ledger transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("the Ledger refused (0x{sw:04X}): {}", status_name(*sw))]
    Status { sw: u16 },
    #[error("unexpected Ledger reply: {0}")]
    Protocol(String),
    #[error("the Ledger Zcash app cannot sign this: {0}")]
    Unsupported(String),
    #[error("the signature from the Ledger does not verify: {0}")]
    BadSignature(String),
}

impl LedgerError {
    /// Whether the user rejected the request on the device.
    pub fn is_denied(&self) -> bool {
        matches!(self, LedgerError::Status { sw: 0x6985 })
    }
}

/// What a status word means, as the app and the SDK define them.
pub fn status_name(sw: u16) -> &'static str {
    match sw {
        0x6985 => "denied on the device",
        0x6986 => "conditions of use not satisfied (change of another account?)",
        0xB007 => "bad state (command out of sequence)",
        0x6A80 => "incorrect data",
        0x6A84 => "not enough memory on the device",
        0x6B00 => "wrong P1/P2",
        0x6F03 => "random number generator failure",
        0x6901 => "command not accepted (another command is in progress)",
        0x5515 => "device locked",
        0x6E03 | 0x6700 => "wrong APDU length",
        0x6D00 => "instruction not supported (is the Zcash app open?)",
        0x6E00 => "class not supported (is the Zcash app open?)",
        0x6511 | 0x6E01 => "the Zcash app is not open",
        _ => "unknown status",
    }
}
