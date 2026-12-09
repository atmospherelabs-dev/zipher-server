//! APDU transport: how command APDUs reach a Ledger device and replies come
//! back. [`Transport`] is the seam; [`TcpTransport`] speaks the framing of
//! Speculos (Ledger's emulator) APDU port. A USB HID transport for real
//! devices can implement the same trait later (behind a Cargo feature, as it
//! needs a HID library).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use super::LedgerError;

/// Largest command data an ISO 7816 short APDU carries.
pub const MAX_DATA: usize = 255;

/// The status word of success.
pub const SW_OK: u16 = 0x9000;

/// A command APDU (short form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apdu {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
}

impl Apdu {
    /// The wire form: header, `Lc`, data. A command without data is sent in
    /// its four-byte form.
    pub fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        if self.data.len() > MAX_DATA {
            return Err(LedgerError::Protocol(format!(
                "APDU data of {} bytes exceeds {MAX_DATA} (INS 0x{:02X})",
                self.data.len(),
                self.ins
            )));
        }
        let mut out = vec![self.cla, self.ins, self.p1, self.p2];
        if !self.data.is_empty() {
            out.push(self.data.len() as u8);
            out.extend_from_slice(&self.data);
        }
        Ok(out)
    }
}

/// A response APDU: data and status word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub data: Vec<u8>,
    pub sw: u16,
}

/// Something that exchanges APDUs with one device. An exchange blocks until
/// the device answers, which for a command that shows a review lasts until the
/// user approves or rejects it on the device.
pub trait Transport {
    fn exchange(&mut self, apdu: &Apdu) -> Result<Reply, LedgerError>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn exchange(&mut self, apdu: &Apdu) -> Result<Reply, LedgerError> {
        (**self).exchange(apdu)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&mut self, apdu: &Apdu) -> Result<Reply, LedgerError> {
        (**self).exchange(apdu)
    }
}

/// Speculos' APDU socket (`--apdu-port`, 9999 by default). Each message is a
/// 4-byte big-endian length then the bytes; a reply's length counts its data
/// without the 2-byte status word that follows it.
pub struct TcpTransport {
    stream: TcpStream,
}

impl TcpTransport {
    /// Connect to `addr` (`host:port`). `reply_timeout` bounds how long one
    /// exchange may wait, so it must leave time for a review on the device.
    pub fn connect(addr: &str, reply_timeout: Duration) -> Result<Self, LedgerError> {
        let sock = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| LedgerError::Protocol(format!("{addr} does not resolve to an address")))?;
        let stream = TcpStream::connect_timeout(&sock, Duration::from_secs(5))?;
        stream.set_read_timeout(Some(reply_timeout))?;
        stream.set_nodelay(true)?;
        Ok(TcpTransport { stream })
    }
}

impl Transport for TcpTransport {
    fn exchange(&mut self, apdu: &Apdu) -> Result<Reply, LedgerError> {
        let bytes = apdu.encode()?;
        let mut msg = (bytes.len() as u32).to_be_bytes().to_vec();
        msg.extend_from_slice(&bytes);
        self.stream.write_all(&msg)?;
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > 64 * 1024 {
            return Err(LedgerError::Protocol(format!("implausible reply length {len}")));
        }
        let mut body = vec![0u8; len + 2];
        self.stream.read_exact(&mut body)?;
        let sw = u16::from_be_bytes([body[len], body[len + 1]]);
        body.truncate(len);
        Ok(Reply { data: body, sw })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_apdus_encode_with_and_without_data() {
        let a = Apdu { cla: 0xE0, ins: 0xC4, p1: 0, p2: 0, data: vec![] };
        assert_eq!(a.encode().unwrap(), vec![0xE0, 0xC4, 0, 0]);
        let a = Apdu { cla: 0xE0, ins: 0x40, p1: 0, p2: 0, data: vec![1, 2, 3] };
        assert_eq!(a.encode().unwrap(), vec![0xE0, 0x40, 0, 0, 3, 1, 2, 3]);
        let a = Apdu { cla: 0xE0, ins: 0x40, p1: 0, p2: 0, data: vec![0; 256] };
        assert!(a.encode().is_err());
    }

    #[test]
    fn tcp_framing_matches_speculos() {
        // A one-shot fake Speculos: checks the framed command, answers data
        // `ab cd` with status 9000.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 10];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(buf, [0, 0, 0, 6, 0xE0, 0x01, 0x02, 0x03, 0x01, 0xAA]);
            s.write_all(&[0, 0, 0, 2, 0xab, 0xcd, 0x90, 0x00]).unwrap();
        });
        let mut t = TcpTransport::connect(&addr, Duration::from_secs(5)).unwrap();
        let r = t.exchange(&Apdu { cla: 0xE0, ins: 0x01, p1: 0x02, p2: 0x03, data: vec![0xAA] }).unwrap();
        assert_eq!(r, Reply { data: vec![0xab, 0xcd], sw: SW_OK });
        server.join().unwrap();
    }
}
