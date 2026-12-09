//! Test support: a Speculos emulator reached over TCP, with its REST API used
//! to read the screen and press buttons, so a review can be approved while an
//! APDU waits for it.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::transport::TcpTransport;

/// Speculos' default seed (`speculos/main.py`), a public test mnemonic.
pub const SPECULOS_DEFAULT_MNEMONIC: &str = "glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle enact monster seven myth punch hobby comfort wild raise skin";

/// Texts of the screen that approves (on Nano devices, both buttons).
const APPROVE: &[&str] =
    &["Approve", "Accept", "Sign transaction", "Continue", "Confirm", "Allow", "Accept risk and sign transaction"];

pub struct Speculos {
    pub apdu: String,
    pub api: String,
}

impl Speculos {
    /// The emulator named by `<prefix>_APDU` and `<prefix>_API` (`host:port`),
    /// or `None` (the test is skipped) when they are not set.
    pub fn from_env(prefix: &str) -> Option<Self> {
        let apdu = std::env::var(format!("{prefix}_APDU")).ok()?;
        let api = std::env::var(format!("{prefix}_API")).ok()?;
        Some(Speculos { apdu, api })
    }

    pub fn transport(&self) -> TcpTransport {
        TcpTransport::connect(&self.apdu, Duration::from_secs(300)).expect("Speculos APDU port")
    }

    fn http(&self, method: &str, path: &str, body: &str) -> std::io::Result<String> {
        let mut s = TcpStream::connect(&self.api)?;
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            self.api,
            body.len()
        )?;
        let mut out = String::new();
        s.read_to_string(&mut out)?;
        Ok(out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default())
    }

    /// The text lines on the screen now.
    pub fn screen(&self) -> Vec<String> {
        let Ok(body) = self.http("GET", "/events?currentscreenonly=true", "") else { return vec![] };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else { return vec![] };
        v["events"]
            .as_array()
            .map(|a| a.iter().filter_map(|e| e["text"].as_str().map(|t| t.trim().to_string())).collect())
            .unwrap_or_default()
    }

    /// Press and release `button` (`left`, `right` or `both`).
    pub fn press(&self, button: &str) {
        let _ = self.http("POST", &format!("/button/{button}"), r#"{"action":"press-and-release"}"#);
    }

    /// Run `f` (which blocks on a review) while the screens are walked and
    /// approved, as a user reading the whole review would.
    pub fn approving<R>(&self, f: impl FnOnce() -> R) -> R {
        let done = Arc::new(AtomicBool::new(false));
        let me = Speculos { apdu: self.apdu.clone(), api: self.api.clone() };
        let flag = done.clone();
        let walker = std::thread::spawn(move || me.walk(&flag));
        let r = f();
        done.store(true, Ordering::SeqCst);
        let seen = walker.join().expect("screen walker");
        eprintln!("screens: {seen:?}");
        self.dismiss_status();
        r
    }

    /// Wait for the status screen that follows a review ("Address verified",
    /// "Transaction signed") to give way to the home screen, dismissing it if
    /// it stays: while it is up the app answers other commands with 0x6901.
    fn dismiss_status(&self) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            let texts = self.screen();
            if is_home(&texts) {
                return;
            }
            if start.elapsed() > Duration::from_secs(3) && !texts.is_empty() {
                self.press("both");
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        eprintln!("the device did not return to its home screen: {:?}", self.screen());
    }

    fn walk(&self, done: &AtomicBool) -> Vec<String> {
        let mut seen: Vec<String> = vec![];
        let start = Instant::now();
        let mut last: Vec<String> = vec![];
        while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(240) {
            let texts = self.screen();
            if texts.is_empty() || is_home(&texts) {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            if texts != last {
                seen.push(texts.join(" | "));
                last = texts.clone();
            }
            if texts.iter().any(|t| APPROVE.contains(&t.as_str())) {
                self.press("both");
                seen.push("<both>".into());
                std::thread::sleep(Duration::from_millis(800));
            } else {
                self.press("right");
                std::thread::sleep(Duration::from_millis(150));
            }
        }
        seen
    }
}

/// The app's idle screen (nothing to review).
fn is_home(texts: &[String]) -> bool {
    texts.iter().any(|t| {
        t.contains("is ready")
            || t.contains("have no value")
            || t.starts_with("Testnet only")
            || t == "Zcash"
            || t == "Zcash Test"
    })
}
