//! The HTTP listeners (RPC and health): a bounded number of connections, and
//! a deadline for a peer to send a request's headers.
//!
//! `axum::serve` has neither. Every socket a peer opens and leaves silent then
//! holds a file descriptor for as long as the peer likes, before any
//! authentication, and at the descriptor limit the daemon can open neither its
//! databases nor a connection to the node.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Connections open at once; further peers wait in the accept queue.
    pub max_connections: usize,
    /// Time a peer has to send a request's headers, also on a kept-alive
    /// connection between two requests. A request being answered (a
    /// `waitfor*` call, a long send) is not timed.
    pub header_read: Duration,
    /// Time open connections get to finish after shutdown is requested.
    pub drain: Duration,
}

impl Limits {
    pub const RPC: Limits =
        Limits { max_connections: 512, header_read: Duration::from_secs(30), drain: Duration::from_secs(20) };
    pub const HEALTH: Limits =
        Limits { max_connections: 64, header_read: Duration::from_secs(10), drain: Duration::from_secs(2) };
}

/// Serve `router` on `listener` until `shutdown` resolves, then let open
/// connections finish for at most `limits.drain`.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let mut builder = Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new()).header_read_timeout(limits.header_read);
    builder.http2().timer(TokioTimer::new()).keep_alive_interval(Some(limits.header_read));
    let builder = Arc::new(builder);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        // A slot first: at the limit nothing more is accepted, so descriptors stay bounded.
        let slot = tokio::select! {
            s = Arc::clone(&slots).acquire_owned() => s.expect("the semaphore is never closed"),
            _ = &mut shutdown => break,
        };
        let stream = tokio::select! {
            a = listener.accept() => match a {
                Ok((stream, _)) => stream,
                Err(e) => {
                    // Out of descriptors or a peer gone before accept: not fatal.
                    tracing::warn!("accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let _ = stream.set_nodelay(true);
        let service = TowerToHyperService::new(router.clone());
        let builder = Arc::clone(&builder);
        let header_read = limits.header_read;
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let _slot = slot;
            // The protocol is chosen from the first bytes, which hyper does not
            // time: a peer that sends nothing is dropped here.
            let mut first = [0u8; 1];
            match tokio::time::timeout(header_read, stream.peek(&mut first)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => return,
            }
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
            let _ = watcher.watch(conn.into_owned()).await;
        });
    }
    drop(listener);
    let _ = tokio::time::timeout(limits.drain, graceful.shutdown()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn start(limits: Limits) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" })).route(
            "/slow",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_millis(900)).await;
                "slow"
            }),
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            serve(listener, app, limits, async {
                let _ = rx.await;
            })
            .await
            .unwrap()
        });
        (addr, tx)
    }

    async fn get(addr: std::net::SocketAddr, path: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    /// True when the server closes the connection within `within`.
    async fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
        let mut buf = [0u8; 256];
        tokio::time::timeout(within, async {
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    }

    fn quick() -> Limits {
        Limits { max_connections: 4, header_read: Duration::from_millis(300), drain: Duration::from_secs(2) }
    }

    #[tokio::test]
    async fn silent_and_half_sent_connections_are_closed() {
        let (addr, _stop) = start(quick()).await;
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nx-a: b\r\n").await.unwrap();
        assert!(closed_within(&mut silent, Duration::from_secs(3)).await, "silent connection kept open");
        assert!(closed_within(&mut partial, Duration::from_secs(3)).await, "half-sent headers kept open");
        assert!(get(addr, "/").await.ends_with("ok"));
    }

    #[tokio::test]
    async fn an_idle_kept_alive_connection_is_closed_but_a_running_request_is_not() {
        let (addr, _stop) = start(quick()).await;
        // Longer than header_read: the answer still arrives.
        assert!(get(addr, "/slow").await.ends_with("slow"));
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        assert!(closed_within(&mut s, Duration::from_secs(3)).await, "idle kept-alive connection kept open");
    }

    #[tokio::test]
    async fn connections_past_the_limit_wait_and_are_served_when_a_slot_frees() {
        let (addr, _stop) = start(quick()).await;
        let mut hogs = Vec::new();
        for _ in 0..20 {
            hogs.push(TcpStream::connect(addr).await.unwrap());
        }
        // Every slot is taken by a silent peer; they time out and the request gets through.
        let reply = tokio::time::timeout(Duration::from_secs(5), get(addr, "/")).await.expect("starved");
        assert!(reply.ends_with("ok"));
    }

    #[tokio::test]
    async fn shutdown_does_not_wait_for_idle_peers() {
        let (addr, stop) = start(Limits { header_read: Duration::from_secs(60), ..quick() }).await;
        let _idle = TcpStream::connect(addr).await.unwrap();
        let mut busy = TcpStream::connect(addr).await.unwrap();
        busy.write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        // The running request is answered, then the listener is gone.
        let mut out = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), busy.read(&mut out)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&out[..n]).contains("slow"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
