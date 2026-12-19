//! Outbound connections through a SOCKS5 proxy (Tor), like zcashd's `-proxy`.
//!
//! With `proxy = "127.0.0.1:9050"` in zipherd.toml every outbound connection
//! to another host goes through the proxy: lightwalletd gRPC, a remote node's
//! JSON-RPC, webhooks and `fetch-params`. Host names are resolved by the proxy
//! (SOCKS5 with remote DNS, `socks5h`), so `.onion` addresses work and no DNS
//! query leaves the machine. There is no direct fallback: if the proxy is down,
//! those connections fail. Loopback destinations (a local node, a local
//! webhook receiver) are connected directly; they never leave the machine.

use std::net::IpAddr;

use anyhow::{Context, Result, bail};

/// Normalize a configured proxy to `host:port`. Accepts `host:port`,
/// `socks5://host:port` and `socks5h://host:port` (both resolve remotely).
pub fn parse(value: &str) -> Result<String> {
    let v = value.trim();
    let hostport = v.strip_prefix("socks5h://").or_else(|| v.strip_prefix("socks5://")).unwrap_or(v);
    if hostport.contains("://") {
        bail!("proxy must be a SOCKS5 proxy (host:port or socks5h://host:port), got {value:?}");
    }
    let (host, port) = hostport.rsplit_once(':').with_context(|| format!("proxy {value:?} needs a port"))?;
    let port: u16 = port.parse().with_context(|| format!("invalid proxy port in {value:?}"))?;
    if host.is_empty() || port == 0 || host.contains('/') || host.contains('@') {
        bail!("invalid proxy {value:?}");
    }
    Ok(format!("{host}:{port}"))
}

/// Whether `host` (from a URL) is this machine.
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// A reqwest client builder that routes through `proxy` (except loopback).
pub fn http_builder(proxy: Option<&str>) -> Result<reqwest::ClientBuilder> {
    let builder = reqwest::Client::builder();
    let Some(p) = proxy else { return Ok(builder) };
    let target = format!("socks5h://{p}");
    let proxy =
        reqwest::Proxy::custom(
            move |url| {
                if url.host_str().is_some_and(is_loopback) { None } else { Some(target.clone()) }
            },
        );
    Ok(builder.proxy(proxy))
}

/// Open a TCP stream to `host:port` through the SOCKS5 proxy, letting the
/// proxy resolve the name.
pub async fn socks_connect(proxy: &str, host: &str, port: u16) -> Result<tokio::net::TcpStream> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let stream = tokio_socks::tcp::Socks5Stream::connect(proxy, (host, port))
        .await
        .with_context(|| format!("SOCKS5 proxy {proxy} could not connect to {host}:{port}"))?;
    Ok(stream.into_inner())
}

type ProxiedIo = hyper_util::rt::TokioIo<tokio::net::TcpStream>;
type ConnectFuture = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<ProxiedIo>> + Send>>;

/// A connector for tonic that dials through the proxy. TLS (for `https://`)
/// is layered on top by tonic, end to end with the server.
pub fn grpc_connector(
    proxy: String,
) -> impl tower::Service<http::Uri, Response = ProxiedIo, Error = std::io::Error, Future = ConnectFuture> + Clone {
    tower::service_fn(move |uri: http::Uri| {
        let proxy = proxy.clone();
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| std::io::Error::other("URL has no host"))?.to_string();
            let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
            socks_connect(&proxy, &host, port)
                .await
                .map(hyper_util::rt::TokioIo::new)
                .map_err(|e| std::io::Error::other(format!("{e:#}")))
        }) as ConnectFuture
    })
}

/// An HTTP connector that dials through the proxy, with loopback
/// destinations connected directly (as `http_builder` does). For clients
/// that take a connector, such as the voting library's transport; TLS is
/// layered on top, end to end with the server.
pub fn http_connector(
    proxy: String,
    timeout: std::time::Duration,
) -> impl tower::Service<http::Uri, Response = ProxiedIo, Error = std::io::Error, Future = ConnectFuture> + Clone {
    tower::service_fn(move |uri: http::Uri| {
        let proxy = proxy.clone();
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| std::io::Error::other("URL has no host"))?.to_string();
            let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
            let connect = async {
                if is_loopback(&host) {
                    let h = host.trim_start_matches('[').trim_end_matches(']');
                    tokio::net::TcpStream::connect((h, port))
                        .await
                        .map_err(|e| std::io::Error::other(format!("{host}:{port}: {e}")))
                } else {
                    socks_connect(&proxy, &host, port).await.map_err(|e| std::io::Error::other(format!("{e:#}")))
                }
            };
            tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| std::io::Error::other(format!("connecting to {host}:{port} timed out")))?
                .map(hyper_util::rt::TokioIo::new)
        }) as ConnectFuture
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// A minimal SOCKS5 server (no auth, CONNECT) that records every requested
    /// target and connects all of them to `upstream`.
    pub async fn socks_server(upstream: std::net::SocketAddr) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = listener.accept().await else { return };
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut b = [0u8; 2];
                    c.read_exact(&mut b).await?;
                    let mut methods = vec![0u8; b[1] as usize];
                    c.read_exact(&mut methods).await?;
                    c.write_all(&[5, 0]).await?;
                    let mut h = [0u8; 4];
                    c.read_exact(&mut h).await?;
                    let host = match h[3] {
                        1 => {
                            let mut a = [0u8; 4];
                            c.read_exact(&mut a).await?;
                            std::net::Ipv4Addr::from(a).to_string()
                        }
                        3 => {
                            let n = c.read_u8().await? as usize;
                            let mut name = vec![0u8; n];
                            c.read_exact(&mut name).await?;
                            String::from_utf8_lossy(&name).into_owned()
                        }
                        _ => {
                            let mut a = [0u8; 16];
                            c.read_exact(&mut a).await?;
                            std::net::Ipv6Addr::from(a).to_string()
                        }
                    };
                    let port = c.read_u16().await?;
                    log.lock().unwrap().push(format!("{host}:{port}"));
                    let mut up = TcpStream::connect(upstream).await?;
                    c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
                    tokio::io::copy_bidirectional(&mut c, &mut up).await?;
                    Ok::<_, std::io::Error>(())
                });
            }
        });
        (addr, seen)
    }

    /// An HTTP server answering every request with `200 ok`.
    pub async fn http_server() -> (std::net::SocketAddr, Arc<Mutex<usize>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(0));
        let count = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = listener.accept().await else { return };
                *count.lock().unwrap() += 1;
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = c.read(&mut buf).await;
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                });
            }
        });
        (addr, hits)
    }

    #[test]
    fn parses_proxy_forms() {
        assert_eq!(parse("127.0.0.1:9050").unwrap(), "127.0.0.1:9050");
        assert_eq!(parse("socks5h://tor:9050").unwrap(), "tor:9050");
        assert_eq!(parse("socks5://[::1]:9050").unwrap(), "[::1]:9050");
        for bad in ["127.0.0.1", "http://p:8080", "p:0", "p:x", "user@p:9050", ":9050"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(is_loopback("localhost") && is_loopback("127.0.0.1") && is_loopback("[::1]"));
        assert!(!is_loopback("example.onion") && !is_loopback("10.0.0.1"));
    }

    #[tokio::test]
    async fn http_goes_through_the_proxy_with_remote_dns() {
        let (upstream, hits) = http_server().await;
        let (proxy, seen) = socks_server(upstream).await;
        let client = http_builder(Some(&proxy)).unwrap().build().unwrap();
        // This name does not resolve locally; only the proxy sees it.
        let r = client.get("http://wallet-hook.example.onion/x").send().await.unwrap();
        assert_eq!(r.text().await.unwrap(), "ok");
        assert_eq!(seen.lock().unwrap().as_slice(), ["wallet-hook.example.onion:80"]);
        // Loopback stays direct.
        let r = client.get(format!("http://{upstream}/")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(*hits.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn lightwalletd_grpc_goes_through_the_proxy() {
        // The upstream is not a gRPC server, so the connection fails after the
        // proxy has carried it: what matters is that it went through the proxy
        // with the name unresolved.
        let (upstream, _) = http_server().await;
        let (proxy, seen) = socks_server(upstream).await;
        let _ = crate::node::connect("http://lwd.example.onion:9067", Some(&proxy)).await;
        assert_eq!(seen.lock().unwrap().as_slice(), ["lwd.example.onion:9067"]);
        // With no proxy that name does not even resolve.
        assert!(crate::node::connect("http://lwd.example.onion:9067", None).await.is_err());
    }

    #[tokio::test]
    async fn the_connector_goes_through_the_proxy_with_remote_dns() {
        use tower::ServiceExt as _;
        let (upstream, hits) = http_server().await;
        let (proxy, seen) = socks_server(upstream).await;
        let connector = http_connector(proxy.clone(), std::time::Duration::from_secs(5));
        // This name does not resolve locally; only the proxy sees it.
        let uri: http::Uri = "https://vote.example.onion/".parse().unwrap();
        connector.clone().oneshot(uri).await.unwrap();
        assert_eq!(seen.lock().unwrap().as_slice(), ["vote.example.onion:443"]);
        // Loopback stays direct.
        let uri: http::Uri = format!("http://{upstream}/").parse().unwrap();
        connector.clone().oneshot(uri).await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(*hits.lock().unwrap(), 2);
        // A down proxy fails closed, without a direct fallback.
        let dead = http_connector("127.0.0.1:1".into(), std::time::Duration::from_secs(5));
        assert!(dead.oneshot("https://vote.example.onion/".parse().unwrap()).await.is_err());
    }

    #[tokio::test]
    async fn a_down_proxy_fails_closed() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string();
        let client = http_builder(Some(&dead)).unwrap().build().unwrap();
        assert!(client.get("http://example.com/").send().await.is_err());
    }
}
