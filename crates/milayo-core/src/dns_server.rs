use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use vela_dns::{SmartDnsConfig, SmartDnsResolver};

const MAX_INFLIGHT_DNS_QUERIES: usize = 256;
const MAX_TCP_DNS_CLIENTS: usize = 32;
const TCP_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// DNS requests are answered only from loopback or private/link-local networks, which prevents
/// the local Smart-DNS listener from being abused as an internet-facing open resolver.
pub fn is_allowed_dns_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_allowed_dns_peer(IpAddr::V4(v4)))
        }
    }
}

#[derive(Debug, Default)]
pub struct LocalDnsMetrics {
    pub queries_total: AtomicU64,
    pub replies_ok: AtomicU64,
    pub replies_failed: AtomicU64,
}

impl LocalDnsMetrics {
    pub fn snapshot_json(&self, bind_addr: SocketAddr, running: bool) -> String {
        format!(
            "{{\"running\":{},\"listen\":\"{}\",\"queriesTotal\":{},\"repliesOk\":{},\"repliesFailed\":{}}}",
            running,
            bind_addr,
            self.queries_total.load(Ordering::Relaxed),
            self.replies_ok.load(Ordering::Relaxed),
            self.replies_failed.load(Ordering::Relaxed),
        )
    }
}

pub struct SmartDnsServer {
    bind_addr: SocketAddr,
    resolver: Arc<SmartDnsResolver>,
    metrics: Arc<LocalDnsMetrics>,
    running: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    tcp_task: Mutex<Option<JoinHandle<()>>>,
}

impl SmartDnsServer {
    pub async fn start(bind_addr: SocketAddr, config: SmartDnsConfig) -> io::Result<Self> {
        let resolver = Arc::new(SmartDnsResolver::new(config));
        Self::start_with_resolver(bind_addr, resolver).await
    }

    pub async fn start_with_resolver(
        bind_addr: SocketAddr,
        resolver: Arc<SmartDnsResolver>,
    ) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let actual_addr = socket.local_addr()?;
        let metrics = Arc::new(LocalDnsMetrics::default());
        let running = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let resolver_loop = Arc::clone(&resolver);
        let metrics_loop = Arc::clone(&metrics);
        let running_loop = Arc::clone(&running);
        let socket_loop = Arc::clone(&socket);

        info!(%actual_addr, "Smart-DNS UDP listener started");

        let task = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES));
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv = socket_loop.recv_from(&mut buf) => {
                        match recv {
                            Ok((n, peer)) if n >= 12 => {
                                if !is_allowed_dns_peer(peer.ip()) {
                                    metrics_loop.replies_failed.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                let query = buf[..n].to_vec();
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    metrics_loop.replies_failed.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                };
                                metrics_loop.queries_total.fetch_add(1, Ordering::Relaxed);
                                let res = Arc::clone(&resolver_loop);
                                let met = Arc::clone(&metrics_loop);
                                let sock = Arc::clone(&socket_loop);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    match res.resolve_wire_query(&query).await {
                                        Some(reply) => {
                                            if let Err(err) = sock.send_to(&reply, peer).await {
                                                debug!(%peer, %err, "failed to send Smart-DNS reply");
                                                met.replies_failed.fetch_add(1, Ordering::Relaxed);
                                            } else {
                                                met.replies_ok.fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                        None => {
                                            met.replies_failed.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                });
                            }
                            Ok(_) => {}
                            Err(err) => {
                                warn!(%err, "Smart-DNS UDP recv error");
                            }
                        }
                    }
                }
            }
            running_loop.store(false, Ordering::Release);
            info!("Smart-DNS UDP listener stopped");
        });

        // TCP fallback for truncated/large DNS answers (RFC 1035 section 4.2.2).
        let tcp_task = match TcpListener::bind(actual_addr).await {
            Ok(listener) => {
                let resolver_tcp = Arc::clone(&resolver);
                let metrics_tcp = Arc::clone(&metrics);
                let mut shutdown_tcp = shutdown_tx.subscribe();
                let handle = tokio::spawn(async move {
                    let sem = Arc::new(Semaphore::new(MAX_TCP_DNS_CLIENTS));
                    loop {
                        tokio::select! {
                            biased;
                            changed = shutdown_tcp.changed() => {
                                if changed.is_err() || *shutdown_tcp.borrow() {
                                    break;
                                }
                            }
                            accept = listener.accept() => {
                                let Ok((stream, peer)) = accept else { continue; };
                                if !is_allowed_dns_peer(peer.ip()) {
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    continue;
                                };
                                let res = Arc::clone(&resolver_tcp);
                                let met = Arc::clone(&metrics_tcp);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_tcp_dns_client(stream, res, met).await;
                                });
                            }
                        }
                    }
                });
                Some(handle)
            }
            Err(err) => {
                warn!(%err, %actual_addr, "Smart-DNS TCP listener unavailable; continuing UDP-only");
                None
            }
        };

        Ok(Self {
            bind_addr: actual_addr,
            resolver,
            metrics,
            running,
            shutdown_tx,
            task: Mutex::new(Some(task)),
            tcp_task: Mutex::new(tcp_task),
        })
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub fn resolver(&self) -> &Arc<SmartDnsResolver> {
        &self.resolver
    }

    pub fn update_config(&self, cfg: SmartDnsConfig) {
        self.resolver.update_config(cfg);
    }

    pub fn snapshot_json(&self) -> String {
        self.metrics
            .snapshot_json(self.bind_addr, self.running.load(Ordering::Acquire))
    }

    pub async fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.task.lock().take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_millis(500), h).await;
        }
        let tcp = self.tcp_task.lock().take();
        if let Some(h) = tcp {
            let _ = tokio::time::timeout(Duration::from_millis(300), h).await;
        }
        self.running.store(false, Ordering::Release);
    }
}

async fn handle_tcp_dns_client(
    mut stream: TcpStream,
    resolver: Arc<SmartDnsResolver>,
    metrics: Arc<LocalDnsMetrics>,
) -> io::Result<()> {
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(TCP_DNS_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp dns length timeout"))??;
    let len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=4096).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tcp dns message length",
        ));
    }
    let mut query = vec![0u8; len];
    tokio::time::timeout(TCP_DNS_TIMEOUT, stream.read_exact(&mut query))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp dns body timeout"))??;
    metrics.queries_total.fetch_add(1, Ordering::Relaxed);
    match resolver.resolve_wire_query(&query).await {
        Some(reply) if reply.len() <= u16::MAX as usize => {
            let mut out = Vec::with_capacity(2 + reply.len());
            out.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            out.extend_from_slice(&reply);
            stream.write_all(&out).await?;
            stream.flush().await?;
            metrics.replies_ok.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            metrics.replies_failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn allows_loopback_and_private_peers_only() {
        assert!(is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(
            192, 168, 1, 10
        ))));
        assert!(is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(
            172, 16, 5, 1
        ))));
        assert!(is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(
            169, 254, 1, 1
        ))));
        assert!(is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(
            100, 100, 1, 1
        ))));
        assert!(!is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_allowed_dns_peer(IpAddr::V4(Ipv4Addr::new(
            172, 32, 0, 1
        ))));
        assert!(is_allowed_dns_peer(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_allowed_dns_peer("fd00::1".parse().unwrap()));
        assert!(is_allowed_dns_peer("fe80::1".parse().unwrap()));
        assert!(!is_allowed_dns_peer(
            "2606:4700:4700::1111".parse().unwrap()
        ));
        assert!(is_allowed_dns_peer(IpAddr::V6(
            Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped()
        )));
    }
}
