use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use vela_dns::{SmartDnsConfig, SmartDnsResolver};

const MAX_INFLIGHT_DNS_QUERIES: usize = 256;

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

        Ok(Self {
            bind_addr: actual_addr,
            resolver,
            metrics,
            running,
            shutdown_tx,
            task: Mutex::new(Some(task)),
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
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), h).await;
        }
        self.running.store(false, Ordering::Release);
    }
}
