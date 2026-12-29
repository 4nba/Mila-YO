use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::MilaEngine;

const MAX_CONCURRENT_API_CLIENTS: usize = 64;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const HTTP_READ_DEADLINE: Duration = Duration::from_secs(3);

pub struct ControlApiServer {
    bind_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ControlApiServer {
    pub async fn start(
        bind_addr: SocketAddr,
        engine: Arc<MilaEngine>,
        token: Option<String>,
    ) -> io::Result<Self> {
        if !bind_addr.ip().is_loopback() && token.as_deref().is_none_or(|t| t.trim().is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to expose the control API on a non-loopback address without an API token",
            ));
        }
        let listener = TcpListener::bind(bind_addr).await?;
        let actual_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let token = Arc::new(token.filter(|t| !t.trim().is_empty()));

        info!(%actual_addr, auth = token.is_some(), "Mila YO HTTP control API listening");

        let task = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_API_CLIENTS));
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        match accept {
                            Ok((stream, peer)) => {
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let eng = Arc::clone(&engine);
                                let token = Arc::clone(&token);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(err) = handle_http_client(stream, eng, token).await {
                                        debug!(%peer, %err, "control API connection closed with error");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%err, "control API accept error");
                            }
                        }
                    }
                }
            }
            info!("Mila YO HTTP control API stopped");
        });

        Ok(Self {
            bind_addr: actual_addr,
            shutdown_tx,
            task,
        })
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_millis(500), self.task).await;
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    origin: Option<String>,
    authorization: Option<String>,
    token_header: Option<String>,
    body: String,
}

async fn read_http_request(stream: &mut TcpStream) -> io::Result<Option<ParsedHttpRequest>> {
    let deadline = Instant::now() + HTTP_READ_DEADLINE;
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];

    // 1. Read until `\r\n\r\n` header terminator (handles fragmented TCP writes).
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers exceed 16 KiB limit",
            ));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "http header read timeout",
            ));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http header read timeout"))??;
        if n == 0 {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_owned();

    let mut content_length: usize = 0;
    let mut origin: Option<String> = None;
    let mut authorization: Option<String> = None;
    let mut token_header: Option<String> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                })?;
                if content_length > MAX_HTTP_BODY_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP body exceeds 64 KiB limit",
                    ));
                }
            } else if name.eq_ignore_ascii_case("origin") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    origin = Some(trimmed.to_owned());
                }
            } else if name.eq_ignore_ascii_case("authorization") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    authorization = Some(trimmed.to_owned());
                }
            } else if name.eq_ignore_ascii_case("x-milayo-token") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    token_header = Some(trimmed.to_owned());
                }
            }
        }
    }

    // 2. Read remaining body bytes until `content_length` is satisfied.
    let target_total = header_end + content_length;
    while raw.len() < target_total {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "http body read timeout",
            ));
        }
        let to_read = (target_total - raw.len()).min(chunk.len());
        let n = tokio::time::timeout(rem, stream.read(&mut chunk[..to_read]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http body read timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP body",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let body_end = target_total.min(raw.len());
    let body = String::from_utf8_lossy(&raw[header_end..body_end]).into_owned();

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        origin,
        authorization,
        token_header,
        body,
    }))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn token_matches(req: &ParsedHttpRequest, token: &str) -> bool {
    let expected = token.trim().as_bytes();
    if let Some(raw) = req.authorization.as_deref()
        && let Some((scheme, value)) = raw.split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
        && constant_time_eq(value.trim().as_bytes(), expected)
    {
        return true;
    }
    if let Some(raw) = req.token_header.as_deref()
        && constant_time_eq(raw.trim().as_bytes(), expected)
    {
        return true;
    }
    false
}

fn is_allowed_local_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let Some((scheme, rest)) = lower.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https" | "tauri") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };
    matches!(
        host.as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "tauri.localhost"
    )
}

async fn handle_http_client(
    mut stream: TcpStream,
    engine: Arc<MilaEngine>,
    token: Arc<Option<String>>,
) -> io::Result<()> {
    let req = match read_http_request(&mut stream).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(err) => {
            let status = if err.kind() == io::ErrorKind::TimedOut {
                "408 Request Timeout"
            } else {
                "400 Bad Request"
            };
            let payload = serde_json::json!({
                "ok": false,
                "error": err.to_string(),
            })
            .to_string();
            write_http_response(&mut stream, status, None, &payload).await?;
            return Ok(());
        }
    };

    // CSRF guard: block cross-origin browser requests from non-local origins.
    let allowed_cors_origin = match req.origin.as_deref() {
        Some(origin) if is_allowed_local_origin(origin) => Some(origin),
        Some(_) => {
            let payload = "{\"ok\":false,\"error\":\"forbidden_origin\"}";
            write_http_response(&mut stream, "403 Forbidden", None, payload).await?;
            return Ok(());
        }
        None => None,
    };

    if req.method == "OPTIONS" {
        return write_http_response(&mut stream, "204 No Content", allowed_cors_origin, "").await;
    }

    if let Some(expected) = token.as_ref()
        && req.path != "/health"
        && !token_matches(&req, expected)
    {
        return write_http_response(
            &mut stream,
            "401 Unauthorized",
            allowed_cors_origin,
            "{\"ok\":false,\"error\":\"unauthorized\"}",
        )
        .await;
    }

    let (status, payload) = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => ("200 OK", "{\"ok\":true,\"service\":\"milayo\"}".to_owned()),
        ("GET", "/status" | "/telemetry") => ("200 OK", engine.status_json()),
        ("POST", "/autopilot/rescan") => {
            engine.trigger_rescan();
            (
                "202 Accepted",
                "{\"ok\":true,\"action\":\"rescan_started\"}".to_owned(),
            )
        }
        ("POST", "/dpi/dsl") => {
            let trimmed = req.body.trim();
            let dsl_opt = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            };
            let result_json = engine.set_custom_dsl(dsl_opt);
            ("200 OK", result_json)
        }
        _ => (
            "404 Not Found",
            "{\"ok\":false,\"error\":\"not_found\",\"endpoints\":[\"GET /health\",\"GET /status\",\"POST /autopilot/rescan\",\"POST /dpi/dsl\"]}".to_owned(),
        ),
    };

    write_http_response(&mut stream, status, allowed_cors_origin, &payload).await
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    cors_origin: Option<&str>,
    payload: &str,
) -> io::Result<()> {
    let cors_headers = match cors_origin {
        Some(origin) => format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-MilaYo-Token\r\nVary: Origin\r\n"
        ),
        None => String::new(),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\n{cors_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
