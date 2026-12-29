use std::net::SocketAddr;
use std::time::Duration;

use milayo_core::MilaEngine;
use milayo_core::config::MilaConfig;
use milayo_core::tg_proxy::TgProxyConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn http_request(addr: SocketAddr, req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect control api");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http framing");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("http status code");
    (status, head.to_owned(), body.to_owned())
}

#[tokio::test]
async fn engine_starts_dpi_dns_tg_proxy_and_control_api_cleanly() {
    let store_path =
        std::env::temp_dir().join(format!("milayo-test-triplets-{}.tsv", std::process::id()));
    let _ = std::fs::remove_file(&store_path);

    let cfg = MilaConfig {
        socks_bind_host: "127.0.0.1".to_owned(),
        socks_port: 0,
        dns_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        api_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        tg_proxy: Some(TgProxyConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some("0123456789abcdef0123456789abcdef".to_owned()),
            socks_port: None,
            default_domains: false,
            extra_args: None,
        }),
        masque: None,
        autopilot_enabled: false,
        store_path: store_path.clone(),
        ..MilaConfig::default()
    };

    let engine = MilaEngine::new(cfg);
    let endpoints = engine.start().await.expect("start MilaEngine");
    let api_addr = endpoints.api_addr.expect("control api addr");
    assert!(endpoints.dns_addr.is_some(), "dns addr bound");
    let tg_info = endpoints.tg_info.expect("tg proxy bound");
    assert!(
        tg_info.tg_link.starts_with("tg://proxy?"),
        "expected tg://proxy link, got {}",
        tg_info.tg_link
    );

    // 1. GET /health with local Tauri origin -> CORS header reflected
    let (code, head, body) = http_request(
        api_addr,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nOrigin: tauri://localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);
    assert!(
        head.contains("Access-Control-Allow-Origin: tauri://localhost"),
        "expected local CORS header, got:\n{head}"
    );
    let health: serde_json::Value = serde_json::from_str(&body).expect("health json");
    assert_eq!(health["ok"], true);

    // 2. GET /status?pretty=1 -> query string stripped cleanly
    let (code, _, body) = http_request(
        api_addr,
        "GET /status?pretty=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);
    let status: serde_json::Value = serde_json::from_str(&body).expect("status json");
    assert_eq!(status["service"], "Mila YO");
    assert_eq!(status["dpi"]["running"], true);
    assert_eq!(status["dns"]["running"], true);
    assert_eq!(status["tg_proxy"]["running"], true);
    assert_eq!(status["masque"]["running"], false);

    // 3. Cross-origin CSRF guard: foreign Origin must be rejected with 403
    let (code, _, body) = http_request(
        api_addr,
        "POST /dpi/dsl HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 4\r\nConnection: close\r\n\r\n-s1 ",
    )
    .await;
    assert_eq!(code, 403);
    let err_json: serde_json::Value = serde_json::from_str(&body).expect("403 json");
    assert_eq!(err_json["error"], "forbidden_origin");

    // 4. Fragmented TCP POST /dpi/dsl (headers and body sent in separate packets)
    let dsl = "-r1+s -s0+s -s0+sm";
    let mut stream = TcpStream::connect(api_addr)
        .await
        .expect("connect fragmented");
    let headers = format!(
        "POST /dpi/dsl HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        dsl.len()
    );
    stream
        .write_all(headers.as_bytes())
        .await
        .expect("write headers");
    stream.flush().await.expect("flush headers");
    tokio::time::sleep(Duration::from_millis(30)).await;
    stream.write_all(dsl.as_bytes()).await.expect("write body");
    stream.flush().await.expect("flush body");

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .expect("read fragmented resp");
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("fragmented http framing");
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "unexpected status: {head}"
    );
    let resp: serde_json::Value = serde_json::from_str(body).expect("dsl json");
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["mode"], "manual_dsl");
    assert_eq!(resp["groups"], 1);

    engine.stop().await;
    let _ = std::fs::remove_file(&store_path);
}

#[tokio::test]
async fn control_api_requires_token_and_redacts_tg_secret() {
    let store_path = std::env::temp_dir().join(format!(
        "milayo-test-token-triplets-{}.tsv",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    let secret = "0123456789abcdef0123456789abcdef";
    let cfg = MilaConfig {
        socks_bind_host: "127.0.0.1".to_owned(),
        socks_port: 0,
        dns_bind_addr: None,
        api_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        api_token: Some("secret-token".to_owned()),
        tg_proxy: Some(TgProxyConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            secret: Some(secret.to_owned()),
            socks_port: None,
            default_domains: false,
            extra_args: None,
        }),
        masque: None,
        autopilot_enabled: false,
        store_path: store_path.clone(),
        ..MilaConfig::default()
    };
    let engine = MilaEngine::new(cfg);
    let endpoints = engine
        .start()
        .await
        .expect("start MilaEngine with API token");
    let api_addr = endpoints.api_addr.expect("control api addr");

    // /health stays open.
    let (code, _, _) = http_request(
        api_addr,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);

    // /status requires the token.
    let (code, _, body) = http_request(
        api_addr,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 401, "body: {body}");

    // /status with Bearer token succeeds and never exposes the MTProto secret.
    let (code, _, body) = http_request(
        api_addr,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200, "body: {body}");
    let status: serde_json::Value = serde_json::from_str(&body).expect("status json");
    let link = status["tg_proxy"]["tgLink"].as_str().unwrap_or("");
    assert!(
        link.contains("redacted"),
        "tgLink must be redacted, got {link}"
    );
    assert!(!body.contains(secret), "status leaked the tg secret");

    // Wrong token is rejected.
    let (code, _, _) = http_request(
        api_addr,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 401);

    // Mutating endpoint accepts the X-MilaYo-Token header.
    let (code, _, body) = http_request(
        api_addr,
        "POST /dpi/dsl HTTP/1.1\r\nHost: localhost\r\nX-MilaYo-Token: secret-token\r\nContent-Length: 4\r\nConnection: close\r\n\r\n-s1 ",
    )
    .await;
    assert_eq!(code, 200, "body: {body}");
    let resp: serde_json::Value = serde_json::from_str(&body).expect("dsl json");
    assert_eq!(resp["ok"], true);
    assert!(resp["windows_warnings"].is_array());

    engine.stop().await;
    let _ = std::fs::remove_file(&store_path);
}

#[tokio::test]
async fn engine_rolls_back_cleanly_on_api_port_conflict() {
    let blocker = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind blocker");
    let blocked_addr = blocker.local_addr().unwrap();

    let cfg = MilaConfig {
        socks_bind_host: "127.0.0.1".to_owned(),
        socks_port: 0,
        dns_bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        api_bind_addr: Some(blocked_addr),
        tg_proxy: None,
        masque: None,
        autopilot_enabled: false,
        ..MilaConfig::default()
    };

    let engine = MilaEngine::new(cfg);
    let err = engine
        .start()
        .await
        .expect_err("expected API bind conflict to fail start()");
    assert!(
        err.to_string().contains("failed to start HTTP control API"),
        "unexpected error: {err}"
    );
    let status: serde_json::Value = serde_json::from_str(&engine.status_json()).expect("status");
    assert_eq!(status["dpi"]["running"], false);
    assert_eq!(status["dns"]["running"], false);
    drop(blocker);
}
