use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::dpi_notes::windows_dpi_warnings;

pub const REMOTE_URL_JSDELIVR: &str = "https://cdn.jsdelivr.net/gh/romanvht/ByeByeDPI@master/app/src/main/assets/proxytest_strategies.list";
pub const REMOTE_URL_GITHUB: &str = "https://raw.githubusercontent.com/romanvht/ByeByeDPI/master/app/src/main/assets/proxytest_strategies.list";
pub const MAX_REMOTE_BYTES: usize = 256 * 1024;
pub const MAX_REMOTE_ENTRIES: usize = 200;
pub const MAX_SAVED_STRATEGIES: usize = 32;
const DEFAULT_PLACEHOLDER_SNI: &str = "www.google.com";
const MAX_NAME_LEN: usize = 48;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrategyTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub dsl: String,
    pub source: String,
    pub windows_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCatalog {
    pub source_url: String,
    pub fetched_at_unix: u64,
    pub entries: Vec<StrategyTemplate>,
}

fn template(id: &str, name: &str, description: &str, dsl: &str, source: &str) -> StrategyTemplate {
    let dsl = dsl.trim().to_owned();
    StrategyTemplate {
        id: id.to_owned(),
        name: name.to_owned(),
        description: description.to_owned(),
        windows_warnings: windows_dpi_warnings(&dsl),
        dsl,
        source: source.to_owned(),
    }
}

/// Curated Windows-friendly ByeDPI/Flowseal DSL templates plus the four built-in Vela presets.
pub fn builtin_templates() -> Vec<StrategyTemplate> {
    let mut out: Vec<StrategyTemplate> = crate::describe_presets()
        .into_iter()
        .map(|(key, _preset, dsl)| {
            let (name, desc) = match key {
                "auto" => (
                    "Пресет Vela: auto",
                    "Авто-сбалансированный каскад Vela (base)",
                ),
                "home" => (
                    "Пресет Vela: home",
                    "Домашний ISP: split + disorder + AutoTTL",
                ),
                "mobile" => (
                    "Пресет Vela: mobile",
                    "Мобильный LTE: split + TTL (содержит DisOOB — на Windows деградирует)",
                ),
                "aggressive16k" => (
                    "Пресет Vela: aggressive16k",
                    "Обход 16 КБ троттлинга (на Windows --wssize/-Y не работают)",
                ),
                _ => ("Пресет Vela", "Встроенный пресет"),
            };
            template(&format!("preset_{key}"), name, desc, &dsl, "preset")
        })
        .collect();

    out.extend([
        template(
            "clean_split",
            "Чистый TLS split",
            "Разбиение ClientHello на уровне записей TLS без TTL-трюков — безопасный старт на Windows",
            "-r1+s -r1+sm -s0+s -s0+sm -s0+se",
            "builtin",
        ),
        template(
            "split_disorder",
            "Split + disorder",
            "Split записей TLS и low-TTL disorder для средних сегментов — работает через TTL сокета на Windows",
            "-r1+s -r1+sm -d1 -s0+sm -s3+s -At,r",
            "builtin",
        ),
        template(
            "split_fake_ttl",
            "Split + fake (TTL)",
            "Fake-фрагмент на Windows деградирует до low-TTL повтора, но связка с split часто проходит ТСПУ",
            "-f-1 -d1 -s0+sm -s3+s -n www.google.com -At,r",
            "builtin",
        ),
        template(
            "youtube_host_filter",
            "YouTube-фокус (host filter)",
            "Применяет split/disorder только к youtube.com и googlevideo.com, остальное не трогает",
            "-r1+s -r1+sm -d1 -s0+sm -s3+s -H youtube.com,googlevideo.com -At,r",
            "builtin",
        ),
        template(
            "quic_drop_tcp_fallback",
            "QUIC drop + TCP fallback",
            "Гасит QUIC/HTTP3 и пускает YouTube по TCP с мягким split",
            "--drop-quic -r1+s -s0+s -s0+sm -At,r",
            "builtin",
        ),
        template(
            "mobile_light",
            "Мобильный облегчённый",
            "Короткий каскад для LTE/5G: split + low-TTL disorder",
            "-r1+sm -d1 -s0+sm -s3+s -At,r",
            "builtin",
        ),
        template(
            "tlsrec_only",
            "Только TLS record split",
            "Минимальное вмешательство: один split по SNI без disorder",
            "-r1+s -s0+s",
            "builtin",
        ),
    ]);
    out
}

fn sanitize_name(raw: &str, index: usize) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return format!("#{index}");
    }
    trimmed.chars().take(MAX_NAME_LEN).collect()
}

fn substitute_placeholders(raw: &str) -> String {
    raw.replace("{sni}", DEFAULT_PLACEHOLDER_SNI)
        .replace("{SNI}", DEFAULT_PLACEHOLDER_SNI)
}

fn json_candidates(trimmed: &str) -> Vec<(Option<String>, String)> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let arr = match &root {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(o) => match o.get("strategies").and_then(|v| v.as_array()) {
            Some(a) => a,
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for el in arr {
        match el {
            serde_json::Value::String(s) => out.push((None, s.clone())),
            serde_json::Value::Object(o) => {
                if let Some(args) = o.get("args").and_then(|v| v.as_str()) {
                    let name = o.get("name").and_then(|v| v.as_str()).map(str::to_owned);
                    out.push((name, args.to_owned()));
                }
            }
            _ => {}
        }
    }
    out
}

fn plain_list_candidates(trimmed: &str) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some((left, right)) = line.split_once('|') {
            let left = left.trim();
            let right = right.trim();
            if !left.is_empty() && right.starts_with('-') {
                out.push((Some(left.to_owned()), right.to_owned()));
                continue;
            }
        }
        out.push((None, line.to_owned()));
    }
    out
}

/// Parses `proxytest_strategies.list` (plain `name | args` or bare args lines) as well as JSON
/// arrays / `{ "strategies": [...] }`, validates every strategy with the real DSL parser,
/// substitutes `{sni}` placeholders and de-duplicates by normalized args.
pub fn parse_remote_catalog(raw: &str, source_url: &str) -> RemoteCatalog {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    let candidates = if trimmed.starts_with('[') || trimmed.starts_with('{') {
        json_candidates(trimmed)
    } else {
        plain_list_candidates(trimmed)
    };
    let mut seen = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for (raw_name, raw_args) in candidates {
        if entries.len() >= MAX_REMOTE_ENTRIES {
            break;
        }
        let substituted = substitute_placeholders(raw_args.trim());
        let compact: String = substituted.split_whitespace().collect::<Vec<_>>().join(" ");
        if compact.is_empty() || compact.len() > 2048 {
            continue;
        }
        if vela_dpi::parse_byedpi_strategy(&compact).is_err() {
            continue;
        }
        if !seen.insert(compact.clone()) {
            continue;
        }
        let index = entries.len() + 1;
        let name = raw_name
            .as_deref()
            .map(|n| sanitize_name(n, index))
            .unwrap_or_else(|| format!("#{index}"));
        entries.push(template(
            &format!("remote_{index}"),
            &name,
            &format!("Удалённая стратегия #{index}"),
            &compact,
            "remote",
        ));
    }
    RemoteCatalog {
        source_url: source_url.to_owned(),
        fetched_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        entries,
    }
}

pub fn validate_remote_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL каталога пуст".to_owned());
    }
    let url = reqwest::Url::parse(trimmed).map_err(|e| format!("Некорректный URL: {e}"))?;
    if url.scheme() != "https" {
        return Err("Разрешены только HTTPS-URL каталогов стратегий".to_owned());
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("URL должен содержать хост".to_owned());
    }
    Ok(url.to_string())
}

async fn fetch_catalog_text(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = client
        .get(url)
        .header(
            reqwest::header::ACCEPT,
            "text/plain, application/json;q=0.9, */*;q=0.5",
        )
        .send()
        .await
        .map_err(|e| format!("сетевая ошибка: {e}"))?;
    let resp = resp
        .error_for_status()
        .map_err(|e| format!("HTTP ошибка: {e}"))?;
    if let Some(len) = resp.content_length()
        && len as usize > MAX_REMOTE_BYTES
    {
        return Err(format!("каталог слишком большой ({len} байт)"));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("ошибка чтения ответа: {e}"))?;
    if bytes.len() > MAX_REMOTE_BYTES {
        return Err(format!("каталог слишком большой ({} байт)", bytes.len()));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Fetches the remote strategy catalog (ByeByeDPI `proxytest_strategies.list` mirrors or a custom
/// HTTPS URL), parses and validates it.
pub async fn fetch_remote_catalog(custom_url: Option<String>) -> Result<RemoteCatalog, String> {
    crate::init_crypto();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .connect_timeout(Duration::from_secs(6))
        .user_agent("MilaYO/0.5 strategy-catalog")
        .build()
        .map_err(|e| format!("не удалось создать HTTP-клиент: {e}"))?;

    let urls: Vec<String> = match custom_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => vec![validate_remote_url(raw)?],
        None => vec![REMOTE_URL_JSDELIVR.to_owned(), REMOTE_URL_GITHUB.to_owned()],
    };
    let mut last_err = String::from("не удалось загрузить каталог");
    for url in urls {
        match fetch_catalog_text(&client, &url).await {
            Ok(text) => {
                let catalog = parse_remote_catalog(&text, &url);
                if catalog.entries.is_empty() {
                    last_err = format!("{url}: в ответе нет валидных стратегий");
                } else {
                    return Ok(catalog);
                }
            }
            Err(err) => last_err = format!("{url}: {err}"),
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_is_non_empty_and_parsable() {
        let items = builtin_templates();
        assert!(items.len() >= 8);
        for item in &items {
            assert!(
                vela_dpi::parse_byedpi_strategy(&item.dsl).is_ok(),
                "bad dsl: {}",
                item.dsl
            );
            assert!(!item.name.is_empty());
        }
        // Windows-friendly curated templates must not contain Linux-only flags.
        let clean = items.iter().find(|t| t.id == "clean_split").unwrap();
        assert!(clean.windows_warnings.is_empty());
        let mobile_preset = items.iter().find(|t| t.id == "preset_mobile").unwrap();
        assert!(!mobile_preset.windows_warnings.is_empty());
    }

    #[test]
    fn parses_plain_list_with_names_placeholders_and_dedup() {
        let raw = "\u{feff}# comment\nMy Strategy | -r1+s -n {sni} -s0+sm\n// skip\n-d1 -s0+sm -At,r\nMy Strategy | -r1+s -n {sni} -s0+sm\nnot a valid strategy $$$ ???\n";
        let cat = parse_remote_catalog(raw, "https://example.test/list");
        assert_eq!(cat.entries.len(), 2);
        assert_eq!(cat.entries[0].name, "My Strategy");
        assert_eq!(cat.entries[0].dsl, "-r1+s -n www.google.com -s0+sm");
        assert_eq!(cat.entries[1].name, "#2");
        assert_eq!(cat.entries[1].source, "remote");
        assert_eq!(cat.source_url, "https://example.test/list");
    }

    #[test]
    fn parses_json_catalog() {
        let raw = r#"[{"name":"A","args":"-r1+s -s0+s"}, "-d1 -s0+sm -At,r"]"#;
        let cat = parse_remote_catalog(raw, "https://example.test/c.json");
        assert_eq!(cat.entries.len(), 2);
        assert_eq!(cat.entries[0].name, "A");
        assert_eq!(cat.entries[1].name, "#2");
    }

    #[test]
    fn remote_url_requires_https() {
        assert!(validate_remote_url("http://example.com/list").is_err());
        assert!(validate_remote_url("file:///c:/x").is_err());
        assert!(validate_remote_url("https://example.com/list").is_ok());
    }
}
