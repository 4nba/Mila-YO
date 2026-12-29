use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tracing::info;

use crate::dpi_notes::windows_dpi_warnings;

pub const MAX_BATCH_STRATEGIES: usize = 120;
pub const DEFAULT_BATCH_CONCURRENCY: usize = 4;
pub const MIN_PROBE_TIMEOUT_MS: u64 = 2_000;
pub const MAX_PROBE_TIMEOUT_MS: u64 = 15_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchTestOptions {
    /// DSL strings to test (validated by `vela-dpi`; invalid entries simply fail their probe).
    pub strategies: Vec<String>,
    /// Use the mobile DPI profile for probes.
    pub mobile: bool,
    /// Per-strategy probe timeout in milliseconds (clamped to 2000..=15000).
    pub timeout_ms: u64,
    /// Number of strategies probed in parallel (clamped to 1..=8).
    pub concurrency: usize,
}

impl Default for BatchTestOptions {
    fn default() -> Self {
        Self {
            strategies: Vec::new(),
            mobile: false,
            timeout_ms: 5_000,
            concurrency: DEFAULT_BATCH_CONCURRENCY,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchStrategyResult {
    /// Original position in the submitted list.
    pub index: usize,
    pub dsl: String,
    pub ok: bool,
    pub handshake_ms: u32,
    pub total_ms: u64,
    pub rtt_ms: u32,
    pub domains_passed: u32,
    pub domains_total: u32,
    pub windows_warnings: Vec<String>,
    pub error: String,
    pub score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchTestReport {
    /// Results sorted best-first (OK strategies with full pass ratio, no Windows-only caveats and
    /// lower handshake RTT first).
    pub results: Vec<BatchStrategyResult>,
    pub tested: usize,
    pub ok_count: usize,
    pub best_dsl: Option<String>,
    pub best_index: Option<usize>,
    pub elapsed_ms: u64,
}

pub fn parse_probe_result(index: usize, dsl: &str, raw_json: &str) -> BatchStrategyResult {
    let v: serde_json::Value = serde_json::from_str(raw_json).unwrap_or(serde_json::Value::Null);
    let domains_passed = v["domainsPassed"].as_u64().unwrap_or(0) as u32;
    let domains_total = v["domainsTotal"].as_u64().unwrap_or(0) as u32;
    let ok = v["ok"].as_bool().unwrap_or(false) || domains_passed > 0;
    let handshake_ms = v["handshakeMs"].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
    let total_ms = v["totalMs"].as_u64().unwrap_or(0);
    let domain_min_rtt = v["domains"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|d| d["ok"].as_bool().unwrap_or(false))
                .filter_map(|d| d["rttMs"].as_u64())
                .filter(|r| *r > 0)
                .min()
                .unwrap_or(0) as u32
        })
        .unwrap_or(0);
    let rtt_ms = if domain_min_rtt > 0 {
        domain_min_rtt
    } else if handshake_ms > 0 {
        handshake_ms
    } else {
        total_ms.min(u32::MAX as u64) as u32
    };
    let error = if ok {
        String::new()
    } else {
        let e = v["error"].as_str().unwrap_or("").to_owned();
        if e.is_empty() {
            "blocked".to_owned()
        } else {
            e
        }
    };
    let warnings = windows_dpi_warnings(dsl);
    let ratio = if domains_total > 0 {
        domains_passed as f64 / domains_total as f64
    } else if ok {
        1.0
    } else {
        0.0
    };
    // Prefer OK strategies, full pass ratio, fewer Linux-only flags, lower handshake RTT.
    let score = if ok {
        1000.0 + 100.0 * ratio
            - 25.0 * warnings.len() as f64
            - (handshake_ms.min(20_000) as f64) * 0.02
    } else {
        -1.0
    };
    BatchStrategyResult {
        index,
        dsl: dsl.to_owned(),
        ok,
        handshake_ms,
        total_ms,
        rtt_ms,
        domains_passed,
        domains_total,
        windows_warnings: warnings,
        error,
        score,
    }
}

pub fn sort_results(results: &mut [BatchStrategyResult]) {
    results.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| {
                a.windows_warnings
                    .is_empty()
                    .cmp(&b.windows_warnings.is_empty())
                    .reverse()
            })
            .then_with(|| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.handshake_ms.cmp(&b.handshake_ms))
            .then_with(|| a.index.cmp(&b.index))
    });
}

/// Probes every submitted DSL strategy with the real Vela canary probe (bounded parallelism) and
/// ranks the results, returning the best OK strategy for one-click apply.
pub async fn run_batch_test(options: BatchTestOptions) -> BatchTestReport {
    let started = Instant::now();
    let timeout_ms = options
        .timeout_ms
        .clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS);
    let concurrency = options.concurrency.clamp(1, 8);
    let items: Vec<String> = options
        .strategies
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .take(MAX_BATCH_STRATEGIES)
        .collect();
    let total = items.len();
    let mobile = options.mobile;

    let mut set: JoinSet<(usize, String, String)> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut results: Vec<BatchStrategyResult> = Vec::with_capacity(total);

    loop {
        while set.len() < concurrency && next_idx < total {
            let idx = next_idx;
            let dsl = items[idx].clone();
            next_idx += 1;
            set.spawn_blocking(move || {
                let controller = vela_autopilot::AutopilotController::new();
                let raw = controller.probe_custom_strategy_json(&dsl, mobile, timeout_ms);
                (idx, dsl, raw)
            });
        }
        let Some(joined) = set.join_next().await else {
            break;
        };
        match joined {
            Ok((idx, dsl, raw)) => results.push(parse_probe_result(idx, &dsl, &raw)),
            Err(err) => {
                tracing::warn!(%err, "strategy batch probe task failed");
            }
        }
    }

    sort_results(&mut results);
    let ok_count = results.iter().filter(|r| r.ok).count();
    let best = results.iter().find(|r| r.ok);
    let report = BatchTestReport {
        best_dsl: best.map(|r| r.dsl.clone()),
        best_index: best.map(|r| r.index),
        tested: total,
        ok_count,
        results,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };
    info!(
        tested = report.tested,
        ok = report.ok_count,
        elapsed_ms = report.elapsed_ms,
        "Strategy batch test finished"
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_ok_clean_and_fast_first() {
        let clean_fast = parse_probe_result(
            0,
            "-r1+s -s0+s",
            r#"{"ok":true,"handshakeMs":120,"totalMs":300,"domainsPassed":2,"domainsTotal":2,"domains":[{"ok":true,"rttMs":90}],"error":""}"#,
        );
        let linux_only = parse_probe_result(
            1,
            "-q1 -Y -r1+s",
            r#"{"ok":true,"handshakeMs":80,"totalMs":300,"domainsPassed":2,"domainsTotal":2,"domains":[{"ok":true,"rttMs":70}],"error":""}"#,
        );
        let fail = parse_probe_result(2, "-r1+s", r#"{"ok":false,"error":"blocked"}"#);

        assert!(clean_fast.ok && clean_fast.rtt_ms == 90 && clean_fast.windows_warnings.is_empty());
        assert_eq!(linux_only.windows_warnings.len(), 2);
        assert!(!fail.ok && fail.error == "blocked" && fail.score < 0.0);

        let mut all = vec![fail.clone(), linux_only.clone(), clean_fast.clone()];
        sort_results(&mut all);
        assert_eq!(all[0].index, 0, "clean OK strategy must win");
        assert_eq!(
            all[1].index, 1,
            "Linux-only OK strategy ranks above a failing one"
        );
        assert_eq!(all[2].index, 2);
    }

    #[test]
    fn handles_garbage_probe_output_as_failure() {
        let res = parse_probe_result(5, "-r1+s", "not json");
        assert!(!res.ok);
        assert_eq!(res.dsl, "-r1+s");
        assert_eq!(res.index, 5);
    }
}
