/// Flags in ByeDPI/Flowseal DSL strategies that rely on Linux/Android-only kernel features and
/// therefore degrade to no-ops or fallbacks in the Windows build of `vela-dpi`.
pub fn windows_dpi_warnings(dsl: &str) -> Vec<String> {
    let tokens: Vec<&str> = dsl.split_whitespace().collect();
    let short = |prefix: &str| {
        tokens
            .iter()
            .any(|t| t.starts_with('-') && !t.starts_with("--") && t.starts_with(prefix))
    };
    let long = |name: &str| tokens.contains(&name);

    let mut warnings = Vec::new();
    if short("-o") || long("--oob") {
        warnings.push(
            "Флаг OOB (-o/--oob): на Windows нет MSG_OOB — фрагмент уходит обычной записью"
                .to_owned(),
        );
    }
    if short("-q") || long("--disoob") {
        warnings.push(
            "Флаг DisOOB (-q/--disoob): на Windows деградирует до low-TTL отправки без urgent-байта"
                .to_owned(),
        );
    }
    if short("-Y") || long("--drop-sack") {
        warnings.push(
            "Флаг -Y/--drop-sack: SO_ATTACH_FILTER (cBPF) недоступен на Windows — фильтр SACK не ставится"
                .to_owned(),
        );
    }
    if short("-W") || long("--wssize") || long("--anti-16kb") {
        warnings.push(
            "Флаг --wssize/-W/--anti-16kb: TCP_WINDOW_CLAMP не поддерживается Windows — anti-16KB clamps не применяются"
                .to_owned(),
        );
    }
    if short("-f") || long("--fake") || long("--chameleon") || long("--hostfakesplit") {
        warnings.push(
            "Флаг fake (-f/--fake/--chameleon): vmsplice-подмена на Windows недоступна — остаётся low-TTL повтор"
                .to_owned(),
        );
    }
    if long("--rcvbuf") {
        warnings.push(
            "Флаг --rcvbuf: управление SO_RCVBUF до connect на Windows не применяется".to_owned(),
        );
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strategy_has_no_windows_warnings() {
        assert!(windows_dpi_warnings("-r1+s -r1+sm -s0+s -s0+sm -s0+se").is_empty());
    }

    #[test]
    fn detects_linux_only_flags_including_attached_values() {
        let warnings = windows_dpi_warnings(
            "-q1 -Y -f-1 --wssize 1024:2097152 -o1+s --rcvbuf 4096 --drop-quic",
        );
        assert_eq!(warnings.len(), 6, "warnings: {warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("DisOOB")));
        assert!(warnings.iter().any(|w| w.contains("drop-sack")));
        assert!(warnings.iter().any(|w| w.contains("--wssize")));
        assert!(warnings.iter().any(|w| w.contains("OOB")));
        assert!(warnings.iter().any(|w| w.contains("--rcvbuf")));
        assert!(warnings.iter().any(|w| w.contains("vmsplice")));
    }

    #[test]
    fn does_not_confuse_uppercase_tls_mod_with_disoob() {
        assert!(windows_dpi_warnings("-Q orig,rand -O 1 -t 4 -T 1.5").is_empty());
    }
}
