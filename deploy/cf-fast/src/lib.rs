use pyo3::prelude::*;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn count_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    if bytes.ends_with(b"\n") {
        newlines
    } else {
        newlines + 1
    }
}

fn detect_line_signal(line: &str) -> Option<&'static str> {
    if line.contains("sk_live_") || line.contains("rk_live_") {
        return Some("stripe_secret_key");
    }
    if line.contains("sk-proj-") || line.contains("sk-ant-") {
        return Some("ai_provider_key");
    }
    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return Some("private_key_pem");
    }
    if line.contains("ENABLE ROW LEVEL SECURITY") {
        return Some("supabase_rls_enable");
    }
    if line.contains("if true") && (line.contains("allow read") || line.contains("allow write")) {
        return Some("firebase_open_rule");
    }
    None
}

#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pyfunction]
fn sha256_files_parallel(py: Python<'_>, paths: Vec<String>) -> Vec<(String, Option<String>)> {
    py.allow_threads(|| {
        paths
            .into_par_iter()
            .map(|p| {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    fs::read(&p).ok().map(|b| hex_sha256(&b))
                }))
                .unwrap_or(None);
                (p, res)
            })
            .collect()
    })
}

#[pyfunction]
fn python_file_stats_parallel(
    py: Python<'_>,
    paths: Vec<String>,
) -> Vec<(String, Option<(usize, String)>)> {
    py.allow_threads(|| {
        paths
            .into_par_iter()
            .map(|p| {
                let res = catch_unwind(AssertUnwindSafe(|| {
                    fs::read(&p)
                        .ok()
                        .map(|b| (count_lines(&b), hex_sha256(&b)))
                }))
                .unwrap_or(None);
                (p, res)
            })
            .collect()
    })
}

#[pyfunction]
fn scan_text_signals_parallel(
    py: Python<'_>,
    paths: Vec<String>,
) -> Vec<(String, usize, String)> {
    py.allow_threads(|| {
        paths
            .into_par_iter()
            .flat_map_iter(|p| {
                let mut hits = Vec::new();
                if let Ok(raw) = fs::read(&p) {
                    if raw.len() <= 262_144 {
                        let text = String::from_utf8_lossy(&raw);
                        for (idx, line) in text.lines().enumerate() {
                            if let Some(tag) = detect_line_signal(line) {
                                hits.push((p.clone(), idx + 1, tag.to_string()));
                            }
                        }
                    }
                }
                hits
            })
            .collect()
    })
}

#[pymodule]
fn _cf_fast(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_files_parallel, m)?)?;
    m.add_function(wrap_pyfunction!(python_file_stats_parallel, m)?)?;
    m.add_function(wrap_pyfunction!(scan_text_signals_parallel, m)?)?;
    Ok(())
}
