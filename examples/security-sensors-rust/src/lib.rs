use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

macro_rules! rules_vec {
    ($( ($lang:literal, [ $(($rid:literal, $sev:literal, $cwe:literal, $msg:literal, $pat:expr)),+ $(,)? ]),)+ ) => {{
        vec![
            $(( $lang, vec![ $( Rule {
                rule_id: $rid, severity: $sev, cwe: $cwe, message: $msg,
                re: Regex::new(std::str::from_utf8($pat).unwrap()).unwrap(),
            }),+ ] ),)+
        ]
    }};
}

struct Rule {
    rule_id: &'static str,
    severity: &'static str,
    cwe: &'static str,
    message: &'static str,
    re: Regex,
}

fn rules() -> &'static Vec<(&'static str, Vec<Rule>)> {
    static RULES: OnceLock<Vec<(&'static str, Vec<Rule>)>> = OnceLock::new();
    RULES.get_or_init(|| rules_vec! {
        ("php", [
            ("PHP-EVAL-001", "error", "95", "eval() on potentially untrusted input", br#"\beval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"#),
            ("PHP-SQLI-002", "error", "89", "SQL string built by direct superglobal interpolation", br#"(SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,200}\$_(GET|POST|REQUEST)"#),
            ("PHP-UNSERIALIZE-003", "warning", "502", "unserialize() on request input (object injection)", br#"\bunserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"#),
            ("PHP-XSS-004", "warning", "79", "superglobal echoed without htmlspecialchars", br#"echo\s+\$_(GET|POST|REQUEST|SERVER\['PHP_SELF'\])"#),
            ("PHP-CMD-005", "error", "78", "shell command composed from request input", br#"(shell_exec|system|passthru|exec)\s*\([^)]*\$_(GET|POST|REQUEST)"#),
            ("PHP-INCL-006", "error", "98", "dynamic include/require of request-controlled path (RFI/LFI)", br#"(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)"#),
            ("PHP-CRYPTO-007", "warning", "327", "weak hash (md5/sha1) used on password-ish variable", br#"\b(md5|sha1)\s*\(\s*\$(passwd|password|pwd|hash)"#),
            ("PHP-EXTRACT-008", "warning", "15", "extract() on superglobal enables variable overwrite", br#"\bextract\s*\(\s*\$_(GET|POST|REQUEST)"#),
        ]),
        ("ts_js", [
            ("TSJS-EVAL-001", "error", "95", "eval/Function constructor on dynamic input", br#"\b(eval\s*\(|new\s+Function\s*\()"#),
            ("TSJS-DHI-002", "warning", "79", "dangerouslySetInnerHTML with non-static value", br#"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html:\s*[^'\"]."#),
            ("TSJS-SHELL-003", "error", "78", "child_process with shell:true invites injection", br#"(exec|spawn)s?(Sync)?\s*\([^)]*shell\s*:\s*true"#),
            ("TSJS-PROTO-004", "warning", "1321", "recursive merge without __proto__ guard (prototype pollution)", br#"\b(deepMerge|deepClone|deepExtend|mergeDeep)\b"#),
            ("TSJS-JWT-005", "error", "347", "JWT verification accepting arbitrary algorithms", br#"jwt\.verify\s*\([^)]*algorithms\s*:\s*\[\s*'none"#),
            ("TSJS-RE-DOS-006", "note", "1333", "nested quantifier regex on possibly user input (ReDoS)", br#"['\"][^'\"]{0,40}(\+\+|\*)\+[^'\"]{0,40}['\"]"#),
        ]),
        ("ruby", [
            ("RB-OPEN-001", "error", "78", "Kernel#open with interpolated input (command injection)", br#"\bopen\s*\(\s*["']?\s*\|"#),
            ("RB-YAML-002", "error", "502", "YAML.load without safe mode (object deserialization)", br#"\bYAML\.load\b"#),
            ("RB-SQLI-003", "error", "89", "string-interpolated ActiveRecord where/order", br#"\.(where|order|pluck)\s*\(\s*["'][^"']*\#\{"#),
            ("RB-ERB-004", "warning", "79", "raw/ERB output escaped=false", br#"\.html_safe\b"#),
            ("RB-TLS-005", "warning", "295", "TLS verification disabled on Net::HTTP", br#"verify_mode\s*=\s*OpenSSL::SSL::VERIFY_NONE"#),
        ]),
        ("go", [
            ("GO-TEMPL-001", "error", "79", "text/template used where HTML escaping needed", br#"text/template"#),
            ("GO-TIMEOUT-002", "warning", "400", "http.Server without ReadHeaderTimeout (Slowloris)", br#"http\.Server\s*\{"#),
            ("GO-MD5-003", "warning", "327", "md5 for credential digest", br#"crypto/md5"#),
            ("GO-SQLI-004", "error", "89", "SQL built with fmt.Sprintf", br#"fmt\.Sprintf\s*\(\s*['"`]?\s*(SELECT|INSERT|UPDATE|DELETE)"#),
            ("GO-EXEC-005", "warning", "78", "sh -c composition from variables", br#"exec\.Command\s*\(\s*"sh",\s*"-c""#),
        ]),
    })
}

fn ext_lang(ext: &str) -> Option<&'static str> {
    Some(match ext.to_ascii_lowercase().as_str() {
        "php" | "inc" | "phtml" => "php",
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => "ts_js",
        "rb" | "erb" | "gemspec" => "ruby",
        "go" => "go",
        _ => return None,
    })
}

fn collect_files(root: &Path, skip: &HashMap<String, ()>, out: &mut Vec<(PathBuf, &'static str)>) -> std::io::Result<()> {
    let mut entries = fs::read_dir(root)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        let kind = e.file_type()?;
        if kind.is_symlink() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,
                format!("linked input: {}", p.display())));
        }
        if kind.is_dir() {
            if skip.contains_key(&name) { continue; }
            collect_files(&p, skip, out)?;
        } else if let Some(ext) = p.extension().and_then(|x| x.to_str()) {
            if let Some(lang) = ext_lang(ext) {
                if !kind.is_file() {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput,
                        format!("nonregular input: {}", p.display())));
                }
                out.push((p, lang));
            }
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (root, exclude=None))]
fn scan_tree_py(py: Python<'_>, root: String, exclude: Option<Vec<String>>) -> PyResult<Py<PyDict>> {
    let rpath = PathBuf::from(&root);
    if !rpath.is_dir() {
        return Err(PyValueError::new_err(format!("not a directory: {root}")));
    }
    let mut skip: HashMap<String, ()> = ["node_modules",".git","dist","build","vendor",
        ".venv","__pycache__",".factory"]
        .iter().map(|s| (s.to_string(), ())).collect();
    if let Some(ex) = &exclude {
        for e in ex { skip.insert(e.trim_matches('/').to_string(), ()); }
    }
    let mut files: Vec<(PathBuf, &str)> = Vec::new();
    collect_files(&rpath, &skip, &mut files)?;
    let omitted = PyList::empty(py);

    let all_rules = rules();
    let findings = PyList::empty(py);
    let mut count = 0usize;
    for (path, lang) in &files {
        let rel = path.strip_prefix(&rpath).unwrap_or(path).to_string_lossy().replace('\\', "/");
        let text = match fs::read_to_string(path) {
            Ok(t) if !t.contains('\0') => Ok(t),
            Ok(_) => Err("binary"),
            Err(e) => Err(match e.kind() {
                std::io::ErrorKind::InvalidData => "encoding",
                std::io::ErrorKind::PermissionDenied => "permission",
                std::io::ErrorKind::NotFound => "missing",
                _ => "read_error",
            }),
        };
        let text = match text {
            Ok(text) => text,
            Err(code) => {
                let row = PyDict::new(py);
                row.set_item("path", rel)?;
                row.set_item("reason_code", code)?;
                omitted.append(row)?;
                continue;
            }
        };
        let lang_rules = &all_rules.iter().find(|(l, _)| l == lang).unwrap().1;
        'lines: for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            for rule in lang_rules.iter() {
                if rule.re.is_match(line) {
                    let snip: String = line.trim().chars().take(240).collect();
                    let evidence = format!("{rel}:{ln}:{id}:{snip}", ln = i + 1, id = rule.rule_id);
                    let digest = Sha256::digest(evidence.as_bytes());
                    let d = PyDict::new(py);
                    d.set_item("rule_id", rule.rule_id)?;
                    d.set_item("level", rule.severity)?;
                    d.set_item("cwe", rule.cwe)?;
                    d.set_item("message", rule.message)?;
                    d.set_item("uri", rel.clone())?;
                    d.set_item("line", (i + 1) as i64)?;
                    d.set_item("snippet", snip)?;
                    d.set_item("sha256", format!("{:x}", digest))?;
                    findings.append(d)?;
                    count += 1;
                    continue 'lines;
                }
            }
        }
    }
    let out = PyDict::new(py);
    out.set_item("schema", "factory.security-sensor-findings.v1")?;
    out.set_item("root", root)?;
    out.set_item("files_scanned", files.len() - omitted.len())?;
    out.set_item("omitted", omitted)?;
    out.set_item("finding_count", count)?;
    out.set_item("findings", findings)?;
    out.set_item("engine", "sensors-rs")?;
    Ok(out.unbind())
}

#[pymodule]
fn sensors_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_tree_py, m)?)?;
    m.add("ENGINE", "sensors-rs")?;
    Ok(())
}
