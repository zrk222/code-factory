use std::fs;
use std::path::Path;
use std::process::Command;

fn read_doc(base: &Path, name: &str) -> std::io::Result<String> {
    // ruleid: rust.sink-path
    fs::read_to_string(base.join(name))
}

fn read_fixed(base: &Path) -> std::io::Result<String> {
    // ok: rust.sink-path
    let p = base.join("index.html");
    fs::read_to_string("index.html")
}

fn run(tool: &str) {
    // ruleid: rust.sink-command
    let _ = Command::new(tool).status();
}
