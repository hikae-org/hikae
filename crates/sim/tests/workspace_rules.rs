//! Checks the structural rules of the workspace.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// Crates that must not reach the disk, the network or the clock.
const CORE_CRATES: [&str; 4] = ["hikae-wire", "hikae-crypto", "hikae-chunker", "hikae-model"];
const IO_CRATES: [&str; 4] = ["tokio", "iroh", "rusqlite", "notify"];

/// The only crates that may opt out of the workspace-wide ban on unsafe code.
const UNSAFE_ALLOWED: [&str; 2] = ["ffi", "fsx"];

/// Built from parts so that this file does not match its own check.
const LINT: &str = concat!("unsafe", "_code");

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate lives in crates/sim")
        .to_path_buf()
}

fn metadata() -> Value {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
        ])
        .current_dir(workspace_root())
        .output()
        .expect("cargo metadata starts");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("cargo metadata prints JSON")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string in cargo metadata")
}

fn list(value: &Value) -> &[Value] {
    value.as_array().expect("an array in cargo metadata")
}

#[test]
fn core_crates_have_no_io_deps() {
    let metadata = metadata();
    let names: BTreeMap<&str, &str> = list(&metadata["packages"])
        .iter()
        .map(|package| (text(&package["id"]), text(&package["name"])))
        .collect();

    // Development dependencies are left out: they never reach a shipped build.
    let edges: BTreeMap<&str, Vec<&str>> = list(&metadata["resolve"]["nodes"])
        .iter()
        .map(|node| {
            let deps = list(&node["deps"])
                .iter()
                .filter(|dep| {
                    list(&dep["dep_kinds"])
                        .iter()
                        .any(|kind| kind["kind"].as_str() != Some("dev"))
                })
                .map(|dep| text(&dep["pkg"]))
                .collect();
            (text(&node["id"]), deps)
        })
        .collect();

    for core in CORE_CRATES {
        let root = names
            .iter()
            .find_map(|(id, name)| (*name == core).then_some(*id))
            .unwrap_or_else(|| panic!("{core} is missing from the workspace"));

        let mut seen = BTreeSet::from([root]);
        let mut queue = vec![root];
        while let Some(id) = queue.pop() {
            for dep in &edges[id] {
                if seen.insert(dep) {
                    queue.push(dep);
                }
            }
        }

        let found: Vec<&str> = seen
            .iter()
            .map(|id| names[id])
            .filter(|name| IO_CRATES.contains(name))
            .collect();
        assert!(found.is_empty(), "{core} depends on {found:?}");
    }
}

#[test]
fn unsafe_is_limited_to_two_crates() {
    let root = workspace_root();
    let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("root manifest");
    assert!(
        workspace
            .lines()
            .any(|line| line == format!("{LINT} = \"deny\"")),
        "the workspace does not deny unsafe code"
    );

    let mut packages = vec![root.join("tests")];
    for entry in fs::read_dir(root.join("crates")).expect("crates directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            packages.push(path);
        }
    }

    for package in packages {
        let name = package.file_name().unwrap().to_str().unwrap().to_owned();
        let manifest = fs::read_to_string(package.join("Cargo.toml")).expect("crate manifest");
        assert!(
            manifest
                .replace("\r\n", "\n")
                .contains("[lints]\nworkspace = true"),
            "{name} does not inherit the workspace lints"
        );
        if !UNSAFE_ALLOWED.contains(&name.as_str()) {
            assert_lint_not_mentioned(&package);
        }
    }
}

fn assert_lint_not_mentioned(dir: &Path) {
    // Any mention is rejected: an attribute can be written in too many ways to match them all.
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            assert_lint_not_mentioned(&path);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = fs::read_to_string(&path).expect("source file");
            assert!(!source.contains(LINT), "{} mentions {LINT}", path.display());
        }
    }
}
