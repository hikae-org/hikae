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

/// The names of a crate and of everything that it takes to build it.
fn dependencies(metadata: &Value, name: &str) -> BTreeSet<String> {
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

    let root = names
        .iter()
        .find_map(|(id, found)| (*found == name).then_some(*id))
        .unwrap_or_else(|| panic!("{name} is missing from the workspace"));
    let mut seen = BTreeSet::from([root]);
    let mut queue = vec![root];
    while let Some(id) = queue.pop() {
        for dep in &edges[id] {
            if seen.insert(dep) {
                queue.push(dep);
            }
        }
    }
    seen.iter().map(|id| names[id].to_owned()).collect()
}

#[test]
fn core_crates_have_no_io_deps() {
    let metadata = metadata();
    for core in CORE_CRATES {
        let mut found = dependencies(&metadata, core);
        found.retain(|name| IO_CRATES.contains(&name.as_str()));
        assert!(found.is_empty(), "{core} depends on {found:?}");
    }
}

#[test]
fn model_does_not_depend_on_the_simulator() {
    let metadata = metadata();
    assert!(dependencies(&metadata, "hikae-sim").contains("hikae-model"));
    assert!(!dependencies(&metadata, "hikae-model").contains("hikae-sim"));
}

/// The reference is a second implementation of the synchronization rules. Comparing it with
/// the first one shows something only if it takes nothing but data types from there.
#[test]
fn reference_uses_only_shared_types() {
    // The directory may be missing: the author of the first implementation works without it.
    let dir = workspace_root().join("crates/sim/src/reference");
    if dir.exists() {
        assert_only_shared_types(&dir);
    }
}

fn assert_only_shared_types(dir: &Path) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            assert_only_shared_types(&path);
        } else {
            let source = fs::read_to_string(&path).expect("source file");
            let found = not_shared(&source);
            assert!(found.is_empty(), "{} has {found:?}", path.display());
        }
    }
}

/// Every mention of the crate `model` that is not a path into one of its shared modules.
/// Lines with nothing but a comment do not count.
fn not_shared(source: &str) -> Vec<String> {
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect();
    let in_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    for (start, _) in code.match_indices("model") {
        let after = &code[start + "model".len()..];
        let before = code[..start].trim_end_matches("hikae_");
        if before.ends_with(in_word) || after.starts_with(in_word) {
            continue;
        }
        if !leads_to_shared_module(after) {
            found.push(code[start..].lines().next().unwrap_or_default().to_owned());
        }
    }
    found
}

/// `path` is what follows the name of the crate.
fn leads_to_shared_module(path: &str) -> bool {
    let Some(path) = path.trim_start().strip_prefix("::") else {
        return false;
    };
    let is_shared = |item: &str| {
        let name = item
            .trim_start()
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next();
        matches!(name, Some("input" | "snapshot"))
    };
    let Some(group) = path.trim_start().strip_prefix('{') else {
        return is_shared(path);
    };
    let mut depth = 0;
    let mut item = 0;
    for (i, c) in group.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ',' | '}' if depth == 0 => {
                // A comma after the last item leaves an empty one.
                if !group[item..i].trim().is_empty() && !is_shared(&group[item..i]) {
                    return false;
                }
                if c == '}' {
                    return true;
                }
                item = i + 1;
            }
            _ => {}
        }
    }
    false
}

#[test]
fn use_of_the_first_implementation_is_noticed() {
    for allowed in [
        "",
        "// model::FolderState is what this is compared with.\n",
        "use model::input::Entry;",
        "use model::snapshot::*;",
        "use model::{input::{Cut, Entry}, snapshot::{self, Order}};",
        "use model::{\n    input::Entry,\n    snapshot::Order,\n};",
        "fn run(inputs: &[model::input::Input]) -> model::snapshot::Snapshot;",
        "let remodel = models + model_count;",
    ] {
        assert_eq!(not_shared(allowed), [""; 0], "{allowed}");
    }
    for refused in [
        "use model::FolderState;",
        "use model::*;",
        "use model::{input::Entry, FolderState};",
        "use model::{input::{Cut, Entry}, state::FolderState};",
        "use model::{\n    FolderState,\n    input::Entry,\n};",
        "use model as other;",
        "use model::{self, input::Entry};",
        "use model::input_queue::Entry;",
        "use ::model :: FolderState;",
        "extern crate model;",
        "use hikae_model::FolderState;",
        "let state = model::FolderState::new(own);",
    ] {
        assert_eq!(not_shared(refused).len(), 1, "{refused}");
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
