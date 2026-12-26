//! Checks the structural rules of the workspace.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use hikae_sim::switched_off;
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
///
/// This stops mistakes and shortcuts. It is not a proof against someone who tries to get
/// around it.
#[test]
fn reference_uses_only_shared_types() {
    let src = workspace_root().join("crates/sim/src");
    let mut found = Vec::new();
    // The directory may be missing: the author of the first implementation works without it.
    if src.join("reference").exists() {
        not_shared_in(&src.join("reference"), &mut found);
    }
    // The reference may use these, so they must not hand on anything else either.
    // `switched_off` only has names and reasons.
    for file in ["story.rs", "scenarios.rs", "random.rs"] {
        let source = fs::read_to_string(src.join(file)).expect("source file");
        found.extend(not_shared(&source, false));
    }
    assert_eq!(found, [""; 0]);
}

/// Other files in the directory, like those of a file manager, are not compiled.
fn not_shared_in(dir: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            not_shared_in(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = fs::read_to_string(&path).expect("source file");
            let is_module_root = path.file_name().is_some_and(|name| name == "mod.rs");
            found.extend(not_shared(&source, !is_module_root));
        }
    }
}

/// Every place that takes something from `model` outside of its shared modules, or that could
/// do so in a roundabout way: through another module of this crate, or from another file.
///
/// `super` leads out of the reference if it is written in `mod.rs` or used twice.
fn not_shared(source: &str, may_use_super: bool) -> Vec<String> {
    let code: String = source
        .lines()
        .filter(|line| !is_only_a_comment(line))
        .flat_map(|line| [line, "\n"])
        .collect();
    let mut found = Vec::new();
    let mut end = 0;
    while let Some(start) = code[end..].find(in_word).map(|i| end + i) {
        let len = code[start..].find(|c| !in_word(c));
        end = len.map_or(code.len(), |len| start + len);
        let (before, after) = (code[..start].trim_end(), code[end..].trim_start());
        let is_fine = match &code[start..end] {
            "model" | "hikae_model" => {
                leads_to(after, |name| ["duty", "input", "snapshot"].contains(&name))
            }
            "crate" => {
                leads_to(after, |name| {
                    let shared = ["reference", "story", "scenarios", "switched_off", "random"];
                    shared.contains(&name)
                }) || (before.ends_with('(') && after.starts_with(')'))
            }
            "super" => may_use_super && leads_to(after, |name| name != "super"),
            "include" => !after.starts_with('!') && !after.starts_with("as "),
            "path" => !after.starts_with('='),
            _ => true,
        };
        if !is_fine {
            found.push(code[start..].lines().next().unwrap_or_default().to_owned());
        }
    }
    found
}

/// A line that begins like a comment can still have code, if a block comment or a string ends
/// in it.
fn is_only_a_comment(line: &str) -> bool {
    line.trim_start().starts_with("//") && !line.contains("*/") && !line.contains('"')
}

fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `path` is what follows the first name of a path. Checks the second name, or if there is a
/// group, the first name of each item.
fn leads_to(path: &str, is_allowed: impl Fn(&str) -> bool) -> bool {
    let Some(path) = path.strip_prefix("::") else {
        return false;
    };
    let is_allowed = |item: &str| {
        let item = item.trim_start();
        !item.starts_with('{') && is_allowed(item.split(|c| !in_word(c)).next().unwrap_or(""))
    };
    let Some(group) = path.trim_start().strip_prefix('{') else {
        return is_allowed(path);
    };
    let mut depth = 0;
    let mut item = 0;
    for (i, c) in group.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ',' | '}' if depth == 0 => {
                // A comma after the last item leaves an empty one.
                if !group[item..i].trim().is_empty() && !is_allowed(&group[item..i]) {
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
        "use model::duty::OnDisk;",
        "use model::{input::{Cut, Entry}, snapshot::{self, Order}};",
        "use model::{\n    input::Entry,\n    snapshot::Order,\n};",
        "fn run(inputs: &[model::input::Input]) -> model::snapshot::Snapshot;",
        "let remodel = models + model_count;",
        "use crate::reference::time;",
        "use crate::{scenarios, story::Story};",
        "pub(crate) fn time() {}",
        "pub(in crate::reference) fn time() {}",
        "use super::*;",
        "use super::{time, tree};",
        "fn time(a: super::Entry, b: super::Entry) {}",
        "include(path);",
    ] {
        assert_eq!(not_shared(allowed, true), [""; 0], "{allowed}");
    }
    for refused in [
        "use model::FolderState;",
        "use model::*;",
        "use model::{input::Entry, FolderState};",
        "use model::{input::{Cut, Entry}, state::FolderState};",
        "use model::{\n    FolderState,\n    input::Entry,\n};",
        "use model::{{FolderState}};",
        "use model as other;",
        "use model::{self, input::Entry};",
        "use model::input_queue::Entry;",
        "use ::model :: FolderState;",
        "use r#model::FolderState;",
        "extern crate model;",
        "extern crate self as sim;",
        "use hikae_model::FolderState;",
        "let state = model::FolderState::new(own);",
        "use crate::compare::FolderState;",
        "use crate::*;",
        "use crate as sim;",
        "use crate::{self as sim};",
        "use crate::{reference::time, compare::FolderState};",
        "use super::super::compare::FolderState;",
        "use super::{super::compare::FolderState};",
        "#[path = \"../../state.rs\"]\nmod state;",
        "#[cfg_attr(all(), path = \"../../state.rs\")]\nmod state;",
        "include!(\"../../state.rs\");",
        "use std::include as paste;",
        "/*\n*/ use model::FolderState;",
        "/*\n// */ use model::FolderState;",
        "let text = \"\n// \"; use model::FolderState;",
    ] {
        assert_ne!(not_shared(refused, true), [""; 0], "{refused}");
    }
    // In `mod.rs`, this is the whole crate.
    assert_ne!(not_shared("use super::*;", false), [""; 0]);
}

#[test]
fn only_source_files_of_the_reference_are_read() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("reference");
    fs::create_dir_all(dir.join("time")).unwrap();
    fs::write(dir.join(".DS_Store"), [0, 0xff, 0xfe]).unwrap();
    fs::write(dir.join("mod.rs"), "mod time;\n").unwrap();
    fs::write(dir.join("time/circle.rs"), "use super::super::Entry;\n").unwrap();
    let mut found = Vec::new();
    not_shared_in(&dir, &mut found);
    assert_eq!(found, ["super::super::Entry;"]);
}

/// The tests that are ignored although nothing is switched off: the file, the name, and the reason.
const NOT_IN_THE_USUAL_RUN: &[(&str, &[&str], &str)] = &[
    (
        "crates/sim/tests/cut_rules.rs",
        &[
            "large_histories_with_two_cuts",
            "large_histories_with_one_cut",
            "large_histories_with_six_entries",
            "large_losses",
            "large_forks",
            "large_circles",
            "large_settled_names",
            "large_raids",
            "large_double_raids",
            "large_losses_of_vouched_entries",
            "large_number_of_long_histories",
        ],
        "takes minutes",
    ),
    (
        "crates/sim/tests/cut_rules.rs",
        &["large_deletions_by_number"],
        "takes long in a debug build",
    ),
    (
        "crates/sim/tests/model.rs",
        &["time_per_entry_hardly_grows"],
        "measures time, so it needs a quiet machine",
    ),
    (
        "tests/adversarial/cuts.rs",
        &["small_entries_do_not_repeat_the_whole_folder"],
        "open: each small entry takes about as long as the whole folder",
    ),
];

/// Every test that is ignored is in one of the two lists, with its reason. So nobody can switch off a
/// test without a word, and what is switched off cannot run after all.
#[test]
fn every_ignored_test_is_listed() {
    let mut ignored = BTreeSet::new();
    for dir in ["crates", "tests", "fuzz"] {
        find_ignored(&workspace_root().join(dir), &mut ignored);
    }
    let row = |file: &str, name: &str, why: &str| [file, name, why].map(str::to_owned);
    let off = switched_off::TESTS.iter();
    let off = off.map(|(file, name, why)| row(file, name, why));
    let long = NOT_IN_THE_USUAL_RUN.iter();
    let long = long.flat_map(|(file, names, why)| names.iter().map(|name| row(file, name, why)));
    assert_eq!(ignored, off.chain(long).collect());
}

/// The file, the name and the reason of every ignored test in this directory.
fn find_ignored(dir: &Path, found: &mut BTreeSet<[String; 3]>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            // Not what a build has put there.
            if path.file_name().is_some_and(|name| name != "target") {
                find_ignored(&path, found);
            }
            continue;
        }
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let source = fs::read_to_string(&path).expect("source file");
        let file = path
            .strip_prefix(workspace_root())
            .expect("in the workspace");
        let file = file.to_str().expect("a plain name").replace('\\', "/");
        for (name, why) in ignored_in(&source) {
            found.insert([file.clone(), name, why]);
        }
    }
}

/// The name and the reason of every test in this source that has `ignore` in an attribute. Without a
/// reason, that is empty. An attribute has to begin its line, as the formatter wants it.
fn ignored_in(source: &str) -> Vec<(String, String)> {
    let source = source.replace("\r\n", "\n");
    let mut found = Vec::new();
    let mut start = 0;
    for line in source.split_inclusive('\n') {
        let at = start;
        start += line.len();
        // There can be several in one line.
        let mut rest = source[at..].trim_start_matches(' ');
        while rest.starts_with("#[") {
            let (attribute, after) = split_attribute(rest);
            rest = after.trim_start_matches(' ');
            if let Some(why) = reason(attribute) {
                let (_, name) = after.split_once("fn ").expect("a test");
                let name = name.split_once('(').expect("a function").0;
                found.push((name.to_owned(), why.to_owned()));
            }
        }
    }
    found
}

/// `None` if the attribute does not have `ignore`.
fn reason(attribute: &str) -> Option<&str> {
    // Every other part is in quotes.
    let mut parts = attribute.split('"');
    while let Some(code) = parts.next() {
        let quoted = parts.next().unwrap_or_default();
        let mut words = code.split(|c: char| !c.is_alphanumeric() && c != '_');
        if words.any(|word| word == "ignore") {
            let has_reason = code.trim_end().ends_with('=');
            return Some(if has_reason { quoted } else { "" });
        }
    }
    None
}

/// The attribute that this text begins with, and what comes after it.
fn split_attribute(text: &str) -> (&str, &str) {
    let mut depth = 0;
    let mut is_quoted = false;
    for (at, c) in text.char_indices() {
        match c {
            '"' => is_quoted = !is_quoted,
            '[' if !is_quoted => depth += 1,
            ']' if !is_quoted => {
                depth -= 1;
                if depth == 0 {
                    return text.split_at(at + 1);
                }
            }
            _ => {}
        }
    }
    panic!("an attribute does not end: {text}");
}

#[test]
fn every_way_to_ignore_a_test_is_noticed() {
    for (source, why) in [
        ("#[test]\n#[ignore]\nfn a() {}", Some("")),
        ("#[ignore]\n#[test]\nfn a() {}", Some("")),
        ("#[test]\r\n#[ignore]\r\nfn a() {}", Some("")),
        ("    #[test] #[ignore]\n    fn a() {}", Some("")),
        (
            "#[test]\n#[ignore = \"why [so]\"]\nfn a() {}",
            Some("why [so]"),
        ),
        ("#[test]\n#[cfg_attr(windows, ignore)]\nfn a() {}", Some("")),
        (
            "#[test]\n#[cfg_attr(\n    target_os = \"linux\",\n    ignore = \"why\"\n)]\nfn a() {}",
            Some("why"),
        ),
        ("#[test]\nfn a() {}", None),
        (
            "#[test]\n#[should_panic(expected = \"ignore\")]\nfn a() {}",
            None,
        ),
        ("// #[ignore]\n#[test]\nfn a() {}", None),
        ("#[test]\nfn ignore() {}", None),
    ] {
        let expected = why.map(|why| ("a".to_owned(), why.to_owned()));
        assert_eq!(ignored_in(source), Vec::from_iter(expected), "{source}");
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
