//! Gives every node of one folder a name of its own.

use std::collections::{BTreeMap, BTreeSet};

use wire::{DeviceId, Hash32, Manifest, NodeId, NodeKind};

use super::NameRules;
use crate::snapshot::{NodeView, OpId, VersionView};

/// The part of a device name that is used in the name of a copy, in bytes. The rest of the name
/// needs some room too.
const MAX_DEVICE_BYTES: usize = 64;

/// A file, a folder or a symbolic link as it is on the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// No other name in this folder is the same for the file system.
    pub name: String,
    /// The name of the node, the same on all devices. A file that nothing creates or moves has
    /// none, so this is the beginning of its ID.
    pub original: String,
    /// The nodes that are shown as this one. The first was created before the others: an edit
    /// goes to it and deletes the others. To see what is in a folder, pass all of them to
    /// [`FolderState::list`](crate::FolderState::list).
    pub nodes: Vec<NodeId>,
    /// `None` for a folder.
    pub version: Option<OpId>,
    /// One more version of the first node, which is also shown under another name.
    pub is_conflict_copy: bool,
    /// Why the name has the ID of the first node in it. `None` for a conflict copy, and for a file
    /// that has no other name than its ID.
    pub suffix: Option<Suffix>,
}

/// Why a name cannot stay as it is. If there are several reasons, the first one in this list is
/// given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suffix {
    /// The program keeps its own files under this name. Nobody has a reason to give it to another
    /// node, so the user has to know, and nothing else tells about it.
    ServiceFolder,
    /// The node has no parent and is shown in the root. There is also a
    /// [message](crate::snapshot::Notice::NoParent) about it.
    NoParent,
    /// The file system does not allow the name.
    NotAllowed,
    /// The file system takes the name for the one of another node.
    Taken,
}

/// Does the work of [`FolderState::list`](crate::FolderState::list), which describes the rules.
///
/// Set `in_root` for the root. A node in `children` with another parent is shown there because
/// nothing creates this parent. A node that was created always needs a
/// [`place`](NodeView::place) here, even if it lies nowhere: this is the only way to know its name.
pub(super) fn arrange(
    children: &[NodeView],
    in_root: bool,
    rules: &NameRules,
    device: &dyn Fn(DeviceId) -> String,
) -> Vec<Shown> {
    let mut items = items(children, in_root, &|id| {
        let mut name = rules.clean(&device(id));
        name.truncate(name.floor_char_boundary(MAX_DEVICE_BYTES));
        name
    });
    let mut taken = BTreeSet::new();
    // First the names that users gave.
    for item in &mut items {
        let name = &item.shown.original;
        item.shown.suffix = match item.mark {
            Mark::Nameless | Mark::Copy(_) => None,
            _ if in_root && rules.is_service_folder(name) => Some(Suffix::ServiceFolder),
            Mark::Always => Some(Suffix::NoParent),
            Mark::IfNeeded if !rules.allow(name) => Some(Suffix::NotAllowed),
            Mark::IfNeeded if !taken.insert(rules.key(name)) => Some(Suffix::Taken),
            Mark::IfNeeded => {
                item.shown.name.clone_from(name);
                None
            }
        };
    }
    for item in &mut items {
        if item.shown.name.is_empty() {
            let free = item
                .generated_names(rules)
                .find(|name| taken.insert(rules.key(name)));
            item.shown.name = free.expect("there is always one more name");
        }
    }
    let mut shown: Vec<Shown> = items.into_iter().map(|item| item.shown).collect();
    shown.sort_unstable_by(|one, other| one.name.cmp(&other.name));
    shown
}

/// Something that needs a name.
struct Item {
    /// The name is still empty.
    shown: Shown,
    mark: Mark,
}

/// What is added to the name.
enum Mark {
    /// The ID of the node, if something is wrong with the name.
    IfNeeded,
    /// The ID of the node.
    Always,
    /// There is no name, only the ID of the node.
    Nameless,
    /// The device that wrote this version, and the hash of its entry.
    Copy(String),
}

/// Puts together what is shown as one. The result begins with those that were created first.
fn items(children: &[NodeView], in_root: bool, device: &dyn Fn(DeviceId) -> String) -> Vec<Item> {
    let mut children: Vec<&NodeView> = children.iter().filter(|node| node.shown).collect();
    // Without a `Create` nobody knows the order. Versions come and go, so only the ID is left.
    children.sort_unstable_by_key(|node| (node.created.is_none(), node.created, node.id));

    let mut items: Vec<Item> = Vec::new();
    let mut known = BTreeMap::new();
    for node in children {
        let (original, mark) = own_name(node, in_root);
        let item = |version: Option<&VersionView>, mark, is_conflict_copy| Item {
            shown: Shown {
                name: String::new(),
                original: original.clone(),
                nodes: vec![node.id],
                version: version.map(|version| version.id),
                is_conflict_copy,
                suffix: None,
            },
            mark,
        };

        let mut seen = BTreeSet::new();
        let versions = node.versions.iter().filter_map(with_contents);
        let mut versions = versions.filter(|(_, contents)| seen.insert(contents.clone()));
        let (main, contents) = versions.next().unzip();
        let copies = versions.map(|(version, _)| {
            let mark = Mark::Copy(device(version.order.at.device));
            item(Some(version), mark, true)
        });
        let copies: Vec<Item> = copies.collect();

        let no = items.len();
        let first = match mark {
            Mark::IfNeeded => {
                let is_link = node.id.kind() == Some(NodeKind::Symlink);
                let same = (original.clone(), is_link, contents);
                *known.entry(same).or_insert(no)
            }
            _ => no,
        };
        if first < no {
            items[first].shown.nodes.push(node.id);
        } else {
            items.push(item(main, mark, false));
        }
        items.extend(copies);
    }
    items
}

/// The name before anything is added, and what has to be added.
fn own_name(node: &NodeView, in_root: bool) -> (String, Mark) {
    let short_id = || hex(&node.id.0)[..SHORT_ID].to_owned();
    match &node.place {
        Some((parent, name)) if in_root && *parent != NodeId::ROOT => (name.clone(), Mark::Always),
        Some((_, name)) => (name.clone(), Mark::IfNeeded),
        None => (short_id(), Mark::Nameless),
    }
}

/// Equal manifests have equal contents. The size is there only for a manifest in segments.
type Contents = (Option<u64>, Vec<(Hash32, u32)>);

/// `None` for a version of a folder.
fn with_contents(version: &VersionView) -> Option<(&VersionView, Contents)> {
    let (size, chunks) = match &version.file.as_ref()?.manifest {
        Manifest::Inline(chunks) => (None, chunks),
        Manifest::Segmented { segments, size } => (Some(*size), segments),
    };
    let chunks = chunks.iter().map(|chunk| (chunk.id, chunk.len));
    Some((version, (size, chunks.collect())))
}

impl Item {
    /// All names that this one can get, the best one first. They never end.
    fn generated_names(&self, rules: &NameRules) -> impl Iterator<Item = String> {
        let Shown {
            original,
            nodes,
            version,
            ..
        } = &self.shown;
        let ids = match (&self.mark, version) {
            (Mark::Copy(_), Some(OpId { entry, op })) => long_ids(&entry.0, Some(*op)),
            _ => long_ids(&nodes[0].0, None),
        };
        // Folders have no extension.
        let is_file = version.is_some();
        ids.map(move |id| match &self.mark {
            Mark::Nameless => id,
            Mark::Copy(device) => {
                rules.mark(original, &format!(".conflict-{device}-{id}"), is_file)
            }
            Mark::IfNeeded | Mark::Always => rules.mark(original, &format!(".~{id}"), is_file),
        })
    }
}

/// How many digits of an ID are shown, unless more are needed.
const SHORT_ID: usize = 8;

/// The ID with more and more digits, then with the number of the operation, and then with other
/// numbers.
fn long_ids(id: &[u8], op: Option<u16>) -> impl Iterator<Item = String> + use<> {
    let id = hex(id);
    let lengths = std::iter::successors(Some(SHORT_ID), |length| Some(length * 2));
    let digits = lengths.map_while({
        let id = id.clone();
        move |length| id.get(..length).map(str::to_owned)
    });
    let last = op.map_or(id.clone(), |op| format!("{id}-{op}"));
    let with_op = op.map(|_| last.clone());
    digits
        .chain(with_op)
        .chain((2u64..).map(move |no| format!("{last}-{no}")))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use icu_casemap::CaseMapper;
    use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
    use proptest::prelude::*;
    use proptest::sample::select;
    use wire::{ChunkRef, EntryRef, Hash32, Manifest, Mtime, NodeKind};

    use super::*;
    use crate::snapshot::{FileVersion, Order, VersionView};

    const LINUX: NameRules = NameRules::LINUX;
    const MACOS: NameRules = NameRules::MACOS;
    const ANDROID: NameRules = NameRules::ANDROID;
    const WINDOWS: NameRules = NameRules::WINDOWS;
    const ALL: [NameRules; 4] = [LINUX, MACOS, ANDROID, WINDOWS];

    const FILE: u8 = 1;
    const DIR: u8 = 2;
    const LINK: u8 = 3;
    /// Not the root, so it stands for a folder that nothing creates if its children are shown in
    /// the root.
    const SOME_DIR: NodeId = NodeId([DIR; 16]);

    /// The short ID of this node is `id` in hexadecimal digits.
    fn node_id(id: u32, kind: u8) -> NodeId {
        let mut bytes = [0x77; 16];
        bytes[..4].copy_from_slice(&id.to_be_bytes());
        bytes[15] = kind;
        NodeId(bytes)
    }

    fn order(time: u64, entry: Hash32, op: u16) -> Order {
        let at = EntryRef {
            device: DeviceId([0xd1; 32]),
            incarnation: 1,
            seq: time,
        };
        Order {
            time,
            at,
            entry,
            op,
        }
    }

    fn version(order: Order, content: u8) -> VersionView {
        let chunk = ChunkRef {
            id: Hash32([content; 32]),
            len: 1,
        };
        VersionView {
            id: OpId {
                entry: order.entry,
                op: order.op,
            },
            order,
            file: Some(FileVersion {
                manifest: Manifest::Inline(vec![chunk]),
                mtime: Mtime { secs: 0, nanos: 0 },
                exec: false,
            }),
        }
    }

    fn node(id: NodeId, name: &str, time: u64) -> NodeView {
        NodeView {
            id,
            kind: id.kind(),
            created: Some(order(time, Hash32([0; 32]), 0)),
            place: Some((NodeId::ROOT, name.to_owned())),
            versions: vec![],
            shown: true,
        }
    }

    /// A file with these contents, the main one first. The hash of the entry that wrote contents
    /// 0xab begins with `abababab`.
    fn file(id: u32, name: &str, time: u64, contents: &[u8]) -> NodeView {
        let mut node = node(node_id(id, FILE), name, time);
        let versions = (0..).zip(contents);
        let versions = versions.map(|(no, content)| {
            let entry = Hash32([*content; 32]);
            version(order(1000 - no, entry, 1), *content)
        });
        node.versions = versions.collect();
        node
    }

    fn dir(id: u32, name: &str, time: u64) -> NodeView {
        node(node_id(id, DIR), name, time)
    }

    fn device(_: DeviceId) -> String {
        "laptop".to_owned()
    }

    fn names_in(in_root: bool, children: &[NodeView], rules: &NameRules) -> Vec<String> {
        let shown = arrange(children, in_root, rules, &device);
        shown.into_iter().map(|shown| shown.name).collect()
    }

    /// The names in a folder that is not the root.
    fn names(children: &[NodeView], rules: &NameRules) -> Vec<String> {
        names_in(false, children, rules)
    }

    #[test]
    fn long_cyrillic_name_fits_linux() {
        let name = format!("{}.txt", "ж".repeat(200));
        for rules in [LINUX, ANDROID] {
            let shown = arrange(&[file(0x1a2b3c4d, &name, 1, &[1])], false, &rules, &device);
            // 241 bytes are left, and the last one is not enough for another letter.
            let expected = format!("{}.~1a2b3c4d.txt", "ж".repeat(120));
            assert_eq!(shown[0].name, expected);
            assert!(shown[0].name.len() <= 255);
            assert_eq!(shown[0].original, name);
        }
    }

    #[test]
    fn long_cyrillic_name_is_unchanged_on_macos() {
        let name = format!("{}.txt", "ж".repeat(200));
        for rules in [MACOS, WINDOWS] {
            assert_eq!(names(&[file(1, &name, 1, &[1])], &rules), [&*name]);
        }
        let too_long = format!("{}.txt", "ж".repeat(252));
        let short = format!("{}.~1a2b3c4d.txt", "ж".repeat(241));
        let long = [file(0x1a2b3c4d, &too_long, 1, &[1])];
        assert_eq!(names(&long, &MACOS), [&*short]);
    }

    /// A character outside of the first 65 536 takes four bytes, or two units in UTF-16.
    #[test]
    fn long_names_are_cut_between_characters() {
        // Both limits are 255 and all sizes are even, so one byte or unit is always left.
        let emoji = [file(0x1a2b3c4d, &"😀".repeat(200), 1, &[1])];
        let cut = |count| format!("{}.~1a2b3c4d", "😀".repeat(count));
        assert_eq!(names(&emoji, &LINUX), [cut(61)]);
        assert_eq!(names(&emoji, &MACOS), [cut(122)]);
        // `й` as two characters.
        let accents = [file(0x1a2b3c4d, &"и\u{306}".repeat(200), 1, &[1])];
        let cut = format!("{}.~1a2b3c4d", "и\u{306}".repeat(61));
        assert_eq!(names(&accents, &LINUX), [cut]);

        let ascii = [file(0x1a2b3c4d, &"a".repeat(256), 1, &[1])];
        for rules in [LINUX, MACOS, ANDROID] {
            assert_eq!(names(&ascii, &rules)[0].len(), 255);
        }
        let longest = "a".repeat(255);
        for rules in ALL {
            let children = [file(1, &longest, 1, &[1])];
            assert_eq!(names(&children, &rules), [&*longest]);
        }
    }

    #[test]
    fn extension_is_kept_unless_nothing_else_fits() {
        let long = |name: &str| names(&[file(0x1a2b3c4d, name, 1, &[1])], &LINUX);
        let stem = "a".repeat(300);
        let cut = "a".repeat(237);
        assert_eq!(
            long(&format!("{stem}.torrent")),
            [format!("{cut}.~1a2b3c4d.torrent")]
        );
        // The text after this dot leaves no room for the one before it.
        let sentence = format!("No. {}", "b".repeat(300));
        assert_eq!(
            long(&sentence),
            [format!("No. {}.~1a2b3c4d", "b".repeat(241))]
        );
        // Folders have no extension.
        let folder = [dir(0x1a2b3c4d, &format!("{stem}.d"), 1)];
        assert_eq!(
            names(&folder, &LINUX),
            [format!("{}.~1a2b3c4d", "a".repeat(245))]
        );
    }

    #[test]
    fn case_twins_are_separated_only_where_needed() {
        let twins = [
            file(1, "Readme", 1, &[1]),
            file(0x1a2b3c4d, "README", 2, &[2]),
        ];
        assert_eq!(names(&twins, &LINUX), ["README", "Readme"]);
        for rules in [MACOS, ANDROID, WINDOWS] {
            assert_eq!(names(&twins, &rules), ["README.~1a2b3c4d", "Readme"]);
        }
        let twins = [
            file(1, "Привет.TXT", 2, &[1]),
            file(0x1a2b3c4d, "ПРИВЕТ.txt", 1, &[1]),
        ];
        assert_eq!(names(&twins, &LINUX), ["ПРИВЕТ.txt", "Привет.TXT"]);
        for rules in [MACOS, ANDROID, WINDOWS] {
            assert_eq!(
                names(&twins, &rules),
                ["ПРИВЕТ.txt", "Привет.~00000001.TXT"]
            );
        }
    }

    #[test]
    fn folding_is_complete() {
        let twins = [
            (".\u{17f}yncignore", ".syncignore"),
            (".hi\u{212a}ae", ".hikae"),
            ("straße", "strasse"),
            ("STRASSE", "straße"),
            ("ΟΔΟΣ", "οδος"),
            ("ﬁn", "FIN"),
        ];
        for (one, other) in twins {
            let children = [file(1, one, 1, &[1]), file(0x1a2b3c4d, other, 2, &[2])];
            for rules in [MACOS, ANDROID, WINDOWS] {
                let names: BTreeSet<_> = names(&children, &rules).into_iter().collect();
                let second = names.iter().find(|name| *name != one).unwrap();
                assert!(names.contains(one), "{names:?}");
                assert!(second.contains(".~1a2b3c4d"), "{names:?}");
            }
            let names: BTreeSet<_> = names(&children, &LINUX).into_iter().collect();
            assert_eq!(names, BTreeSet::from([one.to_owned(), other.to_owned()]));
        }
        // In Turkish these are two letters, and no file system takes them for one.
        let turkish = [file(1, "ı", 1, &[1]), file(2, "i", 2, &[2])];
        for rules in ALL {
            assert_eq!(names(&turkish, &rules), ["i", "ı"]);
        }
    }

    #[test]
    fn nfc_and_nfd_twins_are_separated() {
        let (nfc, nfd) = ("\u{439}.txt", "\u{438}\u{306}.txt");
        let twins = [file(1, nfc, 1, &[1]), file(0x1a2b3c4d, nfd, 2, &[2])];
        for rules in [LINUX, WINDOWS] {
            assert_eq!(names(&twins, &rules), [nfd, nfc]);
        }
        for rules in [MACOS, ANDROID] {
            let suffix = "\u{438}\u{306}.~1a2b3c4d.txt";
            assert_eq!(names(&twins, &rules), [suffix, nfc]);
        }
        // Different case and different form at once.
        let twins = [
            file(1, "\u{419}", 1, &[1]),
            file(0x1a2b3c4d, nfd.trim_end_matches(".txt"), 2, &[2]),
        ];
        let suffix = "\u{438}\u{306}.~1a2b3c4d";
        assert_eq!(names(&twins, &MACOS), ["\u{419}", suffix]);
        assert_eq!(names(&twins, &WINDOWS), ["\u{419}", "\u{438}\u{306}"]);
        // The iota below has to move behind the other mark before it becomes a letter.
        let twins = [
            file(1, "\u{3b1}\u{345}\u{323}", 1, &[1]),
            file(0x1a2b3c4d, "\u{391}\u{323}\u{345}", 2, &[2]),
        ];
        assert_eq!(names(&twins, &MACOS)[0], "\u{391}\u{323}\u{345}.~1a2b3c4d");
    }

    /// The kernel of Android leaves these characters out when it compares names.
    #[test]
    fn invisible_characters_do_not_count_on_android() {
        let twins = [
            ("a.txt", "a\u{200b}.txt"),
            ("👩\u{200d}💻", "👩💻"),
            ("❤", "❤\u{fe0f}"),
            ("co\u{ad}op", "coop"),
            ("\u{feff}a", "a"),
            ("a", "a\u{e0061}"),
            // The character comes between the letter and its accent.
            ("\u{439}", "\u{438}\u{200b}\u{306}"),
            ("STRASSE\u{2060}", "straße"),
        ];
        for (one, other) in twins {
            let children = [file(1, one, 1, &[1]), file(0x1a2b3c4d, other, 2, &[2])];
            let shown: BTreeSet<_> = names(&children, &ANDROID).into_iter().collect();
            assert!(shown.contains(one) && !shown.contains(other), "{shown:?}");
            for rules in [LINUX, MACOS, WINDOWS] {
                if one.contains("STRASSE") || one == "\u{439}" {
                    continue;
                }
                let shown: BTreeSet<_> = names(&children, &rules).into_iter().collect();
                assert_eq!(shown, BTreeSet::from([one.to_owned(), other.to_owned()]));
            }
        }
        // An invisible character between two accents keeps their order, so these are two names.
        let accents = [
            file(1, "a\u{301}\u{200b}\u{323}", 1, &[1]),
            file(2, "a\u{323}\u{301}", 2, &[2]),
        ];
        assert!(
            names(&accents, &ANDROID)
                .iter()
                .all(|name| !name.contains('~'))
        );

        // Without these characters nothing is left, or the folder itself or the one above it.
        for name in ["\u{200b}", ".\u{200b}", "\u{200d}..", ".\u{fe0f}."] {
            let children = [file(0x1a2b3c4d, name, 1, &[1])];
            let shown = names(&children, &ANDROID);
            assert!(shown[0].contains(".~1a2b3c4d"), "{shown:?}");
            for rules in [LINUX, MACOS] {
                assert_eq!(names(&children, &rules), [name]);
            }
        }
    }

    /// Whether the iota below a letter becomes a letter before the accents are put in order or after
    /// it. APFS takes these names for two, the kernel of Android for one.
    #[test]
    fn accents_are_put_in_order_as_the_file_system_does_it() {
        for (one, other) in [
            ("\u{1fb3}\u{301}", "\u{3b1}\u{3af}"),
            ("\u{1fbc}\u{301}", "\u{391}\u{38a}"),
            ("\u{3b1}\u{345}\u{301}.txt", "\u{3b1}\u{3b9}\u{301}.TXT"),
        ] {
            let twins = [file(1, one, 1, &[1]), file(0x1a2b3c4d, other, 2, &[2])];
            let suffixes = |rules| {
                let shown = arrange(&twins, false, &rules, &device);
                shown
                    .iter()
                    .filter(|shown| shown.suffix == Some(Suffix::Taken))
                    .count()
            };
            assert_eq!(suffixes(ANDROID), 1, "{one:?}, {other:?}");
            for rules in [LINUX, MACOS, WINDOWS] {
                let is_one_name = rules == WINDOWS && other.ends_with("TXT");
                assert_eq!(
                    suffixes(rules),
                    usize::from(is_one_name),
                    "{one:?}, {other:?}"
                );
            }
        }
        // Here only APFS takes the names for one: the mark below comes first for it.
        let twins = [
            file(1, "\u{3b1}\u{345}\u{323}", 1, &[1]),
            file(2, "\u{3b1}\u{323}\u{345}", 2, &[2]),
        ];
        assert_eq!(names(&twins, &MACOS).concat().matches('~').count(), 1);
        assert_eq!(names(&twins, &ANDROID).concat().matches('~').count(), 0);
    }

    /// The list for the tests is written down by hand, so this shows that no character is missing.
    #[test]
    fn all_invisible_characters_are_known() {
        for c in '\0'..=char::MAX {
            let is_ignored = ANDROID.key(&format!("a{c}")) == "a";
            assert_eq!(is_ignored, is_invisible(c), "{c:?}");
        }
    }

    #[test]
    fn two_folders_become_one() {
        let twins = [dir(2, "Docs", 3), dir(1, "Docs", 5), dir(3, "Docs", 4)];
        for rules in ALL {
            let shown = arrange(&twins, true, &rules, &device);
            let expected = Shown {
                name: "Docs".to_owned(),
                original: "Docs".to_owned(),
                nodes: [2, 3, 1].map(|id| node_id(id, DIR)).to_vec(),
                version: None,
                is_conflict_copy: false,
                suffix: None,
            };
            assert_eq!(shown, [expected]);
        }

        let twins = [
            dir(1, "Docs", 1),
            dir(0x1a2b3c4d, "docs", 2),
            dir(3, "docs", 3),
        ];
        assert_eq!(names(&twins, &LINUX), ["Docs", "docs"]);
        let shown = arrange(&twins, true, &MACOS, &device);
        assert_eq!(names(&twins, &MACOS), ["Docs", "docs.~1a2b3c4d"]);
        // Equal bytes are still one folder.
        assert_eq!(shown[1].nodes, [0x1a2b3c4d, 3].map(|id| node_id(id, DIR)));
    }

    #[test]
    fn equal_files_become_one() {
        let files = [file(1, "a.txt", 5, &[7]), file(2, "a.txt", 3, &[7])];
        for rules in ALL {
            let shown = arrange(&files, true, &rules, &device);
            let expected = Shown {
                name: "a.txt".to_owned(),
                original: "a.txt".to_owned(),
                nodes: [2, 1].map(|id| node_id(id, FILE)).to_vec(),
                version: Some(files[1].versions[0].id),
                is_conflict_copy: false,
                suffix: None,
            };
            assert_eq!(shown, [expected]);
        }

        // The second and the third have the same path too, so they are one file as well.
        let files = [
            file(1, "a.txt", 1, &[7]),
            file(0x1a2b3c4d, "a.txt", 2, &[8]),
            file(3, "a.txt", 3, &[8]),
        ];
        let shown = arrange(&files, true, &LINUX, &device);
        assert_eq!(names(&files, &LINUX), ["a.txt", "a.~1a2b3c4d.txt"]);
        assert_eq!(shown[1].nodes, [0x1a2b3c4d, 3].map(|id| node_id(id, FILE)));

        // The names only look the same, so these are two files.
        let files = [
            file(1, "a.txt", 1, &[7]),
            file(0x1a2b3c4d, "A.txt", 2, &[7]),
        ];
        assert_eq!(names(&files, &MACOS), ["A.~1a2b3c4d.txt", "a.txt"]);
    }

    #[test]
    fn manifests_are_compared_as_a_whole() {
        let chunk = |len| ChunkRef {
            id: Hash32([7; 32]),
            len,
        };
        let segmented = |size| Manifest::Segmented {
            segments: vec![chunk(1)],
            size,
        };
        let different = [
            [segmented(1), segmented(2)],
            [
                Manifest::Inline(vec![chunk(1)]),
                Manifest::Inline(vec![chunk(2)]),
            ],
            [Manifest::Inline(vec![chunk(1)]), segmented(1)],
            [
                Manifest::Inline(vec![chunk(1)]),
                Manifest::Inline(vec![chunk(1), chunk(1)]),
            ],
        ];
        for [one, other] in different {
            let with = |manifests: [&Manifest; 2]| {
                let mut files = [file(1, "a", 1, &[7]), file(0x1a2b3c4d, "a", 2, &[7])];
                for (file, manifest) in files.iter_mut().zip(manifests) {
                    file.versions[0].file.as_mut().unwrap().manifest = manifest.clone();
                }
                names(&files, &LINUX)
            };
            assert_eq!(with([&one, &other]), ["a", "a.~1a2b3c4d"]);
            assert_eq!(with([&one, &one]), ["a"]);
            assert_eq!(with([&other, &other]), ["a"]);

            // The same for two versions of one file.
            let mut conflict = file(1, "a", 1, &[7, 0xab]);
            for (version, manifest) in conflict.versions.iter_mut().zip([one, other]) {
                version.file.as_mut().unwrap().manifest = manifest;
            }
            let expected = ["a", "a.conflict-laptop-abababab"];
            assert_eq!(names(&[conflict], &LINUX), expected);
        }
    }

    #[test]
    fn file_and_link_do_not_become_one() {
        // The target of the link is the same as the contents of the file.
        let mut link = file(0, "a", 2, &[7]);
        link.id = node_id(0x1a2b3c4d, LINK);
        link.kind = Some(NodeKind::Symlink);
        assert_eq!(
            names(&[link.clone(), file(1, "a", 1, &[7])], &LINUX),
            ["a", "a.~1a2b3c4d"]
        );
        // The ID tells the kind even if nothing creates the node.
        link.kind = None;
        link.created = None;
        let mut file = file(1, "a", 1, &[7]);
        file.kind = None;
        file.created = None;
        assert_eq!(names(&[link, file], &LINUX), ["a", "a.~1a2b3c4d"]);
    }

    #[test]
    fn only_main_versions_of_equal_files_are_compared() {
        let files = [
            file(1, "a.txt", 1, &[7, 0xaa]),
            file(2, "a.txt", 2, &[7, 0xbb]),
        ];
        let shown = arrange(&files, true, &LINUX, &device);
        let nodes = |no: usize| shown[no].nodes.clone();
        assert_eq!(
            names(&files, &LINUX),
            [
                "a.conflict-laptop-aaaaaaaa.txt",
                "a.conflict-laptop-bbbbbbbb.txt",
                "a.txt"
            ]
        );
        assert_eq!(nodes(0), [node_id(1, FILE)]);
        assert_eq!(nodes(1), [node_id(2, FILE)]);
        assert_eq!(nodes(2), [1, 2].map(|id| node_id(id, FILE)));

        let files = [
            file(1, "a.txt", 1, &[7, 0xaa]),
            file(0x1a2b3c4d, "a.txt", 2, &[0xaa, 7]),
        ];
        assert_eq!(
            names(&files, &LINUX),
            [
                "a.conflict-laptop-07070707.txt",
                "a.conflict-laptop-aaaaaaaa.txt",
                "a.txt",
                "a.~1a2b3c4d.txt"
            ]
        );
    }

    #[test]
    fn file_and_folder_with_one_name() {
        let named = |file_time, dir_time| {
            let children = [
                file(0xf1f1f1f1, "a.d", file_time, &[1]),
                dir(0xd1d1d1d1, "a.d", dir_time),
            ];
            let shown = arrange(&children, true, &LINUX, &device);
            let named = shown.into_iter().map(|shown| (shown.name, shown.nodes[0]));
            named.collect::<Vec<_>>()
        };
        let (file, dir) = (node_id(0xf1f1f1f1, FILE), node_id(0xd1d1d1d1, DIR));
        let expected = [("a.d".to_owned(), file), ("a.d.~d1d1d1d1".to_owned(), dir)];
        assert_eq!(named(1, 2), expected);
        let expected = [("a.d".to_owned(), dir), ("a.~f1f1f1f1.d".to_owned(), file)];
        assert_eq!(named(2, 1), expected);
    }

    #[test]
    fn nodes_without_create_come_last() {
        let mut early = file(1, "a", 1, &[1]);
        early.created = None;
        let mut other = file(2, "a", 1, &[2]);
        other.created = None;
        let children = [other, early, file(3, "a", 9, &[3])];
        assert_eq!(
            names(&children, &LINUX),
            ["a", "a.~00000001", "a.~00000002"]
        );
        assert_eq!(names(&children[..2], &LINUX), ["a", "a.~00000002"]);
    }

    #[test]
    fn conflict_copy_has_device_and_id() {
        let device = |id: DeviceId| {
            assert_eq!(id, DeviceId([0xd1; 32]));
            "Мой ноутбук".to_owned()
        };
        for (name, copy) in [
            ("a.txt", "a.conflict-Мой ноутбук-abababab.txt"),
            (".bashrc", ".bashrc.conflict-Мой ноутбук-abababab"),
            (
                "archive.tar.gz",
                "archive.tar.conflict-Мой ноутбук-abababab.gz",
            ),
            ("Makefile", "Makefile.conflict-Мой ноутбук-abababab"),
            ("..a", "..conflict-Мой ноутбук-abababab.a"),
        ] {
            let conflict = file(1, name, 1, &[1, 0xab]);
            for rules in ALL {
                let mut shown = arrange(std::slice::from_ref(&conflict), true, &rules, &device);
                shown.sort_by_key(|shown| shown.is_conflict_copy);
                let nodes = vec![node_id(1, FILE)];
                let main = Shown {
                    name: name.to_owned(),
                    original: name.to_owned(),
                    nodes,
                    version: Some(conflict.versions[0].id),
                    is_conflict_copy: false,
                    suffix: None,
                };
                let copy = Shown {
                    name: copy.to_owned(),
                    version: Some(conflict.versions[1].id),
                    is_conflict_copy: true,
                    ..main.clone()
                };
                assert_eq!(shown, [main, copy]);
            }
        }
    }

    #[test]
    fn equal_versions_are_shown_once() {
        // Contents 2 come from two entries, and contents 1 from two more.
        let mut conflict = file(1, "a", 1, &[1, 2, 2, 1]);
        for (no, version) in conflict.versions.iter_mut().enumerate() {
            let hash = Hash32([0xa0 + no as u8; 32]);
            version.order.entry = hash;
            version.id.entry = hash;
        }
        let shown = names(&[conflict], &LINUX);
        assert_eq!(shown, ["a", "a.conflict-laptop-a1a1a1a1"]);
    }

    #[test]
    fn device_name_cannot_break_the_path() {
        let copy = |name: &str, rules| {
            let conflict = [file(1, "a.txt", 1, &[1, 0xab])];
            let shown = arrange(&conflict, true, &rules, &|_| name.to_owned());
            shown[0].name.clone()
        };
        assert_eq!(copy("a/../b\0", LINUX), "a.conflict-a_.._b_-abababab.txt");
        assert_eq!(copy("Bob: PC?", MACOS), "a.conflict-Bob: PC?-abababab.txt");
        for rules in [ANDROID, WINDOWS] {
            assert_eq!(copy("Bob: PC?", rules), "a.conflict-Bob_ PC_-abababab.txt");
        }
        let long = "ж".repeat(1000);
        for rules in ALL {
            let expected = format!("a.conflict-{}-abababab.txt", "ж".repeat(32));
            assert_eq!(copy(&long, rules), expected);
        }
    }

    /// Three branches of one log: the device and the number of the entry are the same.
    #[test]
    fn copies_from_two_branches_differ() {
        let mut conflict = file(1, "a.txt", 1, &[0xcc, 0xbb, 0xaa]);
        for version in &mut conflict.versions {
            version.order.time = 3;
            version.order.at.seq = 2;
        }
        for rules in ALL {
            assert_eq!(
                names(&[conflict.clone()], &rules),
                [
                    "a.conflict-laptop-aaaaaaaa.txt",
                    "a.conflict-laptop-bbbbbbbb.txt",
                    "a.txt"
                ]
            );
        }
    }

    #[test]
    fn short_id_names_the_right_thing() {
        let mut nameless = file(0x3c3c3c3c, "", 4, &[3, 0xcd]);
        nameless.created = None;
        nameless.kind = None;
        nameless.place = None;
        let children = [
            file(0x1a1a1a1a, "a", 1, &[1, 0xab]),
            file(0x2b2b2b2b, "a", 2, &[2]),
            nameless,
        ];
        let shown = arrange(&children, true, &LINUX, &device);
        assert_eq!(
            names_in(true, &children, &LINUX),
            [
                "3c3c3c3c",
                "3c3c3c3c.conflict-laptop-cdcdcdcd",
                "a",
                "a.conflict-laptop-abababab",
                "a.~2b2b2b2b"
            ]
        );
        assert_eq!(shown[0].original, "3c3c3c3c");
        assert_eq!(shown[1].original, "3c3c3c3c");
    }

    #[test]
    fn generated_name_does_not_hide_a_real_file() {
        let real = [
            "a.~2b2b2b2b.txt",
            "a.conflict-laptop-abababab.txt",
            "3c3c3c3c",
        ];
        let mut nameless = file(0x3c3c3c3c, "", 4, &[3]);
        nameless.created = None;
        nameless.place = None;
        let children = [
            file(1, "a.txt", 1, &[1, 0xab]),
            file(0x2b2b2b2b, "a.txt", 2, &[2]),
            nameless,
            // The real files are newer.
            file(5, real[0], 5, &[5]),
            file(6, real[1], 6, &[6]),
            file(7, real[2], 7, &[7]),
        ];
        for rules in ALL {
            let shown = arrange(&children, true, &rules, &device);
            let name_of = |id: u32, is_copy| {
                let mut shown = shown.iter();
                let id = node_id(id, FILE);
                let shown =
                    shown.find(|shown| shown.nodes[0] == id && shown.is_conflict_copy == is_copy);
                shown.unwrap().name.clone()
            };
            assert_eq!([5, 6, 7].map(|id| name_of(id, false)), real);
            assert_eq!(name_of(0x2b2b2b2b, false), "a.~2b2b2b2b77777777.txt");
            assert_eq!(name_of(1, true), "a.conflict-laptop-abababababababab.txt");
            assert_eq!(name_of(0x3c3c3c3c, false), "3c3c3c3c77777777");
        }
    }

    /// Whatever the user calls the other files, there is always one more name.
    #[test]
    fn longer_ids_never_run_out() {
        let mut children = vec![file(1, "a", 1, &[1, 0xab]), file(0x2b2b2b2b, "a", 2, &[2])];
        let id = "2b2b2b2b7777777777777777777777";
        let node_ids = [
            "2b2b2b2b",
            "2b2b2b2b77777777",
            "2b2b2b2b777777777777777777777701",
            "2b2b2b2b777777777777777777777701-2",
            "2b2b2b2b777777777777777777777701-3",
        ];
        assert!(node_ids[2].starts_with(id));
        let hash = "ab".repeat(32);
        let hashes = [
            hash[..8].to_owned(),
            hash[..16].to_owned(),
            hash[..32].to_owned(),
            hash.clone(),
            format!("{hash}-1"),
            format!("{hash}-1-2"),
        ];
        let mut no = 10;
        for (node_id, hash) in node_ids.iter().zip(&hashes) {
            let expected = [
                "a".to_owned(),
                format!("a.conflict-laptop-{hash}"),
                format!("a.~{node_id}"),
            ];
            let names = names(&children, &LINUX);
            assert!(
                expected.iter().all(|name| names.contains(name)),
                "{names:?}"
            );
            for name in &expected[1..] {
                children.push(file(no, name, no.into(), &[9]));
                no += 1;
            }
        }
        assert!(names(&children, &LINUX).contains(&format!("a.conflict-laptop-{}", hashes[5])));
    }

    #[test]
    fn second_conflict_with_the_same_id_is_shown() {
        // The first two begin with the same digits, the last two come from one entry.
        let mut conflict = file(1, "a", 1, &[1, 2, 3, 4]);
        let mut hash = [0xab; 32];
        let hashes = [[0; 32], hash, {
            hash[7] = 0;
            hash
        }];
        for (no, version) in conflict.versions.iter_mut().enumerate() {
            let entry = Hash32(hashes[no.min(2)]);
            version.order.entry = entry;
            version.id = OpId {
                entry,
                op: no as u16,
            };
            version.order.op = no as u16;
        }
        let copy = |id: &str| format!("a.conflict-laptop-{id}");
        let expected = [
            "a".to_owned(),
            copy("abababab"),
            copy("ababababababab00"),
            copy("ababababababab00abababababababab"),
        ];
        assert_eq!(names(&[conflict], &LINUX), expected);

        // Nodes with IDs that begin with the same digits.
        let mut twin = file(0x1a2b3c4d, "a", 3, &[2]);
        twin.id.0[14] = 0;
        let children = [twin, file(1, "a", 1, &[1]), file(0x1a2b3c4d, "a", 2, &[3])];
        assert_eq!(
            names(&children, &LINUX),
            ["a", "a.~1a2b3c4d", "a.~1a2b3c4d77777777"]
        );
    }

    #[test]
    fn service_folder_name_is_never_used() {
        for name in [".hikae", ".HIKAE", ".hi\u{212a}ae"] {
            for rules in ALL {
                let suffix = [format!("{name}.~1a2b3c4d")];
                let nodes = [dir(0x1a2b3c4d, name, 1), file(0x1a2b3c4d, name, 1, &[1])];
                for node in nodes {
                    let node = [node];
                    assert_eq!(names_in(true, &node, &rules), suffix);
                    assert_eq!(names_in(false, &node, &rules), [name]);
                }
            }
        }
        let other = [dir(1, ".hikae2", 1), dir(2, "hikae", 1)];
        assert_eq!(names_in(true, &other, &LINUX), [".hikae2", "hikae"]);
        // The contents of several such folders are still put together.
        let twins = [dir(2, ".hikae", 1), dir(1, ".hikae", 2)];
        assert_eq!(names_in(true, &twins, &LINUX), [".hikae.~00000002"]);
    }

    /// Some file systems leave out the invisible characters, HFS+ on a Mac among them.
    #[test]
    fn service_folder_name_cannot_be_hidden() {
        for name in [
            ".hi\u{200d}kae",
            ".hikae\u{feff}",
            "\u{200b}.HIKAE",
            ".hi\u{ad}\u{212a}ae",
        ] {
            for rules in ALL {
                let node = [dir(0x1a2b3c4d, name, 1)];
                let suffix = [format!("{name}.~1a2b3c4d")];
                assert_eq!(names_in(true, &node, &rules), suffix);
                assert_eq!(names_in(false, &node, &rules), [name]);
            }
        }
    }

    /// NTFS gives `.hikae` a second name, and both open the same folder.
    #[test]
    fn short_names_of_the_service_folder_are_reserved_on_windows() {
        let reserved = [
            "HIKAE~1",
            "hikae~2",
            "Hikae~10",
            "hi\u{212a}ae~1",
            "hik\u{200b}ae~1",
            "HI12AB~1",
            "hifFfF~9",
        ];
        for name in reserved {
            let node = [file(0x1a2b3c4d, name, 1, &[1])];
            assert_eq!(
                names_in(true, &node, &WINDOWS),
                [format!("{name}.~1a2b3c4d")]
            );
            assert_eq!(names_in(false, &node, &WINDOWS), [name]);
            for rules in [LINUX, MACOS, ANDROID] {
                assert_eq!(names_in(true, &node, &rules), [name]);
            }
        }
        for name in [
            "hikae~",
            "hikae",
            "hikae~a",
            "hikae~1a",
            "hikae~1~1",
            "xhikae~1",
            "hi12a~1",
            "hi12abc~1",
            "hi12ag~1",
            "hi12ab",
            "ho12ab~1",
            "hikae~1.txt",
        ] {
            let node = [file(1, name, 1, &[1])];
            assert_eq!(names_in(true, &node, &WINDOWS), [name]);
        }
        // The suffix has a dot before it, so it never makes such a name. Here the ID is a number.
        for name in ["hikae", "HI12AB"] {
            let twins = [
                file(1, name, 1, &[1]),
                file(0x1234_5678, &name.to_lowercase(), 2, &[2]),
                file(0x1234_5679, &name.to_uppercase(), 3, &[3]),
            ];
            let names = names_in(true, &twins, &WINDOWS);
            assert_eq!(
                names
                    .iter()
                    .filter(|name| name.contains(".~1234567"))
                    .count(),
                2
            );
            for name in &names {
                assert!(!WINDOWS.is_service_folder(name), "{names:?}");
            }
        }
    }

    #[test]
    fn suffix_has_a_reason() {
        let reasons = |children: &[NodeView], rules| {
            let shown = arrange(children, true, &rules, &device);
            let reasons = shown
                .into_iter()
                .map(|shown| (shown.original, shown.suffix));
            reasons.collect::<BTreeMap<_, _>>()
        };
        let mut homeless = file(5, ".hikae", 5, &[5]);
        homeless.place = Some((SOME_DIR, "homeless".to_owned()));
        let mut nameless = file(6, "", 6, &[6]);
        nameless.place = None;
        nameless.created = None;
        let children = [
            file(1, "a", 1, &[1, 0xab]),
            file(2, "A", 2, &[2]),
            file(3, ".Hikae", 3, &[3]),
            file(4, "a:b", 4, &[4]),
            homeless,
            nameless,
        ];
        let expected = |twin, colon| {
            let reasons = [
                (".Hikae", Some(Suffix::ServiceFolder)),
                ("00000006", None),
                ("A", twin),
                ("a", None),
                ("a:b", colon),
                ("homeless", Some(Suffix::NoParent)),
            ];
            BTreeMap::from(reasons.map(|(name, reason)| (name.to_owned(), reason)))
        };
        let taken = Some(Suffix::Taken);
        assert_eq!(reasons(&children, LINUX), expected(None, None));
        assert_eq!(reasons(&children, MACOS), expected(taken, None));
        let not_allowed = Some(Suffix::NotAllowed);
        assert_eq!(reasons(&children, WINDOWS), expected(taken, not_allowed));

        // A foreign folder is told apart from two files with one name.
        let same = [file(1, "a", 1, &[1]), file(2, "a", 2, &[2])];
        let shown = arrange(&same, true, &LINUX, &device);
        assert_eq!([shown[0].suffix, shown[1].suffix], [None, taken]);
        // Nothing else tells about the name. There is a message about the missing parent anyway.
        let mut homeless = dir(1, ".hikae", 1);
        homeless.place = Some((SOME_DIR, ".hikae".to_owned()));
        for rules in ALL {
            let shown = arrange(&[homeless.clone()], true, &rules, &device);
            assert_eq!(shown[0].name, ".hikae.~00000001");
            assert_eq!(shown[0].suffix, Some(Suffix::ServiceFolder));
        }
        let short = [file(1, "HIKAE~1", 1, &[1])];
        let shown = arrange(&short, true, &WINDOWS, &device);
        assert_eq!(shown[0].suffix, Some(Suffix::ServiceFolder));
    }

    #[test]
    fn windows_names_are_replaced() {
        for (name, shown) in [
            ("CON", "CON_.~1a2b3c4d"),
            ("nul.txt", "nul_.~1a2b3c4d.txt"),
            ("Aux.tar.gz", "Aux_.tar.~1a2b3c4d.gz"),
            ("com1", "com1_.~1a2b3c4d"),
            ("LPT³.x", "LPT³_.~1a2b3c4d.x"),
            ("prn .txt", "prn _.~1a2b3c4d.txt"),
            ("CONIN$", "CONIN$_.~1a2b3c4d"),
            ("a.", "a_.~1a2b3c4d"),
            ("a ", "a_.~1a2b3c4d"),
            ("a. .", "a___.~1a2b3c4d"),
            ("...", "___.~1a2b3c4d"),
            (" ", "_.~1a2b3c4d"),
            ("con.", "con_.~1a2b3c4d"),
        ] {
            let children = [file(0x1a2b3c4d, name, 1, &[1])];
            assert_eq!(names(&children, &WINDOWS), [shown]);
            for rules in [LINUX, MACOS, ANDROID] {
                assert_eq!(names(&children, &rules), [name]);
            }
        }
        for name in [
            "console", "nul_", "com", "com10", "COM0", "lpt", "a.con", " con", ".con", "a. b",
        ] {
            assert_eq!(names(&[file(1, name, 1, &[1])], &WINDOWS), [name]);
        }
        let name = "a:b?\u{1f}\\.t|t";
        let delete = [file(0x1a2b3c4d, "a\u{7f}.txt", 1, &[1])];
        let children = [file(0x1a2b3c4d, name, 1, &[1])];
        for rules in [WINDOWS, ANDROID] {
            assert_eq!(names(&children, &rules), ["a_b___.~1a2b3c4d.t_t"]);
            assert_eq!(names(&delete, &rules), ["a_.~1a2b3c4d.txt"]);
        }
        for rules in [LINUX, MACOS] {
            assert_eq!(names(&delete, &rules), ["a\u{7f}.txt"]);
        }
        for rules in [LINUX, MACOS] {
            assert_eq!(names(&children, &rules), [name]);
        }
        // A copy also begins with the name of a device.
        let conflict = [file(1, "con", 1, &[1, 0xab])];
        let copy = "con_.conflict-laptop-abababab";
        assert_eq!(names(&conflict, &WINDOWS), [copy, "con_.~00000001"]);
        // The name of a device appears only when the rest is cut off.
        let long = format!("con{}x", " ".repeat(300));
        let expected = format!("con{}_.~00000001", " ".repeat(241));
        assert_eq!(names(&[file(1, &long, 1, &[1])], &WINDOWS), [expected]);
    }

    #[test]
    fn homeless_nodes_are_shown_in_the_root() {
        let nowhere = Some((SOME_DIR, "a.txt".to_owned()));
        let mut created = file(1, "", 1, &[1]);
        created.place = nowhere.clone();
        let mut not_created = file(2, "", 0, &[1]);
        not_created.place = nowhere.clone();
        not_created.created = None;
        let mut folder = dir(3, "", 1);
        folder.place = nowhere;
        let mut in_the_root = file(4, "b.txt", 0, &[1]);
        in_the_root.created = None;
        let mut nameless = file(5, "", 0, &[1]);
        nameless.created = None;
        nameless.place = None;
        let children = [created, not_created, folder, in_the_root, nameless];
        for rules in ALL {
            let shown = arrange(&children, true, &rules, &device);
            let shown: Vec<_> = shown
                .iter()
                .map(|shown| (&*shown.name, &*shown.original))
                .collect();
            assert_eq!(
                shown,
                [
                    ("00000005", "00000005"),
                    ("a.txt.~00000003", "a.txt"),
                    ("a.~00000001.txt", "a.txt"),
                    ("a.~00000002.txt", "a.txt"),
                    ("b.txt", "b.txt"),
                ]
            );
        }
    }

    #[test]
    fn hidden_nodes_get_no_name() {
        let mut deleted = file(1, "a", 1, &[]);
        deleted.shown = false;
        let children = [deleted, file(2, "a", 2, &[1])];
        assert_eq!(names(&children, &LINUX), ["a"]);
    }

    // Random folders

    /// Parts of names that some file systems forbid, or take for the same.
    const PARTS: [&str; 55] = [
        "a",
        "A",
        "s",
        "S",
        "ss",
        "\u{17f}",
        "ß",
        "ẞ",
        "k",
        "K",
        "\u{212a}",
        "\u{439}",
        "\u{438}\u{306}",
        "\u{419}",
        "ж",
        "i",
        "İ",
        "i\u{307}",
        "ı",
        "ﬁ",
        "fi",
        "Ω",
        "\u{2126}",
        "\u{3b1}\u{345}",
        "\u{1fb3}",
        "\u{323}",
        "\u{301}",
        "\u{3b1}",
        "\u{3af}",
        "😀",
        "👩\u{200d}💻",
        "漢",
        " ",
        ".",
        "..",
        "~",
        "-",
        "_",
        ":",
        "?",
        "\u{1}",
        "con",
        "NUL",
        "com1",
        ".txt",
        ".hikae",
        ".HI\u{212a}ae",
        "conflict",
        "00000000",
        "\u{200b}",
        "\u{fe0f}",
        "\u{ad}",
        "👩💻",
        "hikae~1",
        "HI00FF~2",
    ];

    fn any_name() -> impl Strategy<Value = String> {
        let short =
            prop::collection::vec(select(&PARTS[..]), 1..4).prop_map(|parts| parts.concat());
        let long = (
            short.clone(),
            select(&PARTS[..]),
            60..300usize,
            short.clone(),
        )
            .prop_map(|(start, part, times, end)| format!("{start}{}{end}", part.repeat(times)));
        let few = [
            "a.txt",
            "A.txt",
            "a\u{200b}.txt",
            "a",
            "\u{439}",
            "\u{438}\u{306}",
            ".hikae",
            ".hi\u{200d}kae",
            "HIKAE~1",
            "\u{1fb3}\u{301}",
            "\u{3b1}\u{3af}",
        ];
        let few = select(few.to_vec());
        let name = prop_oneof![9 => few.prop_map(str::to_owned), 6 => short, 1 => long];
        // Such names never come out of an entry.
        name.prop_filter("not a name", |name| {
            !["", ".", ".."].contains(&&**name) && name.len() <= wire::limits::MAX_NAME_BYTES
        })
    }

    /// Bytes that often begin like others.
    fn similar_bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
        let common = select(&[0, 3, 4, 8, 15, N][..]);
        (common, any::<[u8; 4]>()).prop_map(|(common, random)| {
            let mut bytes = [0; N];
            for (no, byte) in bytes.iter_mut().enumerate().skip(common) {
                *byte = random[no % 4];
            }
            bytes
        })
    }

    #[derive(Debug, Clone)]
    struct AnyVersion {
        entry: [u8; 32],
        time: u64,
        content: u8,
    }

    fn any_node() -> impl Strategy<Value = (NodeView, Vec<AnyVersion>)> {
        let version =
            (similar_bytes(), 1..9u64, 0..3u8).prop_map(|(entry, time, content)| AnyVersion {
                entry,
                time,
                content,
            });
        let parts = (
            similar_bytes::<16>(),
            select(&[FILE, FILE, DIR, LINK][..]),
            any_name(),
            0..9u64,
            0..9u8,
            prop::collection::vec(version, 1..5),
        );
        parts.prop_map(|(mut id, kind, name, time, state, versions)| {
            id[15] = kind;
            let mut view = node(NodeId(id), &name, time);
            match state {
                0 => view.place = Some((SOME_DIR, name.clone())),
                1 => view.place = None,
                _ => {}
            }
            // Folders that nothing creates are never shown.
            if time == 0 && kind != DIR {
                view.created = None;
                view.kind = None;
            } else if view.place.is_none() {
                // The state gives such a node the parent and the name that it was created with.
                view.place = Some((SOME_DIR, name));
            }
            (view, versions)
        })
    }

    /// No two nodes have the same ID, and no two operations have the same place.
    fn any_children() -> impl Strategy<Value = Vec<NodeView>> {
        prop::collection::vec(any_node(), 1..14).prop_map(|nodes| {
            let mut ids = BTreeSet::new();
            let mut op = 0;
            let nodes = nodes.into_iter().filter_map(|(mut node, versions)| {
                if !ids.insert(node.id) {
                    return None;
                }
                op += 1;
                if let Some(created) = &mut node.created {
                    created.op = op;
                }
                if node.id.kind() != Some(NodeKind::Dir) {
                    let versions = versions.into_iter().map(|any| {
                        op += 1;
                        version(order(any.time, Hash32(any.entry), op), any.content)
                    });
                    node.versions = versions.collect();
                    node.versions
                        .sort_by_key(|version| std::cmp::Reverse(version.order));
                }
                Some(node)
            });
            nodes.collect()
        })
    }

    /// From the list of characters with the property `Default_Ignorable_Code_Point`.
    fn is_invisible(c: char) -> bool {
        matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
    }

    /// What the file system compares. Written independently of the rules.
    fn on_disk(name: &str, rules: &NameRules) -> String {
        let nfd = DecomposingNormalizerBorrowed::new_nfd();
        let folded = |name: &str| CaseMapper::new().fold_string(name).into_owned();
        if *rules == MACOS {
            // Composed letters say the same as decomposed ones.
            let nfc = ComposingNormalizerBorrowed::new_nfc();
            nfc.normalize(&folded(&nfd.normalize(name))).into_owned()
        } else if *rules == ANDROID {
            // Every character is replaced on its own, and only then the accents are put in order.
            let each = name.chars().map(|c| folded(&nfd.normalize(&c.to_string())));
            let all = each.collect::<String>();
            nfd.normalize(&all).replace(is_invisible, "")
        } else if *rules == WINDOWS {
            folded(name)
        } else {
            name.to_owned()
        }
    }

    /// Whether some file system opens the service folder under this name in the root.
    fn opens_service_folder(name: &str, rules: &NameRules) -> bool {
        let name = on_disk(name, &ANDROID);
        let is_short = |start: &str| {
            let start = start.as_bytes();
            let is_hash = |hash: &[u8]| hash.iter().all(|digit| digit.is_ascii_hexdigit());
            start == b"hikae" || (start.len() == 6 && &start[..2] == b"hi" && is_hash(&start[2..]))
        };
        let number = name.trim_end_matches(|c: char| c.is_ascii_digit());
        name == ".hikae"
            || (*rules == WINDOWS
                && number.len() < name.len()
                && number.strip_suffix('~').is_some_and(is_short))
    }

    fn fits(name: &str, rules: &NameRules) -> bool {
        let length = if *rules == LINUX || *rules == ANDROID {
            name.len()
        } else {
            name.encode_utf16().count()
        };
        let is_shared_storage = *rules == ANDROID || *rules == WINDOWS;
        let is_forbidden = |c| {
            "/\0".contains(c)
                || (is_shared_storage && ("\"*:<>?\\|\u{7f}".contains(c) || c < '\u{20}'))
        };
        let first = name.split('.').next().unwrap().trim_end().to_uppercase();
        let is_device = ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1"].contains(&&*first);
        (1..=255).contains(&length)
            && !name.contains(is_forbidden)
            && !["", ".", ".."].contains(&&*on_disk(name, rules))
            && !(*rules == WINDOWS && (is_device || name.ends_with([' ', '.'])))
    }

    /// A name that the user gave to the node, if it can be used as it is.
    fn own_name<'a>(node: &'a NodeView, in_root: bool, rules: &NameRules) -> Option<&'a str> {
        let (parent, name) = node.place.as_ref()?;
        let is_taken = in_root && opens_service_folder(name, rules);
        let is_here = !in_root || *parent == NodeId::ROOT;
        (is_here && !is_taken && fits(name, rules)).then_some(name)
    }

    fn check_names(children: &[NodeView], in_root: bool, rules: &NameRules) -> Vec<Shown> {
        let shown = arrange(children, in_root, rules, &device);
        let mut by_name = BTreeMap::new();
        for one in &shown {
            let name = on_disk(&one.name, rules);
            let other = by_name.insert(name, one);
            assert!(other.is_none(), "{one:?} and {other:?}");
            assert!(fits(&one.name, rules), "{one:?}");
            assert!(
                !in_root || !opens_service_folder(&one.name, rules),
                "{one:?}"
            );
        }

        let find = |id: NodeId| children.iter().find(|node| node.id == id).unwrap();
        let precedence = |id: NodeId| {
            let created = find(id).created;
            (created.is_none(), created, id)
        };
        let holder_name = |name: &str| by_name[&on_disk(name, rules)].name.clone();
        let mut nodes = BTreeSet::new();
        for one in &shown {
            let main = find(one.nodes[0]);
            match &main.place {
                Some((_, name)) => assert_eq!(one.original, *name),
                None => assert!(one.name.starts_with(&one.original), "{one:?}"),
            }
            if one.is_conflict_copy {
                assert_eq!((one.nodes.len(), one.suffix), (1, None));
                continue;
            }
            assert!(one.nodes.is_sorted_by_key(|id| precedence(*id)));
            assert!(one.nodes.iter().all(|id| nodes.insert(*id)), "{one:?}");
            // Who has a suffix needs it, and who has none was the first with this name.
            let has_no_name = main.place.is_none() && main.created.is_none();
            let Some(own_name) = own_name(main, in_root, rules) else {
                assert!(has_no_name || one.name != one.original, "{one:?}");
                assert_eq!(one.suffix.is_none(), has_no_name, "{one:?}");
                assert_ne!(one.suffix, Some(Suffix::Taken));
                continue;
            };
            let expected = (holder_name(own_name) != one.name).then_some(Suffix::Taken);
            assert_eq!(one.suffix, expected, "{one:?}");
            let holder = by_name[&on_disk(own_name, rules)];
            assert_eq!(holder.name, holder.original);
            assert_eq!(one.name == own_name, holder == one);
            assert!(precedence(holder.nodes[0]) <= precedence(main.id));
        }
        let all: BTreeSet<_> = children.iter().map(|node| node.id).collect();
        assert_eq!(nodes, all);
        shown
    }

    /// Every version is there, or a version of the same file with the same contents is.
    fn check_versions(children: &[NodeView], shown: &[Shown]) {
        let mut contents = BTreeMap::new();
        for version in children.iter().flat_map(|node| &node.versions) {
            let Some(FileVersion { manifest, .. }) = &version.file else {
                continue;
            };
            contents.insert(version.id, manifest);
        }
        let mut visible = BTreeSet::new();
        for one in shown {
            assert!(one.version.is_none_or(|version| visible.insert(version)));
        }
        for node in children {
            let here = shown.iter().filter(|shown| shown.nodes.contains(&node.id));
            let here: Vec<_> = here.filter_map(|shown| shown.version).collect();
            for version in &node.versions {
                let same = |other: &&OpId| contents[*other] == contents[&version.id];
                assert_eq!(here.iter().filter(same).count(), 1, "{version:?}");
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        #[test]
        fn paths_are_unique(
            children in any_children(),
            in_root: bool,
            picked in prop::collection::vec((any::<prop::sample::Index>(), 0..9u64), 6),
            rotation in 0..20usize,
        ) {
            for rules in ALL {
                let mut children = children.clone();
                // Then the user gives some of the generated names to other files, several times.
                for (round, picked) in (0..).zip(picked.chunks(2)) {
                    let shown = check_names(&children, in_root, &rules);
                    check_versions(&children, &shown);

                    let mut shuffled = children.clone();
                    let len = shuffled.len();
                    shuffled.rotate_left(rotation % len);
                    prop_assert_eq!(&arrange(&shuffled, in_root, &rules, &device), &shown);
                    shuffled.reverse();
                    prop_assert_eq!(&arrange(&shuffled, in_root, &rules, &device), &shown);

                    for (no, (index, time)) in (0..).zip(picked) {
                        let id = 0xeeee_0000 + round * 16 + no;
                        let name = &index.get(&shown).name;
                        let content = 100 + id as u8;
                        children.push(file(id, name, *time, &[content]));
                    }
                }
                let shown = check_names(&children, in_root, &rules);
                check_versions(&children, &shown);
            }
        }
    }
}
