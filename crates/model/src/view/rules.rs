//! What a file system accepts as a name, and which names it takes for the same.

use icu_casemap::CaseMapper;
use icu_normalizer::DecomposingNormalizerBorrowed;
use icu_properties::CodePointSetData;
use icu_properties::props::DefaultIgnorableCodePoint;

/// The rules for the name of one file or folder. The length of a whole path is not limited here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameRules {
    /// `Readme` and `README` are one name. This means full case folding: also `ß` and `ss`.
    pub case_insensitive: bool,
    /// A letter with an accent is the same as the letter followed by the accent.
    pub normalization_insensitive: bool,
    /// Characters that are not visible do not count: a zero-width space, a soft hyphen, the joiner
    /// inside an emoji. Unicode calls them default ignorable.
    pub ignores_invisible: bool,
    /// Ignores case before it puts accents in order. So the iota below a letter becomes a letter
    /// first, and an accent after it belongs to this letter.
    pub folds_first: bool,
    /// The longest name in UTF-8.
    pub max_bytes: Option<usize>,
    /// The longest name in UTF-16, counted in units of two bytes.
    pub max_utf16: Option<usize>,
    pub forbidden: &'static [char],
    /// No dot or space at the end, and no names of devices like `CON` and `nul.txt`. Long names also
    /// have a second, short one, so `HIKAE~1` in the root is the service folder of the program.
    pub windows_names: bool,
}

/// Forbidden on Windows, and in the shared storage of Android. Windows allows U+007F, but Android
/// does not.
const FORBIDDEN: &[char] = &[
    '\0', '\u{1}', '\u{2}', '\u{3}', '\u{4}', '\u{5}', '\u{6}', '\u{7}', '\u{8}', '\u{9}', '\u{a}',
    '\u{b}', '\u{c}', '\u{d}', '\u{e}', '\u{f}', '\u{10}', '\u{11}', '\u{12}', '\u{13}', '\u{14}',
    '\u{15}', '\u{16}', '\u{17}', '\u{18}', '\u{19}', '\u{1a}', '\u{1b}', '\u{1c}', '\u{1d}',
    '\u{1e}', '\u{1f}', '\u{7f}', '"', '*', '/', ':', '<', '>', '?', '\\', '|',
];

impl NameRules {
    pub const LINUX: Self = Self {
        case_insensitive: false,
        normalization_insensitive: false,
        ignores_invisible: false,
        folds_first: false,
        max_bytes: Some(255),
        max_utf16: None,
        forbidden: &['\0', '/'],
        windows_names: false,
    };

    /// For APFS, which usually ignores case. It also refuses two kinds of names that are not covered
    /// here: with characters that this version of macOS does not know, and with more than 31 accents
    /// in a row.
    pub const MACOS: Self = Self {
        case_insensitive: true,
        normalization_insensitive: true,
        ignores_invisible: false,
        folds_first: false,
        max_bytes: None,
        max_utf16: Some(255),
        forbidden: &['\0', '/'],
        windows_names: false,
    };

    /// For the shared storage.
    pub const ANDROID: Self = Self {
        case_insensitive: true,
        normalization_insensitive: true,
        ignores_invisible: true,
        folds_first: true,
        max_bytes: Some(255),
        max_utf16: None,
        forbidden: FORBIDDEN,
        windows_names: false,
    };

    pub const WINDOWS: Self = Self {
        case_insensitive: true,
        normalization_insensitive: false,
        ignores_invisible: false,
        folds_first: false,
        max_bytes: None,
        max_utf16: Some(255),
        forbidden: FORBIDDEN,
        windows_names: true,
    };
}

impl NameRules {
    /// Two names are the same for the file system if their keys are equal.
    pub(super) fn key(&self, name: &str) -> String {
        let without_case = |name: &str| CaseMapper::new().fold_string(name).into_owned();
        let mut key = name.to_owned();
        // The kernel of Linux replaces every character on its own, and only then it puts the accents
        // in order. It also takes letters apart first, but that gives the same.
        if self.case_insensitive && self.folds_first {
            key = without_case(&key);
        }
        if self.normalization_insensitive {
            let nfd = DecomposingNormalizerBorrowed::new_nfd();
            key = nfd.normalize(&key).into_owned();
        }
        // An invisible character still keeps the accents around it apart, so it goes after that.
        if self.ignores_invisible {
            let invisible = CodePointSetData::new::<DefaultIgnorableCodePoint>();
            key.retain(|c| !invisible.contains(c));
        }
        // APFS puts all accents in order first, also the iota below a letter, which becomes a
        // letter here.
        if self.case_insensitive && !self.folds_first {
            key = without_case(&key);
        }
        key
    }

    /// Whether this name in the root could open the service folder of the program.
    ///
    /// The tree is the same everywhere and a disk can be moved to another device, so this
    /// compares names like the least exact file system, whatever the rules are.
    pub(super) fn is_service_folder(&self, name: &str) -> bool {
        const LEAST_EXACT: NameRules = NameRules {
            ignores_invisible: true,
            ..NameRules::MACOS
        };
        let key = LEAST_EXACT.key(name);
        key == ".hikae" || (self.windows_names && is_short_service_name(&key))
    }

    /// Whether a file can have this name as it is.
    pub(super) fn allow(&self, name: &str) -> bool {
        // Without the invisible characters, a name can be the one of the folder itself.
        let is_folder = self.ignores_invisible && ["", ".", ".."].contains(&&*self.key(name));
        self.fit(name.len(), name.encode_utf16().count())
            && !is_folder
            && !name.contains(self.forbidden)
            && !(self.windows_names && (name.ends_with(['.', ' ']) || is_device(name)))
    }

    fn fit(&self, bytes: usize, utf16: usize) -> bool {
        self.max_bytes.is_none_or(|max| bytes <= max)
            && self.max_utf16.is_none_or(|max| utf16 <= max)
    }

    /// Puts `mark` between the name and its extension. What is not allowed is replaced, and a long
    /// name is cut. The mark always stays whole, but it must not have anything forbidden in it.
    pub(super) fn mark(&self, name: &str, mark: &str, has_extension: bool) -> String {
        let name = self.clean(name);
        let dot = name.rfind('.').filter(|dot| has_extension && *dot > 0);
        let (stem, extension) = name.split_at(dot.unwrap_or(name.len()));
        let end = format!("{mark}{extension}");
        let stem = self.cut(stem, &end);
        if stem.is_empty() {
            // This was not an extension, just a dot at the beginning of a long name.
            self.cut(&name, mark) + mark
        } else {
            stem + &end
        }
    }

    /// Replaces all that is not allowed, except for names of devices.
    pub(super) fn clean(&self, name: &str) -> String {
        let mut name = name.replace(self.forbidden, "_");
        if self.windows_names {
            let end = name.trim_end_matches(['.', ' ']).len();
            let count = name.len() - end;
            name.replace_range(end.., &"_".repeat(count));
        }
        name
    }

    /// As many characters from the beginning of `text` as fit into a name that ends with `end`.
    fn cut(&self, text: &str, end: &str) -> String {
        let (mut bytes, mut utf16) = (end.len(), end.encode_utf16().count());
        if self.windows_names {
            // For the character that is added below.
            bytes += 1;
            utf16 += 1;
        }
        let mut chars = text.char_indices();
        let too_long = chars.find(|(_, c)| {
            bytes += c.len_utf8();
            utf16 += c.len_utf16();
            !self.fit(bytes, utf16)
        });
        let mut text = text[..too_long.map_or(text.len(), |(at, _)| at)].to_owned();
        if self.windows_names && is_device(&text) {
            text.insert(text.find('.').unwrap_or(text.len()), '_');
        }
        text
    }
}

/// Windows opens a device under such a name, whatever follows the first dot.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let stem = stem.trim_end_matches(' ').to_ascii_uppercase();
    let number = stem.strip_prefix("COM").or(stem.strip_prefix("LPT"));
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&&*stem)
        || number.is_some_and(|number| {
            let mut chars = number.chars();
            let is_number = chars.next().is_some_and(|c| "123456789¹²³".contains(c));
            is_number && chars.next().is_none()
        })
}

/// Windows gives a long name a second, short one: `HIKAE~1` for `.hikae`. If several names begin
/// like this, it takes only two letters and four digits of a hash: `HI12AB~1`.
fn is_short_service_name(key: &str) -> bool {
    let Some((start, number)) = key.split_once('~') else {
        return false;
    };
    let hash = start.strip_prefix("hi").unwrap_or_default();
    let is_hash = hash.len() == 4 && hash.bytes().all(|digit| digit.is_ascii_hexdigit());
    let is_number = !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit());
    (start == "hikae" || is_hash) && is_number
}
