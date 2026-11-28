// SPDX-License-Identifier: BSD-3-Clause

//! What the driver chard ran is, as its own `-###` listing of an empty compile shows it: the
//! compiler itself, or a wrapper that runs another driver, which one, and the words of the
//! compile command it lists that the driver behind it does not list. gcc's listing names the
//! driver that printed it ([`crate::forced::named_in`]); clang's names the program that runs
//! its `-cc1` compile, which is compared with the file the driver run resolves to. The same
//! listing, made with and without each configuration file the driver announced, shows what
//! the file adds to the compile command ([`config_added`]). The records are evidence and
//! decide no verdict. `added` is also how a forced reading takes the words a wrapper adds
//! ([`crate::forced::replica`]), so this file is decoder source.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::forced::Named;
use crate::toolchain::Kind;

/// The empty compile both drivers are asked to list: one C translation unit compiled to
/// assembly into `/dev/null`, so the compile command names no temporary file and two
/// listings can be compared word for word.
const QUERY: [&str; 7] = ["-###", "-x", "c", "/dev/null", "-S", "-o", "/dev/null"];

/// A wrapper in front of the compiler, as `toolchain.wrapper` publishes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Wrapper {
    /// The driver behind the one chard ran, as the listing wrote it.
    pub around: String,
    /// What the wrapper added, under `added` or `added_unread`.
    #[serde(flatten)]
    pub added: Added,
    /// How the listing showed it.
    pub evidence: String,
}

/// The words of the compile command the driver run lists for the empty compile that the
/// driver behind lists none of, in the order listed, a `-D` or `-U` joined to its operand:
/// published as `added`, empty where the wrapper added nothing, or under `added_unread` the
/// sentence saying why the two commands could not be compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Added {
    Added(Vec<String>),
    AddedUnread(String),
}

/// What the listing showed of the driver: a wrapper, published as `toolchain.wrapper`, or
/// under `toolchain.wrapper_unread` the sentence saying why it could not be told. A driver
/// the listing showed to be the compiler itself publishes neither key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    Wrapper(Wrapper),
    WrapperUnread(String),
}

/// `driver`'s listing of the empty compile, or the sentence saying why there is none.
fn listed(driver: &Path) -> Result<String, String> {
    let args: Vec<String> = QUERY.iter().map(|s| (*s).to_owned()).collect();
    crate::link_inputs::listing(
        driver,
        &args,
        &crate::link_inputs::under(&[]),
        Path::new(""),
    )
}

/// `driver`'s listing of the empty compile with `words` ahead of the compile's own, the
/// driver run from the root directory: clang's compile command holds the directory the
/// driver ran in, and the words read from this listing are published.
fn listed_under(driver: &Path, words: &[String]) -> Result<String, String> {
    let args: Vec<String> = words
        .iter()
        .cloned()
        .chain(QUERY.iter().map(|s| (*s).to_owned()))
        .collect();
    crate::link_inputs::listing_from(
        driver,
        &args,
        &crate::link_inputs::under(words),
        Path::new(""),
        Path::new("/"),
    )
}

/// The program clang's `listing` runs its `-cc1` compile with, against the file `ran`
/// resolves to.
fn cc1_program(listing: &str, ran: &Path) -> Named {
    let (words, clang) = match crate::overridden::compile_command(listing) {
        Ok(command) => command,
        Err(why) => return Named::Unread(why),
    };
    let Some(program) = words.first().filter(|_| clang).map(Path::new) else {
        return Named::Unread("the listing's compile command is not a -cc1 command".to_owned());
    };
    if !program.is_absolute() {
        return Named::Unread(format!(
            "the -cc1 command is run by the relative name {}",
            program.display()
        ));
    }
    match (std::fs::canonicalize(program), std::fs::canonicalize(ran)) {
        (Ok(behind), Ok(itself)) if behind == itself => Named::Itself,
        (Ok(_), Ok(_)) => Named::Other(program.to_path_buf()),
        _ => Named::Unread(format!(
            "the -cc1 command is run by {}, and it or the driver run does not resolve",
            program.display()
        )),
    }
}

/// The words of `named` past its program that `beneath` does not hold as often, in
/// `named`'s order: the words a wrapper's compile command adds to the one the driver behind
/// it lists. Each word of `beneath` answers for one word of `named`.
pub(crate) fn added(named: &[String], beneath: &[String]) -> Vec<String> {
    let mut left: BTreeMap<&str, usize> = BTreeMap::new();
    for word in beneath.iter().skip(1) {
        let count = left.entry(word.as_str()).or_default();
        *count = count.saturating_add(1);
    }
    named
        .iter()
        .skip(1)
        .filter(|word| match left.get_mut(word.as_str()) {
            Some(count) if *count > 0 => {
                *count = count.saturating_sub(1);
                false
            }
            _ => true,
        })
        .cloned()
        .collect()
}

/// The most words past its program a compile command may hold for two to be compared: the
/// comparison keeps a table of one command's words by the other's.
const WORDS_COMPARED: usize = 2048;

/// For each word of `named` and each of `beneath`, how many words the two commands have in
/// common, in order, from those two on: the table an in-order comparison walks. A place past
/// either command's end holds none, and so reads 0 ([`in_common`]).
fn common_from(named: &[&str], beneath: &[&str]) -> Vec<Vec<u16>> {
    let mut rows: Vec<Vec<u16>> = Vec::with_capacity(named.len());
    for option in named.iter().rev() {
        let below = rows.last();
        let mut cells: Vec<u16> = Vec::with_capacity(beneath.len());
        for (column, other) in beneath.iter().enumerate().rev() {
            let down = |column: usize| {
                below
                    .and_then(|row| row.get(column))
                    .map_or(0, |cell| *cell)
            };
            // Built from the last column back, so the cell to the right is the last pushed.
            let right = cells.last().map_or(0, |cell| *cell);
            cells.push(if option == other {
                down(column.saturating_add(1)).saturating_add(1)
            } else {
                down(column).max(right)
            });
        }
        cells.reverse();
        rows.push(cells);
    }
    rows.reverse();
    rows
}

/// The cell of [`common_from`]'s table at `row` and `column`, 0 past either end.
fn in_common(table: &[Vec<u16>], row: usize, column: usize) -> u16 {
    table
        .get(row)
        .and_then(|cells| cells.get(column))
        .map_or(0, |cell| *cell)
}

/// Which words of `named` an in-order comparison with `beneath` leaves unmatched, and which
/// of `beneath`: the words left out of the longest run of words the two commands have in
/// common, in order. Taking each command's marked words out leaves the same words in both.
/// Where two such runs are as long, a word of `named` is left out before one of `beneath`,
/// but an operand of `beneath` before an option of `named`, so that an option both hold
/// stays matched.
fn unmatched(named: &[&str], beneath: &[&str]) -> (Vec<bool>, Vec<bool>) {
    let table = common_from(named, beneath);
    let mut only_named = vec![false; named.len()];
    let mut only_beneath = vec![false; beneath.len()];
    let mark = |marks: &mut Vec<bool>, at: usize| {
        if let Some(marked) = marks.get_mut(at) {
            *marked = true;
        }
    };
    let (mut row, mut column) = (0_usize, 0_usize);
    loop {
        let (next_row, next_column) = (row.saturating_add(1), column.saturating_add(1));
        match (named.get(row), beneath.get(column)) {
            (None, None) => break,
            (Some(word), Some(other)) if word == other => {
                row = next_row;
                column = next_column;
            }
            (Some(_), None) => {
                mark(&mut only_named, row);
                row = next_row;
            }
            (None, Some(_)) => {
                mark(&mut only_beneath, column);
                column = next_column;
            }
            (Some(word), Some(other)) => {
                let without_word = in_common(&table, next_row, column);
                let without_other = in_common(&table, row, next_column);
                let keeps_the_option = without_word == without_other
                    && word.starts_with('-')
                    && !other.starts_with('-');
                if without_word >= without_other && !keeps_the_option {
                    mark(&mut only_named, row);
                    row = next_row;
                } else {
                    mark(&mut only_beneath, column);
                    column = next_column;
                }
            }
        }
    }
    (only_named, only_beneath)
}

/// Moves each run of marked words of `command` that begins with an operand one word back,
/// while the word before the run is the run's last word: the run then begins with that
/// word, and what is left of the command when the marked words are taken out is the same.
/// So where an option and its operand are added ahead of the same option, `-isystem /a`
/// ahead of `-isystem /b`, the run reads `-isystem /a` and not `/a -isystem`.
fn begin_runs_at_options(command: &[&str], marked: &mut [bool]) {
    let mut end = command.len();
    while end > 0 {
        let last = end.saturating_sub(1);
        if !marked.get(last).is_some_and(|marked| *marked) {
            end = last;
            continue;
        }
        // The run that ends at `end`: from `start`, the first of its marked words.
        let mut start = last;
        while start > 0
            && marked
                .get(start.saturating_sub(1))
                .is_some_and(|marked| *marked)
        {
            start = start.saturating_sub(1);
        }
        let mut run_end = end;
        while start > 0
            && command
                .get(start)
                .is_some_and(|word| !word.starts_with('-'))
            && marked
                .get(start.saturating_sub(1))
                .is_some_and(|marked| !*marked)
            && command.get(start.saturating_sub(1)) == command.get(run_end.saturating_sub(1))
        {
            start = start.saturating_sub(1);
            run_end = run_end.saturating_sub(1);
            if let Some(first) = marked.get_mut(start) {
                *first = true;
            }
            if let Some(past) = marked.get_mut(run_end) {
                *past = false;
            }
        }
        end = start;
    }
}

/// The marked words of `command`, in order. Ahead of a marked operand stands the option
/// before it where the operand was replaced under that option: the option is matched, and
/// the word after the option it is matched with in `other` is a marked operand too. So an
/// operand that alone differs reads `-target-cpu x86-64-v2` on one side and `-target-cpu
/// x86-64` on the other.
fn marked_words(
    command: &[&str],
    marked: &[bool],
    other: &[&str],
    other_marked: &[bool],
) -> Vec<String> {
    // The matched words of the two commands are the same words in the same order, so the
    // nth of one is matched with the nth of the other.
    let matched_in_other: Vec<usize> = other_marked
        .iter()
        .enumerate()
        .filter(|(_, marked)| !**marked)
        .map(|(at, _)| at)
        .collect();
    let replaced_after = |nth: usize| {
        matched_in_other
            .get(nth)
            .map(|at| at.saturating_add(1))
            .and_then(|next| other.get(next).zip(other_marked.get(next)))
            .is_some_and(|(word, marked)| *marked && !word.starts_with('-'))
    };
    let mut words = Vec::new();
    let mut matched = 0_usize;
    // The word before, where it is a matched option: the option, and which matched word.
    let mut option_before: Option<(&str, usize)> = None;
    for (word, marked) in command.iter().zip(marked) {
        if *marked {
            match option_before {
                Some((option, nth)) if !word.starts_with('-') && replaced_after(nth) => {
                    words.push(option.to_owned());
                }
                _ => {}
            }
            words.push((*word).to_owned());
            option_before = None;
        } else {
            option_before = word.starts_with('-').then_some((*word, matched));
            matched = matched.saturating_add(1);
        }
    }
    words
}

/// The words `named` holds past its program that an in-order comparison with `beneath`
/// leaves unmatched, and the reverse ([`unmatched`]), each run begun at an option where it
/// can be ([`begin_runs_at_options`]) and an operand replaced under its option listed with
/// the option on both sides ([`marked_words`]).
///
/// # Errors
///
/// Errors where either command holds more than [`WORDS_COMPARED`] words past its program.
fn words_apart(named: &[String], beneath: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let named: Vec<&str> = named.iter().skip(1).map(String::as_str).collect();
    let beneath: Vec<&str> = beneath.iter().skip(1).map(String::as_str).collect();
    if named.len().max(beneath.len()) > WORDS_COMPARED {
        return Err(format!(
            "a compile command holds more than {WORDS_COMPARED} words"
        ));
    }
    let (mut only_named, mut only_beneath) = unmatched(&named, &beneath);
    begin_runs_at_options(&named, &mut only_named);
    begin_runs_at_options(&beneath, &mut only_beneath);
    Ok((
        marked_words(&named, &only_named, &beneath, &only_beneath),
        marked_words(&beneath, &only_beneath, &named, &only_named),
    ))
}

/// What `driver`'s own listing shows it to be, for a toolchain of `kind`: `None` where it is
/// the compiler itself. Behind it stands the driver gcc's listing names
/// ([`crate::forced::named_in`]), or the program clang's `-cc1` command is run by, where
/// that is another file than the one `driver` resolves to and both print the same first line
/// for `--version` ([`crate::forced::same_compiler`]).
#[must_use]
pub fn read(kind: Kind, driver: &Path) -> Option<Read> {
    let listing = match listed(driver) {
        Ok(listing) => listing,
        Err(why) => return Some(Read::WrapperUnread(why)),
    };
    let (named, by) = match kind {
        Kind::Gcc => (
            crate::forced::named_in(&listing, driver),
            "gcc's listing names it as COLLECT_GCC, the driver that printed it",
        ),
        Kind::Clang => (
            cc1_program(&listing, driver),
            "clang's listing runs its -cc1 compile with it",
        ),
        Kind::Other => {
            return Some(Read::WrapperUnread(
                "a wrapper is read from gcc's and clang's listings only".to_owned(),
            ));
        }
    };
    let behind = match named {
        Named::Itself => return None,
        Named::Unread(why) => return Some(Read::WrapperUnread(why)),
        Named::Other(behind) => behind,
    };
    if !crate::forced::same_compiler(driver, &behind) {
        return Some(Read::WrapperUnread(format!(
            "{by}: {}, which does not print the first line the driver run prints for --version",
            behind.display()
        )));
    }
    let command = |listing: &str| crate::overridden::compile_command(listing).map(|(w, _)| w);
    let added = match (command(&listing), listed(&behind).and_then(|l| command(&l))) {
        (Ok(named), Ok(beneath)) => Added::Added(added(&named, &beneath)),
        (Err(why), _) => Added::AddedUnread(format!("the driver run: {why}")),
        (_, Err(why)) => Added::AddedUnread(format!("the driver behind: {why}")),
    };
    Some(Read::Wrapper(Wrapper {
        around: behind.display().to_string(),
        added,
        evidence: format!(
            "{by}, another file than the driver run, and both print the same first line for \
             --version"
        ),
    }))
}

/// What one configuration file adds to the compile command, as an entry of
/// `toolchain.config_added` publishes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigAdded {
    /// The file, as `toolchain.config_files` names it.
    pub file: String,
    #[serde(flatten)]
    pub words: ConfigWords,
}

/// The words of the compile command the driver lists for the empty compile given the file
/// alone that the command it lists without the file does not hold (`added`), and the reverse
/// (`removed`), the two commands compared word by word in order, with how the two listings
/// were made; or under `added_unread` the sentence saying why there are not two such
/// listings. No file is opened: the driver reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ConfigWords {
    Read {
        added: Vec<String>,
        removed: Vec<String>,
        evidence: String,
    },
    Unread {
        added_unread: String,
    },
}

/// The configuration files whose words are listed apart: the driver's `-v` output names
/// the files, and each costs a run of the driver.
const CONFIG_FILES_READ: usize = 16;

/// The words under which a driver of `kind` lists without its default configuration files:
/// clang's `--no-default-config`, and none for gcc, which reads a specs file only where one
/// is named or is its default. `None` for a driver that is neither.
fn without_config(kind: Kind) -> Option<Vec<String>> {
    match kind {
        Kind::Clang => Some(vec!["--no-default-config".to_owned()]),
        Kind::Gcc => Some(Vec::new()),
        Kind::Other => None,
    }
}

/// The word that hands a driver of `kind` the configuration file `file`.
fn naming(kind: Kind, file: &str) -> String {
    match kind {
        Kind::Gcc => format!("-specs={file}"),
        Kind::Clang | Kind::Other => format!("--config={file}"),
    }
}

/// The driver listed, as the sentences name it: `who` in a clause, and `ahead` before a
/// sentence a listing gave, which names the driver run already and is empty for it.
struct Listed {
    who: String,
    ahead: String,
}

/// What `file` adds to and removes from the compile command, from `without`, a listing made
/// with no word naming the file, and `with`, one made with `naming` besides, by the driver
/// `listed` names. Unread where `without` announces the file all the same, so that no
/// listing is without it; where `with` is no listing or does not announce the file; and
/// where either holds no one compile command or too many options to compare.
fn config_file_words(
    file: &str,
    listed: &Listed,
    naming: &str,
    without: &str,
    with: Result<String, String>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let Listed { who, ahead } = listed;
    let announces = |listing: &str| {
        crate::toolchain::parse_verbose(listing)
            .1
            .iter()
            .any(|announced| announced == file)
    };
    if announces(without) {
        return Err(format!(
            "{who} reads it on a listing no word of which names it, so there is no listing \
             without the file to compare"
        ));
    }
    let with = with.map_err(|why| format!("{ahead}{why}"))?;
    if !announces(&with) {
        return Err(format!(
            "{who}, given {naming}, does not announce reading it"
        ));
    }
    let command = |listing: &str, which: &str| {
        crate::overridden::compile_command(listing)
            .map(|(words, _)| words)
            .map_err(|why| format!("{who}, on the listing {which} the file: {why}"))
    };
    let (without, with) = (command(without, "without")?, command(&with, "with")?);
    words_apart(&with, &without).map_err(|why| format!("{who}: {why}"))
}

/// What each of `files`, the configuration files `driver` announced, adds to the compile
/// command, one entry for each file, in their order: the empty compile listed with the file
/// alone against the same listing without it. The driver listed is the one behind `wrapper`
/// where there is one, since the wrapper puts a file it names on the command line of each
/// run. Evidence that decides no verdict.
#[must_use]
pub fn config_added(
    kind: Kind,
    driver: &Path,
    wrapper: Option<&Read>,
    files: &[String],
) -> Vec<ConfigAdded> {
    config_added_by(kind, driver, wrapper, files, &listed_under)
}

/// What runs a driver over the words ahead of the empty compile and returns its listing, or
/// the sentence saying why there is none: [`listed_under`], and a stand-in in the tests.
type Lists<'a> = &'a dyn Fn(&Path, &[String]) -> Result<String, String>;

/// [`config_added`], with `list` to run each driver.
fn config_added_by(
    kind: Kind,
    driver: &Path,
    wrapper: Option<&Read>,
    files: &[String],
    list: Lists<'_>,
) -> Vec<ConfigAdded> {
    if files.is_empty() {
        return Vec::new();
    }
    let unread = |file: &String, why: String| ConfigAdded {
        file: file.clone(),
        words: ConfigWords::Unread { added_unread: why },
    };
    let Some(base) = without_config(kind) else {
        let why = "a configuration file's words are read from gcc's and clang's listings only";
        return files
            .iter()
            .map(|file| unread(file, why.to_owned()))
            .collect();
    };
    let (subject, listed) = match wrapper {
        Some(Read::Wrapper(wrapper)) => {
            let who = format!("the driver behind the wrapper, {}", wrapper.around);
            (
                Path::new(&wrapper.around),
                Listed {
                    ahead: format!("{who}: "),
                    who,
                },
            )
        }
        _ => (
            driver,
            Listed {
                who: "the driver".to_owned(),
                ahead: String::new(),
            },
        ),
    };
    let under = if base.is_empty() {
        String::new()
    } else {
        format!(", both under {}", base.join(" "))
    };
    let without = list(subject, &base);
    files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            if index >= CONFIG_FILES_READ {
                let why = format!(
                    "only the first {CONFIG_FILES_READ} configuration files are listed apart"
                );
                return unread(file, why);
            }
            // A relative name is one the driver resolved where it ran; handed back, it
            // would be read from wherever this listing runs.
            if !Path::new(file).is_absolute() {
                let why = "the driver announces it by a relative name, which names no one \
                           file to hand back";
                return unread(file, why.to_owned());
            }
            let without = match &without {
                Ok(listing) => listing,
                Err(why) => return unread(file, format!("{}{why}", listed.ahead)),
            };
            let naming = naming(kind, file);
            let mut words = base.clone();
            words.push(naming.clone());
            let with = list(subject, &words);
            match config_file_words(file, &listed, &naming, without, with) {
                Ok((added, removed)) => ConfigAdded {
                    file: file.clone(),
                    words: ConfigWords::Read {
                        added,
                        removed,
                        evidence: format!(
                            "{}, listed with and without {naming}{under}",
                            listed.who
                        ),
                    },
                },
                Err(why) => unread(file, why),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn the_words_added_are_those_the_command_behind_does_not_hold_as_often() {
        let beneath = words("cc1 -quiet /dev/null -mtune=generic -o /dev/null");
        let cases = [
            (
                "nothing added",
                "cc1 -quiet /dev/null -mtune=generic -o /dev/null",
                "",
            ),
            (
                "words after the command line",
                "cc1 -quiet /dev/null -mtune=generic -O2 -fhardened -o /dev/null",
                "-O2 -fhardened",
            ),
            (
                "a word the command behind holds once, listed twice",
                "cc1 -quiet -quiet /dev/null -mtune=generic -o /dev/null",
                "-quiet",
            ),
            (
                "another program alone",
                "cc1plus -quiet /dev/null -mtune=generic -o /dev/null",
                "",
            ),
        ];
        for (name, named, expected) in cases {
            assert_eq!(added(&words(named), &beneath), words(expected), "{name}");
        }
    }

    #[test]
    fn clangs_cc1_program_is_another_file_only_where_it_resolves_elsewhere() {
        let dir = std::env::temp_dir().join(format!("chard-invocation-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let real = dir.join("clang-22");
        let wrapper = dir.join("wrapper");
        let link = dir.join("clang");
        std::fs::write(&real, "").expect("the compiler");
        std::fs::write(&wrapper, "").expect("the wrapper");
        std::os::unix::fs::symlink(&real, &link).expect("the link");
        let listing = |program: &str| format!(" \"{program}\" \"-cc1\" \"-triple\" \"x\"\n");
        let real_named = real.display().to_string();
        let cases: [(&str, String, &Path, Named); 5] = [
            (
                "a wrapper",
                listing(&real_named),
                &wrapper,
                Named::Other(real.clone()),
            ),
            ("the link to it", listing(&real_named), &link, Named::Itself),
            ("the compiler", listing(&real_named), &real, Named::Itself),
            (
                "gcc's compile command",
                " /usr/libexec/gcc/cc1 -quiet\n".to_owned(),
                &wrapper,
                Named::Unread("the listing's compile command is not a -cc1 command".to_owned()),
            ),
            (
                "no compile command",
                "clang version 22\n".to_owned(),
                &wrapper,
                Named::Unread("the listing held no compile command".to_owned()),
            ),
        ];
        for (name, text, ran, expected) in cases {
            assert_eq!(cc1_program(&text, ran), expected, "{name}");
        }
        std::fs::remove_dir_all(&dir).expect("the scratch directory is removed");
    }

    #[test]
    fn two_commands_are_told_apart_by_their_options_in_order() {
        const BEHIND: &str = "cc1 -triple x -target-cpu x86-64 -pic-level 2 -o /dev/null";
        // The command, the one it is compared with, the options the first alone holds and
        // the options the second alone holds.
        let cases = [
            ("nothing differs", BEHIND, BEHIND, "", ""),
            (
                "an operand alone",
                "cc1 -triple x -target-cpu x86-64-v2 -pic-level 2 -o /dev/null",
                BEHIND,
                "-target-cpu x86-64-v2",
                "-target-cpu x86-64",
            ),
            (
                "an option after one with the same operand",
                "cc1 -triple x -target-cpu x86-64 -pic-level 2 -stack-protector 2 -o /dev/null",
                BEHIND,
                "-stack-protector 2",
                "",
            ),
            (
                "an option ahead of one with the same operand",
                "cc1 -triple x -target-cpu x86-64 -stack-protector 2 -pic-level 2 -o /dev/null",
                BEHIND,
                "-stack-protector 2",
                "",
            ),
            (
                "an option alone, and one whose operand begins with a dash",
                "cc1 -triple x -O2 -target-cpu x86-64 -target-feature -sahf -pic-level 2 -o \
                 /dev/null",
                BEHIND,
                "-O2 -target-feature -sahf",
                "",
            ),
            (
                "the first word past the program",
                "cc1 other -triple x -target-cpu x86-64 -pic-level 2 -o /dev/null",
                BEHIND,
                "other",
                "",
            ),
            (
                "an option given twice with two operands",
                "cc1 -isystem /a -isystem /b",
                "cc1 -isystem /b",
                "-isystem /a",
                "",
            ),
            (
                "an operand that changes beside an equal one",
                "cc1 -stack-protector 2 -pic-level 2",
                "cc1 -stack-protector 1 -pic-level 2",
                "-stack-protector 2",
                "-stack-protector 1",
            ),
            (
                "two operands exchanged",
                "cc1 -target-cpu b -tune-cpu a",
                "cc1 -target-cpu a -tune-cpu b",
                "-target-cpu b -tune-cpu a",
                "-target-cpu a -tune-cpu b",
            ),
        ];
        let mut told = 0;
        for (name, named, beneath, only_named, only_beneath) in cases.into_iter().chain(MORE_APART)
        {
            assert_eq!(
                words_apart(&words(named), &words(beneath)),
                Ok((words(only_named), words(only_beneath))),
                "{name}"
            );
            told += 1;
        }
        assert_eq!(told, 17, "every pair was compared");
    }

    /// More pairs for the test above: the command, the one it is compared with, and the
    /// words each alone holds.
    const MORE_APART: [(&str, &str, &str, &str, &str); 8] = [
        (
            "a word added under an option that keeps its own operand: the option is not listed",
            "cc1 -a Z W",
            "cc1 -a W",
            "Z",
            "",
        ),
        (
            "one operand under another option: the operand is in both",
            "cc1 -tune-cpu x86-64",
            "cc1 -target-cpu x86-64",
            "-tune-cpu",
            "-target-cpu",
        ),
        (
            "two options in the other order",
            "cc1 -O2 -O0",
            "cc1 -O0 -O2",
            "-O2",
            "-O2",
        ),
        (
            "the same two the other way round: on a tie the first command's word goes",
            "cc1 -O0 -O2",
            "cc1 -O2 -O0",
            "-O0",
            "-O0",
        ),
        (
            "a word ahead of an input, as gcc lists a define",
            "cc1 -quiet -DX=1 /dev/null -quiet -o /dev/null",
            "cc1 -quiet /dev/null -quiet -o /dev/null",
            "-DX=1",
            "",
        ),
        (
            "an operand that begins with a dash against one that does not",
            "cc1 -target-feature -sahf",
            "cc1 -target-feature +sse",
            "-sahf",
            "+sse",
        ),
        (
            "a word after an operand both hold",
            "cc1 -target-cpu x86-64 /tmp/new",
            "cc1 -target-cpu x86-64",
            "/tmp/new",
            "",
        ),
        (
            "an option and its operand ahead of two of the same option",
            "cc1 -isystem /a -isystem /b -isystem /c",
            "cc1 -isystem /b -isystem /c",
            "-isystem /a",
            "",
        ),
    ];

    #[test]
    fn two_commands_of_too_many_words_are_not_compared() {
        let long: Vec<String> = std::iter::once("cc1".to_owned())
            .chain((0..=WORDS_COMPARED).map(|n| format!("-D{n}")))
            .collect();
        let short = words("cc1 -O2");
        for (named, beneath) in [(&long, &short), (&short, &long)] {
            assert_eq!(
                words_apart(named, beneath),
                Err("a compile command holds more than 2048 words".to_owned())
            );
        }
        let at_the_limit = long.get(..=WORDS_COMPARED).expect("the program and 2048");
        assert_eq!(
            words_apart(at_the_limit, &short).map(|(only, other)| (only.len(), other)),
            Ok((WORDS_COMPARED, words("-O2")))
        );
    }

    const CFG: &str = "/etc/clang/x.cfg";
    const SPEC: &str = "/usr/lib/gcc/x/16/hardened.spec";
    /// Two compile commands as clang lists them, past the program and `-cc1`.
    const PLAIN: &str = "\"-triple\" \"x\" \"-tune-cpu\" \"generic\" \"-o\" \"/dev/null\"";
    const HARDENED: &str = "\"-triple\" \"x\" \"-fstack-clash-protection\" \"-o\" \"/dev/null\"";

    /// A listing as clang prints one, with `announced` ahead of its compile command.
    fn clang(announced: &str, command: &str) -> String {
        format!("clang version 23\n{announced} \"/usr/bin/clang-23\" \"-cc1\" {command}\n")
    }

    /// A listing as gcc prints one, with `announced` ahead of the driver it names.
    fn gcc(announced: &str, command: &str) -> String {
        format!(
            "Using built-in specs.\n{announced}COLLECT_GCC=/usr/bin/gcc\n /usr/libexec/gcc/cc1 \
             {command}\n"
        )
    }

    fn read_file(
        file: &str,
        naming: &str,
        without: &str,
        with: Result<String, String>,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let listed = Listed {
            who: "the driver behind the wrapper, /usr/bin/cc".to_owned(),
            ahead: "the driver behind the wrapper, /usr/bin/cc: ".to_owned(),
        };
        config_file_words(file, &listed, naming, without, with)
    }

    #[test]
    fn a_configuration_file_is_read_from_a_listing_with_it_and_one_without() {
        let cfg_line = format!("Configuration file: {CFG}\n");
        let spec_line = format!("Reading specs from {SPEC}\n");
        let (plain, hardened, read) = (PLAIN, HARDENED, read_file);

        assert_eq!(
            read(
                CFG,
                "--config=/etc/clang/x.cfg",
                &clang("", plain),
                Ok(clang(&cfg_line, hardened))
            ),
            Ok((
                words("-fstack-clash-protection"),
                words("-tune-cpu generic")
            )),
            "clang: the word the file adds and the option it drops with its operand"
        );
        assert_eq!(
            read(
                SPEC,
                "-specs=/usr/lib/gcc/x/16/hardened.spec",
                &gcc("", "-quiet /dev/null -mtune=generic -o /dev/null"),
                Ok(gcc(
                    &spec_line,
                    "-quiet /dev/null -mtune=generic -O2 -fhardened -o /dev/null"
                ))
            ),
            Ok((words("-O2 -fhardened"), Vec::new())),
            "gcc: the words a specs file adds"
        );
        assert_eq!(
            read(CFG, "n", &clang("", plain), Ok(clang(&cfg_line, plain))),
            Ok((Vec::new(), Vec::new())),
            "a file that changes no word of the compile command is read, with no word"
        );
    }

    #[test]
    fn a_configuration_file_is_unread_where_there_are_not_two_listings_of_it() {
        let cfg_line = format!("Configuration file: {CFG}\n");
        let spec_line = format!("Reading specs from {SPEC}\n");
        let (plain, hardened, read) = (PLAIN, HARDENED, read_file);
        let refusals = [
            (
                "the listing without the file announces it all the same",
                read(
                    SPEC,
                    "n",
                    &gcc(&spec_line, "-quiet"),
                    Ok(gcc(&spec_line, "-quiet")),
                ),
                "there is no listing without the file",
            ),
            (
                "the driver refuses the word that names the file",
                read(
                    CFG,
                    "--config=F",
                    &clang("", plain),
                    Err("it exited 1".to_owned()),
                ),
                "the driver behind the wrapper, /usr/bin/cc: it exited 1",
            ),
            (
                "the listing with the file does not announce it",
                read(
                    CFG,
                    "--config=F",
                    &clang("", plain),
                    Ok(clang("", hardened)),
                ),
                "does not announce reading it",
            ),
            (
                "another file is announced, of which this one's name is the beginning",
                read(
                    CFG,
                    "--config=F",
                    &clang("", plain),
                    Ok(clang(&format!("Configuration file: {CFG}.d\n"), hardened)),
                ),
                "does not announce reading it",
            ),
            (
                "the listing without the file holds no compile command",
                read(CFG, "n", "clang version 23\n", Ok(clang(&cfg_line, plain))),
                "on the listing without the file: the listing held no compile command",
            ),
            (
                "the listing with the file holds no compile command",
                read(CFG, "n", &clang("", plain), Ok(cfg_line.clone())),
                "on the listing with the file: the listing held no compile command",
            ),
        ];
        let mut refused = 0;
        for (name, reading, says) in refusals {
            let why = reading.expect_err(name);
            assert!(why.contains(says), "{name}: {why}");
            refused += 1;
        }
        assert_eq!(refused, 6, "every refusal was read");
    }

    #[test]
    fn a_driver_that_is_neither_gcc_nor_clang_reads_every_file_unread() {
        let files = ["/a.cfg".to_owned(), "/b.cfg".to_owned()];
        let read = config_added(Kind::Other, Path::new("/nonexistent/cc"), None, &files);
        assert_eq!(read.len(), 2);
        for (entry, file) in read.iter().zip(&files) {
            assert_eq!(&entry.file, file);
            assert!(
                matches!(&entry.words, ConfigWords::Unread { added_unread }
                    if added_unread.contains("gcc's and clang's listings only")),
                "{entry:?}"
            );
        }
        assert_eq!(
            config_added(Kind::Clang, Path::new("/nonexistent/cc"), None, &[]),
            Vec::new(),
            "no file, no entry and no run of the driver"
        );
    }

    #[test]
    fn every_file_has_an_entry_and_those_past_the_sixteenth_say_they_are_not_listed() {
        let files: Vec<String> = (0..18).map(|n| format!("/etc/{n}.spec")).collect();
        let driver = Path::new("/nonexistent/chard-invocation-test/gcc");
        let read = config_added(Kind::Gcc, driver, None, &files);
        let named: Vec<&String> = read.iter().map(|entry| &entry.file).collect();
        assert_eq!(named, files.iter().collect::<Vec<_>>());
        let reasons: Vec<&str> = read
            .iter()
            .map(|entry| match &entry.words {
                ConfigWords::Unread { added_unread } => added_unread.as_str(),
                ConfigWords::Read { .. } => "read",
            })
            .collect();
        let (listed, past) = reasons.split_at(16);
        assert!(
            listed
                .iter()
                .all(|why| why.starts_with("the driver did not answer -###")),
            "a driver that cannot be run: {listed:?}"
        );
        assert_eq!(
            past,
            ["only the first 16 configuration files are listed apart"; 2]
        );
    }

    #[test]
    fn a_file_announced_by_a_relative_name_is_unread_and_is_not_handed_back() {
        // A driver that cannot be run: a file handed to it would read as the run's failure.
        let driver = Path::new("/nonexistent/chard-invocation-test/gcc");
        let files = [
            "words.spec".to_owned(),
            "./words.spec".to_owned(),
            "../lib/words.spec".to_owned(),
            "/etc/words.spec".to_owned(),
        ];
        let reasons: Vec<String> = config_added(Kind::Gcc, driver, None, &files)
            .into_iter()
            .map(|entry| match entry.words {
                ConfigWords::Unread { added_unread } => added_unread,
                ConfigWords::Read { .. } => "read".to_owned(),
            })
            .collect();
        let (relative, absolute) = reasons.split_at(3);
        assert_eq!(
            relative,
            ["the driver announces it by a relative name, which names no one file to hand back"; 3]
        );
        assert!(
            absolute
                .iter()
                .all(|why| why.starts_with("the driver did not answer -###")),
            "{absolute:?}"
        );
    }

    /// Each file is listed alone, on the driver behind a wrapper where there is one, and a
    /// clang under the word that drops its default files. The stand-in below is a clang that
    /// loads `CFG` by default and where it is handed it, and a gcc that reads `SPEC` only
    /// where it is named; it records each run.
    #[test]
    fn each_file_is_listed_alone_on_the_driver_behind_without_the_default_files() {
        let runs: std::cell::RefCell<Vec<(String, String)>> = std::cell::RefCell::new(Vec::new());
        let list = |driver: &Path, words: &[String]| {
            runs.borrow_mut()
                .push((driver.display().to_string(), words.join(" ")));
            let has = |word: &str| words.iter().any(|w| w == word);
            Ok::<String, String>(if driver.ends_with("clang") {
                if !has("--no-default-config") || has(&format!("--config={CFG}")) {
                    clang(&format!("Configuration file: {CFG}\n"), HARDENED)
                } else {
                    clang("", PLAIN)
                }
            } else if has(&format!("-specs={SPEC}")) {
                gcc(
                    &format!("Reading specs from {SPEC}\n"),
                    "-quiet /dev/null -O2 -fhardened -o /dev/null",
                )
            } else {
                gcc("", "-quiet /dev/null -o /dev/null")
            })
        };
        let behind = |around: &str| {
            Read::Wrapper(Wrapper {
                around: around.to_owned(),
                added: Added::Added(Vec::new()),
                evidence: String::new(),
            })
        };
        let read = |added: &str, removed: &str, evidence: &str| ConfigWords::Read {
            added: words(added),
            removed: words(removed),
            evidence: evidence.to_owned(),
        };
        let entry = |kind, driver: &str, wrapper: Option<&Read>, file: &str| {
            let files = [file.to_owned()];
            let mut entries = config_added_by(kind, Path::new(driver), wrapper, &files, &list);
            assert_eq!(entries.len(), 1, "{entries:?}");
            let entry = entries.pop().expect("the file's entry");
            assert_eq!(entry.file, file);
            entry.words
        };

        assert_eq!(
            entry(
                Kind::Clang,
                "/opt/wrap/clang",
                Some(&behind("/usr/bin/clang")),
                CFG
            ),
            read(
                "-fstack-clash-protection",
                "-tune-cpu generic",
                "the driver behind the wrapper, /usr/bin/clang, listed with and without \
                 --config=/etc/clang/x.cfg, both under --no-default-config"
            )
        );
        assert_eq!(
            entry(
                Kind::Gcc,
                "/opt/wrap/gcc",
                Some(&behind("/usr/bin/gcc")),
                SPEC
            ),
            read(
                "-O2 -fhardened",
                "",
                "the driver behind the wrapper, /usr/bin/gcc, listed with and without \
                 -specs=/usr/lib/gcc/x/16/hardened.spec"
            )
        );
        assert_eq!(
            entry(Kind::Clang, "/usr/local/bin/clang", None, CFG),
            read(
                "-fstack-clash-protection",
                "-tune-cpu generic",
                "the driver, listed with and without --config=/etc/clang/x.cfg, both under \
                 --no-default-config"
            )
        );
        let ran = |driver: &str, words: &str| (driver.to_owned(), words.to_owned());
        assert_eq!(
            *runs.borrow(),
            [
                ran("/usr/bin/clang", "--no-default-config"),
                ran(
                    "/usr/bin/clang",
                    "--no-default-config --config=/etc/clang/x.cfg"
                ),
                ran("/usr/bin/gcc", ""),
                ran("/usr/bin/gcc", "-specs=/usr/lib/gcc/x/16/hardened.spec"),
                ran("/usr/local/bin/clang", "--no-default-config"),
                ran(
                    "/usr/local/bin/clang",
                    "--no-default-config --config=/etc/clang/x.cfg"
                ),
            ],
            "two runs a file, of the driver behind where there is one"
        );
    }
}
