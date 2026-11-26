// SPDX-License-Identifier: BSD-3-Clause

//! What the driver chard ran is, as its own `-###` listing of an empty compile shows it: the
//! compiler itself, or a wrapper that runs another driver, which one, and the words of the
//! compile command it lists that the driver behind it does not list. gcc's listing names the
//! driver that printed it ([`crate::forced::named_in`]); clang's names the program that runs
//! its `-cc1` compile, which is compared with the file the driver run resolves to. The record
//! is evidence and decides no verdict. `added` is also how a forced reading takes the words
//! a wrapper adds ([`crate::forced::replica`]), so this file is decoder source.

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
}
