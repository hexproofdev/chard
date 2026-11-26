// SPDX-License-Identifier: BSD-3-Clause

//! What tells a protection the toolchain forces from a probe that does not work. Where a
//! control's own flag does not turn the observable off under the named driver, the same
//! control built by the driver behind it ([`behind`]) shows whether the detector sees the
//! flag at all. Where no driver behind does, a negative control whose flag the driver's
//! compile command set otherwise is stated another way the command cannot set again
//! ([`restated`]).

use std::path::{Path, PathBuf};

use crate::overridden::Overridden;

/// What gcc's driver prints ahead of its commands under `-v` and `-###`: itself, as it was
/// run. Behind a wrapper that is the wrapper's own `exec`, not the path chard ran.
const COLLECT_GCC: &str = "COLLECT_GCC=";

/// What a listing says of the driver that printed it, against `ran`, the driver chard ran to
/// get the listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// Another file than `ran` leads to, by the absolute path the listing wrote.
    Other(PathBuf),
    /// The file `ran` leads to, or `ran` as chard spelled it.
    Itself,
    /// Nothing that tells, and the sentence saying why.
    Unread(String),
}

/// What gcc's `listing` names as the driver that printed it ([`Named`]). `Unread` where it
/// names none (clang's names none), names more than one, names by a relative name another
/// than `ran`'s own spelling, or names a path that does not resolve.
#[must_use]
pub fn named_in(listing: &str, ran: &Path) -> Named {
    let mut lines = listing
        .lines()
        .filter_map(|line| line.strip_prefix(COLLECT_GCC));
    let Some(named) = lines.next().map(Path::new) else {
        return Named::Unread("the listing names no driver as COLLECT_GCC".to_owned());
    };
    if lines.next().is_some() {
        return Named::Unread("the listing names more than one driver as COLLECT_GCC".to_owned());
    }
    if named == ran {
        return Named::Itself;
    }
    if !named.is_absolute() {
        return Named::Unread(format!(
            "the listing names the driver by the relative name {}",
            named.display()
        ));
    }
    let (Ok(behind), Ok(itself)) = (std::fs::canonicalize(named), std::fs::canonicalize(ran))
    else {
        return Named::Unread(format!(
            "the listing names {}, and it or the driver run does not resolve",
            named.display()
        ));
    };
    if behind == itself {
        Named::Itself
    } else {
        Named::Other(named.to_path_buf())
    }
}

/// The driver `listing` names as the one that printed it, as the listing wrote it, where that
/// is an absolute path to another file than `ran`, the driver chard ran to get the listing
/// ([`named_in`]'s `Other`). `None` where the listing names none (clang's), names more than
/// one, names a path that is not absolute, or names the file `ran` leads to: then no driver
/// is known to stand behind `ran`.
#[must_use]
pub fn named(listing: &str, ran: &Path) -> Option<PathBuf> {
    match named_in(listing, ran) {
        Named::Other(behind) => Some(behind),
        Named::Itself | Named::Unread(_) => None,
    }
}

/// The first line of `driver --version`, where it exited 0 and printed one.
fn banner(driver: &Path) -> Option<String> {
    let record = crate::compile::capture(driver, &["--version".to_owned()]).ok()?;
    let line = record.stdout.lines().next()?.trim();
    (record.succeeded() && !line.is_empty()).then(|| line.to_owned())
}

/// Whether `driver` and `behind` each answer `--version` with the same first line, so the
/// one behind is the compiler that built what `driver` was handed.
#[must_use]
pub fn same_compiler(driver: &Path, behind: &Path) -> bool {
    matches!((banner(driver), banner(behind)), (Some(a), Some(b)) if a == b)
}

/// The driver behind `driver` for a build under `flags` of `language`: the one its `-###`
/// listing under those flags names ([`named`]), where both answer `--version` with the same
/// first line, so the driver behind is the compiler that built what `driver` was handed.
#[must_use]
pub fn behind(driver: &Path, flags: &[String], language: &str) -> Option<PathBuf> {
    let mut args = flags.to_vec();
    args.extend(
        ["-###", "-x", language, "/dev/null", "-c", "-o", "/dev/null"]
            .iter()
            .map(|s| (*s).to_owned()),
    );
    let under = crate::link_inputs::under(flags);
    let listing = crate::link_inputs::listing(driver, &args, &under, Path::new("")).ok()?;
    let behind = named(&listing, driver)?;
    same_compiler(driver, &behind).then_some(behind)
}

/// A negative control stated another way ([`restated`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restated {
    /// The flags the restated arm is built with.
    pub flags: Vec<String>,
    /// The text of the header those flags include under [`header_name`], where they include
    /// one.
    pub header: Option<String>,
}

/// The word that asks for no stack protector, the one level below every level a driver can
/// raise a request to.
const NO_PROTECTOR: &str = "-fno-stack-protector";

/// The name of the header `check`'s restated negative control includes: a bare name, written
/// into the work directory, as the run witness's is
/// ([`crate::compile::RUN_WITNESS_HEADER_NAME`]).
#[must_use]
pub fn header_name(check: &str) -> String {
    format!("chard_negative_{}.h", check.replace('-', "_"))
}

/// Write `text` as `check`'s header ([`header_name`]) in `workdir`. The name is cleared and
/// the file created new, never written through what is there, as the run witness's header
/// is: a reused work directory can hold a link at the name, which would send the text
/// wherever it points.
///
/// # Errors
///
/// Errors where the name cannot be cleared, a directory at it among the causes, or the file
/// cannot be created and written.
pub fn write_header(workdir: &Path, check: &str, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let path = workdir.join(header_name(check));
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
}

/// The text that leaves the macro a `-D` or `-U` word operates on as the word leaves it,
/// whatever the command line said of it: the `#undef`, and for a `-D` its `#define`. `None`
/// for a word that is neither, one whose name is no identifier, and a function-like or
/// multi-line definition.
fn macro_text(word: &str) -> Option<String> {
    let name = crate::compile_inputs::macro_name(word)?;
    let identifier = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if !identifier {
        return None;
    }
    let Some(definition) = word.strip_prefix("-D") else {
        return Some(format!("#undef {name}\n"));
    };
    let value = match definition.strip_prefix(name)? {
        "" => "1",
        rest => rest.strip_prefix('=')?,
    };
    if value.contains(['\n', '\r']) {
        return None;
    }
    Some(format!("#undef {name}\n#define {name} {value}\n"))
}

/// `check`'s negative control, built with `flags`, stated another way, where the driver's
/// compile command set the arm's own flag otherwise (`found`, a finding that stands beside
/// `flags`) in one of the two ways a restatement answers:
///
/// - clang resolved the arm's stack-protector word to a level above the one it asks for, as
///   it does where the toolchain's default level is higher: each protector word of the arm
///   becomes `-fno-stack-protector`, the level no default raises.
/// - a `-D` or `-U` of the arm's macro stands after the arm's own: the arm's flags are
///   followed by `-include` and a header ([`header_name`]) that sets the macro as the arm's
///   word does, which the preprocessor reads after every word of the command line.
///
/// `None` for any other finding, an arm that already asks for no protector among them.
#[must_use]
pub fn restated(found: &Overridden, flags: &[String], check: &str) -> Option<Restated> {
    if !crate::overridden::stands(found, flags) {
        return None;
    }
    if let Some(asked) = crate::overridden::clang_protector_level(&found.flag) {
        let resolved = crate::overridden::named_level(&found.by)?;
        if asked == 0 || resolved <= asked {
            return None;
        }
        let flags = flags
            .iter()
            .map(|word| {
                if crate::overridden::clang_protector_level(word).is_some() {
                    NO_PROTECTOR.to_owned()
                } else {
                    word.clone()
                }
            })
            .collect();
        return Some(Restated {
            flags,
            header: None,
        });
    }
    let name = crate::compile_inputs::macro_name(&found.flag)?;
    if crate::compile_inputs::macro_name(&found.by) != Some(name) {
        return None;
    }
    let header = macro_text(&found.flag)?;
    let mut flags = flags.to_vec();
    flags.extend(["-include".to_owned(), header_name(check)]);
    Some(Restated {
        flags,
        header: Some(header),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_names_the_driver_behind_only_as_another_absolute_file() {
        let dir = std::env::temp_dir().join(format!("chard-forced-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let ran = dir.join("wrapper");
        let real = dir.join("real");
        std::fs::write(&ran, "").expect("the wrapper");
        std::fs::write(&real, "").expect("the driver behind");
        let listing = |named: &str| {
            format!("Using built-in specs.\nCOLLECT_GCC={named}\n /usr/libexec/cc1 -quiet\n")
        };
        let real_named = real.display().to_string();
        let ran_named = ran.display().to_string();
        let twice = format!("{}COLLECT_GCC={real_named}\n", listing(&real_named));
        let cases: [(&str, String, Option<&Path>); 6] = [
            ("another file", listing(&real_named), Some(real.as_path())),
            ("the file chard ran", listing(&ran_named), None),
            ("a relative name", listing("gcc"), None),
            (
                "a file that is not there",
                listing(&dir.join("gone").display().to_string()),
                None,
            ),
            (
                "no line, as clang lists",
                " \"/usr/bin/clang-22\" \"-cc1\"\n".to_owned(),
                None,
            ),
            ("two lines", twice, None),
        ];
        for (name, text, expected) in cases {
            assert_eq!(named(&text, &ran).as_deref(), expected, "{name}");
        }
        std::fs::remove_dir_all(&dir).expect("the scratch directory is removed");
    }

    #[test]
    fn the_driver_itself_is_told_from_a_listing_that_cannot_tell() {
        let listing = |named: &str| format!("COLLECT_GCC={named}\n");
        let itself = |text: &str, ran: &str| named_in(text, Path::new(ran)) == Named::Itself;
        assert!(
            itself(&listing("./gcc"), "./gcc"),
            "a relative path chard ran"
        );
        assert!(
            itself(&listing("/bin/sh"), "/bin/sh"),
            "an absolute path chard ran"
        );
        let unread = |text: &str| matches!(named_in(text, Path::new("/bin/sh")), Named::Unread(_));
        assert!(unread(&listing("gcc")), "a relative name");
        assert!(unread("Using built-in specs.\n"), "no line");
        assert!(
            unread(&listing("/nonexistent/chard/gcc")),
            "a path to nothing"
        );
    }

    fn flags(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    fn finding(flag: &str, by: &str) -> Overridden {
        Overridden {
            flag: flag.to_owned(),
            by: by.to_owned(),
        }
    }

    /// The two findings a restatement answers, each as a 0.2.0 report published it: Alpine's
    /// clang resolving the basic protector to its default level, and a wrapper's
    /// `-D_FORTIFY_SOURCE` after the arm's own.
    #[test]
    fn a_raised_protector_level_and_a_macro_set_after_the_arm_are_restated() {
        let small = flags(&["-m32", "-fstack-protector", "--param", "ssp-buffer-size=8"]);
        assert_eq!(
            restated(
                &finding("-fstack-protector", "-stack-protector 2"),
                &small,
                "ssp-covers-small-arrays"
            ),
            Some(Restated {
                flags: flags(&[
                    "-m32",
                    "-fno-stack-protector",
                    "--param",
                    "ssp-buffer-size=8"
                ]),
                header: None,
            })
        );
        let off = flags(&["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", "-O2"]);
        let again = restated(
            &finding("-D_FORTIFY_SOURCE=0", "-D_FORTIFY_SOURCE=3"),
            &off,
            "fortify-requested",
        )
        .expect("a macro set after the arm's own");
        assert_eq!(
            again.flags,
            flags(&[
                "-U_FORTIFY_SOURCE",
                "-D_FORTIFY_SOURCE=0",
                "-O2",
                "-include",
                "chard_negative_fortify_requested.h"
            ])
        );
        assert_eq!(
            again.header.as_deref(),
            Some("#undef _FORTIFY_SOURCE\n#define _FORTIFY_SOURCE 0\n")
        );
        let undefined = restated(
            &finding("-U_GLIBCXX_ASSERTIONS", "-D_GLIBCXX_ASSERTIONS"),
            &flags(&["-U_GLIBCXX_ASSERTIONS"]),
            "c",
        )
        .expect("a macro defined after the arm undefined it");
        assert_eq!(
            undefined.header.as_deref(),
            Some("#undef _GLIBCXX_ASSERTIONS\n")
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_header_is_written_fresh_and_never_through_a_link() {
        let dir = std::env::temp_dir().join(format!("chard-forced-header-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let elsewhere = dir.join("elsewhere.h");
        std::fs::write(&elsewhere, "untouched\n").expect("a file to point at");
        let name = dir.join(header_name("a-check"));
        std::os::unix::fs::symlink(&elsewhere, &name).expect("a link at the header's name");
        write_header(&dir, "a-check", "#undef A\n").expect("the header");
        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("the pointed-at file"),
            "untouched\n"
        );
        let written = std::fs::symlink_metadata(&name).expect("the header");
        assert!(written.file_type().is_file(), "{written:?}");
        assert_eq!(
            std::fs::read_to_string(&name).expect("the header"),
            "#undef A\n"
        );
        // A second write replaces the first, and a directory at the name is refused.
        write_header(&dir, "a-check", "#undef B\n").expect("the header again");
        assert_eq!(
            std::fs::read_to_string(&name).expect("the header"),
            "#undef B\n"
        );
        std::fs::remove_file(&name).expect("the header is removed");
        std::fs::create_dir(&name).expect("a directory at the name");
        assert!(write_header(&dir, "a-check", "#undef A\n").is_err());
        std::fs::remove_dir_all(&dir).expect("the scratch directory is removed");
    }

    #[test]
    fn a_finding_no_restatement_answers_is_left() {
        let none = flags(&["-fno-stack-protector"]);
        let basic = flags(&["-fstack-protector"]);
        let all = flags(&["-fstack-protector-all"]);
        let cf = flags(&["-fcf-protection=none"]);
        let function_like = flags(&["-DF(x)=x"]);
        let cases: [(&str, &str, &[String]); 7] = [
            // The arm already asks for no protector: nothing lower to ask for.
            ("-fno-stack-protector", "-stack-protector 2", &none),
            // A level below the arm's is no forced protection.
            ("-fstack-protector-all", "-stack-protector 2", &all),
            // A later word of gcc's sets the protector after any word the arm could carry.
            ("-fstack-protector", "-fstack-protector-strong", &basic),
            // An option that is neither the protector nor a macro.
            ("-fcf-protection=none", "-fcf-protection=full", &cf),
            // A finding that does not stand beside the arm's flags.
            ("-fstack-protector", "-stack-protector 2", &none),
            ("-D_FORTIFY_SOURCE=0", "-D_FORTIFY_SOURCE=3", &basic),
            // A function-like macro is not restated.
            ("-DF(x)=x", "-DF(x)=1", &function_like),
        ];
        for (flag, by, arm) in cases {
            assert_eq!(restated(&finding(flag, by), arm, "c"), None, "{flag} {by}");
        }
    }

    #[test]
    fn a_macro_word_is_restated_as_the_word_leaves_the_macro() {
        let cases = [
            ("-DA=1", Some("#undef A\n#define A 1\n")),
            ("-DA", Some("#undef A\n#define A 1\n")),
            ("-DA=", Some("#undef A\n#define A \n")),
            ("-D_B2=x y", Some("#undef _B2\n#define _B2 x y\n")),
            ("-UA", Some("#undef A\n")),
            ("-DA(x)=x", None),
            ("-D2A=1", None),
            ("-DA-B=1", None),
            ("-DA=1\n#include \"/etc/passwd\"", None),
            ("-O2", None),
            ("-D", None),
        ];
        for (word, expected) in cases {
            assert_eq!(macro_text(word).as_deref(), expected, "{word:?}");
        }
    }
}
