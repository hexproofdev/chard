// SPDX-License-Identifier: BSD-3-Clause

//! The driver a wrapper runs, which is what tells a protection the toolchain forces from a
//! probe that does not work: where a control's own flag does not turn the observable off
//! under the named driver, the same control built by the driver behind it shows whether the
//! detector sees the flag at all.

use std::path::{Path, PathBuf};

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
}
