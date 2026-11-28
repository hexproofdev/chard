<!-- SPDX-License-Identifier: BSD-3-Clause -->

# Changelog

This file lists the changes to chard's output contract, the part a pipeline can break on.

The contract is the shape of a report, a matrix, `detect`'s output and the error envelope. The
schemas in [`schema/`](schema/) describe them, led by
[`schema/chard-report.schema.json`](schema/chard-report.schema.json). DESIGN.md states the
verdict vocabulary, and `chard --help` the exit statuses and the error envelope's classes.

`chard_schema`, in every JSON document chard writes but `elf`'s, is the number to gate on. A key
chard adds is not a change, and a consumer ignores keys it does not know. An enumeration is closed
or open: adding a value to a closed one raises `chard_schema`, and an open one, spelt `anyOf` of
the known values and any string, may gain one. Removing or renaming a key or a value, or changing
a value's type or meaning, raises `chard_schema`. The CLI's contract states this rule (`chard --help`).

## 0.2.1

`chard_schema` stays `2`. What a pipeline that ran chard 0.2.0 changes:

1. Under clang 3.4, expect `ubsan-trap-mode` to read `unsupported` under
   `flag-unknown-to-driver` where 0.2.0 read `build-failed`: the probe uses `_Nonnull` only
   where the compiler has it, and that clang does not know `-fsanitize-trap=undefined`. A
   profile that defines or undefines `__clang__` gets a measured reading of the check, where
   0.2.0 read `build-failed` under gcc for `-D__clang__` and otherwise withheld it under
   `macro-supplied-by-profile`.
2. Where a compiler or linker refuses a flag of the profile, expect readings where 0.2.0 read
   `build-failed` in each cell whose measured build carried the flag: the measured builds are
   made without it, and a check whose control forces it reads `unsupported` under
   `flag-unknown-to-driver` where the driver refuses the control too.
   `linker-default-noexecstack`, which read `indeterminate` there with `gating.rule`
   `clean-link-unmatched-by-measured`, reads what it reads in the `bare` profile. Read
   `profile.rejected_flags` for the flags left out, and `profile.cflags`, `cxxflags` and
   `ldflags` for what the measured builds were handed. `digest.profile.meaning` then says the
   lists omit the refused flags, and chard 0.2.0's `digest`, `table` and `matrix` refuse such a
   report. The diagnostic's `context` is `profile-flag-removed`. DESIGN.md lists the refused
   flags that are kept, where the cells read `build-failed` as before.
3. Where a script runs `measure --fail-on-missing` on such a toolchain, a `build-failed` cell
   that failed the gate under 0.2.0 no longer does where it now reads `on`, `off`, `partial` or
   `unsupported`. One that now reads `probe-invalid` or `indeterminate` still does.
4. Do not derive an `explicit:` id from `flags_sha256`: the id digests the lists as given, and
   `flags_sha256` the lists as passed, which differ where `rejected_flags` is present. Two
   `openssf-tldr` reports can carry different lists; `flags_sha256` tells them apart.
5. Read `no-delete-null-pointer-checks` on the `elf-static` channel, where 0.2.0 had it on
   `runtime`: `chard detect` over a stored 0.2.0 report finds no reading of the check, and
   exits 1. In an optimized build expect `on` or `off` under clang 10 and later and under gcc
   4.8 to 6, where 0.2.0 read `probe-invalid`. In an unoptimized build, which `bare` is where
   the toolchain adds no `-O` of its own, those compilers read `indeterminate` with
   `gating.rule` `unoptimized-build-cannot-show`. Under `-flto` the check reads `indeterminate`
   with `artifact-lacks-run-witness`, and where the compiler writes no ELF object
   `indeterminate` with no rule. A profile that defines or undefines `__OPTIMIZE__` gets a
   measured reading, where 0.2.0 withheld it under `macro-supplied-by-profile`. clang 3.8 to 9
   reads `probe-invalid` as before, optimized or not.
6. Where a list of check ids is fixed, add `relro-shared-object` and `relro-no-pie`, which read
   RELRO on a shared object linked `-shared -fPIC` and on an executable linked `-no-pie`, from
   the probes `shared-object-defaults` and `no-pie-defaults`. `relro` is unchanged and reads
   the executable the driver links by default. A driver that refuses `-no-pie`, as gcc 4.6 and
   4.8 do, reads `relro-no-pie` `indeterminate` under `probe-unmeasured`; gcc 4.4 and earlier
   warn on the flag and link, and read the executable they build.
7. On aarch64 with BTI, expect `bti-enforced` to read `on` or `off` where 0.2.0 read
   `probe-invalid` under a compiler that builds PIE by default, as Debian 13's gcc 14.2 does.
   Where the startup objects carry no BTI note, as Debian 12's do, it reads `unsupported` with
   `gating.rule` `link-drops-marking`, as `branch-protection-marked` does there.
8. Where the driver is a wrapper around gcc that sets a flag after the command line, expect the
   measured build's reading, `on` for a protection it forces, where 0.2.0 read `probe-invalid`
   under `negative-also-shows` or `negative-overridden`. Read `controls.forced_negative`,
   present on those cells, for the negative control as the wrapper built it; its `overridden`
   names the word of the wrapper's compile command that set the control's flag, or
   `-fhardened` where the command holds that switch and no such word. Beside it
   `controls.positive`, `negative` and `regime_negative` are built by the driver behind the
   wrapper, which each one's `build.argv` names. `stack-clash-guard-page` reads `on` behind a
   specs file whose `-fhardened` turns the guard on (`overridden.by` is `-fhardened`), where
   the driver behind, handed the words the wrapper adds, shows the guard with the switch and
   not without it. A cell reads `probe-invalid` as before where the compile command names
   neither such a word nor `-fhardened`, or the driver behind does not show the word to give
   the measured build's reading: a wrapper that passes `-fstack-check` beside `-fhardened`,
   and a check whose control is made of linker words. It reads `probe-invalid` too where gcc's
   listing names no other driver, the driver it names shows the observable too, or the
   measured build's compile command does not set the option with that word, as behind a specs
   file that adds the word only where the control's flag is on the line, and 18 does not
   apply.
9. Where `profile.rejected_flags` is present, read `profile_flags_removed` on an observation
   before taking its verdict as the profile's: it names each flag removed from a list the
   check's builds carry that the OpenSSF guide lists the check under. Under a compiler that
   refuses `-fstack-protector-strong`, `canary-emitted` and `ssp-level-emitted` read the line
   without it, as in entry 2, and carry the flag there, as `ssp-level` does, whose control
   forces the flag and reads `unsupported`. A check the guide lists under another flag carries
   no key though it may read the removed one, as `ssp-covers-small-arrays` does. No verdict
   moves.
10. Where a driver refuses a control's flag in words 0.2.0 did not read, expect `unsupported`
    under `flag-unknown-to-driver` where it read `probe-invalid` or `indeterminate`: `gcs-macro`
    and `gcs-marked` under a gcc or clang that has `-mbranch-protection=` and not its `gcs`
    value, and `incompatible-pointer-types-is-error` and `int-conversion-is-error` under gcc
    4.8.5, which has neither warning. gcc 4.4.3 and 4.2.4 word the refusal `No option`, which is
    not read: there the two still read `probe-invalid` and `indeterminate`. The same words leave
    a refused flag out of a profile (entry 2). Under a driver without `-no-pie`, as gcc 4.8.5,
    and a profile that adds flags, expect a reading where 0.2.0 read `indeterminate` under
    `link-inputs-unmatched-by-arms`, for `noexecstack`, `noexecstack-enforced`, `cet-marked` and
    the other checks of that rule; `listings.<probe>.link.arms.flags` is then the arms'
    selection without `-no-pie`.
11. To label a report by the compiler as invoked, read three new keys of `toolchain`. Where
    `--cc` gave a bare name, `driver_search` holds the index of the `PATH` entry `driver` was
    found in (`entry`) and each file of its name on `PATH` once (`found`), the driver first.
    `wrapper` names the driver behind a wrapper (`around`) and the compile command's words it
    added (`added`), or why they could not be compared (`added_unread`); `wrapper_unread` says
    why the listing could not tell whether the driver is a wrapper. A warning under the context
    `toolchain.wrapper` says the compiler ran in a cleared environment and names `--env`. No
    verdict moves, and `run.inputs_sha256` digests none of the three.
12. Under gcc 14 and later, expect `hardened-downgrade-warned` to read `off` where 0.2.0
    withheld it under `canary-not-asked-for` in a profile without `-Wall`: the probe now turns
    its canary on itself, and its controls no longer pass `-Wall`. No cell names that rule now.
    Under `-fdiagnostics-color`, expect `on` where gcc reported the downgrade and 0.2.0 read
    `off`: the colour's escape sequences are taken out before the read.
13. On musl, expect `as-needed` to read `on` or `off` where 0.2.0 read `probe-invalid`. The
    probe links a library of its own, `libchard_unused.so`, where it linked libm, which musl's
    C library contains; the `DT_NEEDED` entry the check reads is that library's everywhere.
    The library is built shared only, so a profile that links `-static` reads `build-failed`.
    It is built with GNU ld's `-soname` and `-rpath-link`. Where the link stops on one the
    linker does not know, as Apple's ld does, no library is built and the check reads
    `indeterminate` with `gating.rule` `probe-unmeasured`. On macOS that is each built-in
    profile; 0.2.0 read `indeterminate` there under `bare` and `bare-optimized`, from the
    Mach-O artifact, and `build-failed` under `openssf-tldr`, whose linker flags Apple's ld
    refused and the measured builds now leave out (entry 2). Where a refused flag of the
    profile stays in the measured build, the check reads `build-failed` as before.
14. On aarch64, expect `textrel-absent` to read `on` or `off` under clang where 0.2.0 read
    `probe-invalid`. Its positive arm now links a second input, `textrel_word.c`, holding an
    address in read-only data, and each of its positive lists carries
    `-Wl,-u,chard_textrel_word`; on aarch64 the list is `-Wl,-z,notext` and that root, without
    the `-mcmodel=large` that ld.bfd and lld refused under clang. The probe listing carries the
    input in `positive_inputs`, and `positive_control_by_arch`.
15. Under gcc 4.4 to 7, expect `conversion-warns-on-narrowing` and `warn-extra` to read `on` or
    `off` where 0.2.0 read `probe-invalid`: the older wording of the two warnings is read.
    Under gcc 4.2.4 `conversion-warns-on-narrowing` reads `probe-invalid` as before, and under
    gcc 4.0.3 both do.
16. On glibc below fortify level 2, as `bare-optimized` builds where the compiler sets no
    fortify level, expect `strict-flex-arrays-enforced` to read `off` where 0.2.0 read
    `indeterminate` under `fortify-below-the-subobject-level`, where the build bounds no
    trailing array. The probe now prints `CHARD-SFA-BOUND`, the sizes `strict-flex-arrays`
    reads, from its own build. Where they give a level above 0, or the line is missing or
    unanswered, the cell is withheld as before. A profile that defines `__USE_FORTIFY_LEVEL`
    has it withheld under `macro-supplied-by-profile`. Under `measure --fail-on-missing` the
    cell no longer counts as missing.
17. Where a library's optimized build leaves no assertion handler symbol, as libstdc++ 11's
    does under g++, expect `cxx-assertions-symbol` to read `unsupported` with `gating.rule`
    `stdlib-leaves-no-handler-symbol` where 0.2.0 read `probe-invalid` under
    `positive-silent`, in an optimized measured build with no handler symbol, beside a
    `cxx-stdlib-assertions` measured over controls that discriminated. Under `bare`, an
    unoptimized build, the cell reads `probe-invalid` as before. Under `measure
    --fail-on-missing` the cell no longer counts as missing. Add the rule where a list of
    rules is fixed.
18. Where no driver behind tells, the driver's compile command sets a negative control's flag
    otherwise and the measured build shows the observable, expect the measured build's reading
    where 0.2.0 read `probe-invalid` under `negative-overridden`: `ssp-covers-small-arrays`
    under a clang whose default stack-protector level is strong, as Alpine's is, and any check
    whose negative control sets a macro, under a wrapper that defines the macro after the
    command line, under clang as under gcc: the fortify checks where it defines
    `_FORTIFY_SOURCE` and the build optimizes, and `cxx-hardening-requested` where it defines
    `_GLIBCXX_ASSERTIONS`. `fortify-enforced-dynamic` stays `probe-invalid` under
    `positive-overridden` where the wrapper's level is below 3. `controls.forced_negative` is
    the control as its own flags built it, and `controls.negative` the same control restated
    and built by the same driver: with `-fno-stack-protector`, or with the control's flags
    followed by `-include` and a header chard writes that sets the macro. `controls.positive`
    is the named driver's.
19. On a C library with no `_FORTIFY_SOURCE` implementation, as musl without fortify-headers,
    expect `fortify-effective` to read `unsupported` with `gating.rule` `libc-declared`, as the
    other fortify checks but `fortify-requested` do there, where 0.2.0 read `probe-invalid`
    under `positive-indeterminate`. On OpenBSD `fortify-level-ge-2-percent-n` is the exception
    and reads `probe-invalid` as before: its `printf` aborts on `%n`.
20. Where a pipeline keeps its own list of rule ids to group withheld cells, read the kind
    instead: `gating.kind` beside `gating.rule` and `controls.withheld_kind` beside
    `controls.withheld_because`, each `target`, `artifact`, `toolchain`, `environment` or
    `instrument`, an open enumeration. Every cause of a withheld triple is `instrument`; where
    a rule decided the verdict, the observation's kind is `gating.kind`. An observation with
    neither a rule nor a cause, one `coverage.withholding` counts under `no_named_cause`,
    carries no kind. The digest carries neither key. DESIGN.md says why each rule that could
    sit in two kinds sits where it does. No verdict, premise or rule id moves.
21. Under gcc 4.2.4 with glibc 2.7 and gcc 4.0.3 with glibc 2.3.6, expect
    `stack-clash-guard-page` to read `unsupported` under `flag-unknown-to-driver` where 0.2.0
    read `build-failed`. The probe used `ULLONG_MAX`, which those C libraries define only for
    C99, and those compilers compile gnu89 by default.
22. Under gcc 4.4 and earlier, expect `format-mismatch-warned` to read where 0.2.0 read
    `probe-invalid`: that gcc's wording of the warning, `'%d' expects type 'int'`, is read.
    Under `bare`, gcc 4.4.3 reads `on` and gcc 4.2.4 `off`; `openssf-tldr` passes `-Wformat`,
    which asks gcc 4.2.4 for the warning. gcc 4.0.3 reads `probe-invalid` as before: it does
    not warn about the probe's unused variable, which the check needs before it reads a build
    with no format warning as one without the protection.
23. Under a compiler without `__builtin_object_size`, as gcc 4.0, expect
    `fortify-enforced-dynamic`, `fortify-level-ge-2-subobject`, `strict-flex-arrays` and
    `strict-flex-arrays-enforced` to read where 0.2.0 read `build-failed`. Their probes ask no
    object size there and print `object-size=none`, and a run that prints it reads neither
    `on` nor `off`. Under gcc 4.0.3 the four read as under gcc 4.2.4: `unsupported`
    under `flag-unknown-to-driver`, and `fortify-level-ge-2-subobject` `probe-invalid`.
24. On aarch64, where `pac-ret-enforced` is read, expect `on` for a build that signs its
    returns in the measurements where 0.2.0 read `off`, and a reading where 0.2.0 read
    `probe-invalid` under `positive-silent`. The unsigned return address the probe writes
    passes authentication where the code computed for it is zero, one run in 128 with 48-bit
    addresses, and 0.2.0 read one run of the measured build and one of the positive control.
    A run that reaches the probe's marker is now made again, up to 16 runs, which
    `chard probes` lists as `max_runs`. An authentication failure in any of them reads `on`
    as before, and `off` is read from 16 runs that each reached the marker. Where the check
    was withheld it still is, as on a CPU without `FEAT_FPAC` under `cpu-shows-no-fpac`.
    `earlier_runs`, a new key of a run record, holds the runs before the last: 15 under an
    `off` and under the negative control, and under an `on` the runs that reached the marker
    before the failure, most often none. A report 0.2.0 wrote holds one run, so
    `chard detect` replays its `off`, a positive control that reached the marker and its
    negative control as `indeterminate`, and exits 1. DESIGN.md gives the chance of a wrong
    `off` that is left.
25. Under gcc 4.2.4 and 4.0.3, expect `noexecstack-enforced` to read `on` in each built-in
    profile where 0.2.0 read `build-failed`. On x86_64 the probe called
    `__builtin___clear_cache`, which gcc has from 4.3 on, wherever the compiler had no
    `__has_builtin`, and the link failed. The call emits nothing on x86_64 and is now made
    there from gcc 4.3 on.
26. Under clang 1.1, expect `zero-call-used-regs` to read `probe-invalid` under
    `positive-indeterminate` where 0.2.0 read `build-failed`. The probe binds a variable to a
    named register, which that clang refuses. Under a clang that defines no `__clang_major__`
    the probe now binds none and prints `ZCUR unbound-register`, and a run that prints it reads
    neither `on` nor `off`. That clang accepts `-fzero-call-used-regs=used-gpr` silently, so
    the check cannot read `unsupported` there. A profile that defines or undefines
    `__clang__`, or undefines `__clang_major__` under clang, gets no reading of the check, where
    0.2.0 read it: it reads `indeterminate` under `macro-supplied-by-profile`, or
    `probe-invalid` where the macros take the probe to the branch with no witness.
27. Where the driver announces a configuration file (`toolchain.config_files`), expect a new
    key beside it, `toolchain.config_added`: for each file, the words the driver adds to the
    compile command with that file alone (`added`) and the words it then leaves out
    (`removed`), or why the two could not be listed (`added_unread`). chard opens no file. The
    driver lists an empty C compile with the file and again without it, clang under
    `--no-default-config` with and without `--config=`, gcc with and without `-specs=`, and
    behind a wrapper the driver listed is `toolchain.wrapper.around`, so a specs file a wrapper
    names is read apart from the wrapper. A word a file adds only under an optimization flag,
    for C++ or to a link does not show. A `specs` file gcc reads from its own directory and a
    clang that refuses `--no-default-config` read `added_unread`. No verdict and no
    `profile.flags_source` moves.
28. Where the stderr of a link handed `-Wl,-z,separate-code` does not name that keyword and
    the link still holds data in a page of code, expect `separate-code` to read `unsupported`
    with `gating.rule` `link-keeps-data-in-code-pages`, a new rule of kind `toolchain`, where
    0.2.0 read `probe-invalid`. The reason names the sections the positive control's own file
    holds in a page an executable segment maps. Fedora 45 reads so in each built-in profile:
    GNU ld 2.47 puts its one read-only segment before the code, and the RELRO sections start
    in the code segment's last page. So do OpenCloudOS 9's GNU ld 2.41, whose three segments
    share a page of the file; GNU ld 2.20.1, 2.18 and 2.16.91, which do not know the keyword
    and do not say so; and the Android NDK r30's clang at API level 21, whose link line
    carries `--no-rosegment`. The negative control and the measured build must hold data in a
    page of code too: where a profile's own linker words keep the code apart, as
    `-Wl,-z,norelro` does under GNU ld 2.47, the check reads `probe-invalid` as before.
    `measure --fail-on-missing` no longer names the cell among the checks not settled. No
    other check moves.
29. Where an artifact stores `.comment`, `.GCC.command.line`, `.chard.report` or its
    section-name table compressed (`SHF_COMPRESSED`, as `eu-elfcompress --name` leaves a
    section that is not allocated), expect an `unread` entry in the artifact's `truncations`
    and nothing read from the section, where 0.2.0 read the compressed bytes as the
    section's contents and recorded nothing. chard does not decompress. A compressed
    `.comment` is recorded under `comment`, and `toolchain.linker.artifact` leaves the
    artifact uncounted, where 0.2.0 could miss a linker's line in it. The other three are
    recorded under `section-names`, and each check that declares that table is withheld
    under `artifact-unreadable`; a compressed name table leaves `.comment` unread too. A
    compressed `.dynstr` is recorded `unread` under `dynstr` where it is found by name,
    which is where no `DT_STRTAB` lies in a `PT_LOAD` segment. A symbol table, its string
    table and a relocation section are read as stored, compressed or not.
30. Where a list of check ids is fixed, add `use-after-free-warned` and
    `mismatched-dealloc-warned`, from the probe `warn-alloc`: whether gcc diagnoses a read
    through a pointer after its deallocator ran (`-Wuse-after-free`, gcc 12 and later), and a
    pointer handed to a deallocator that does not match its allocator (`-Wmismatched-dealloc`,
    gcc 11 and later). Where gcc has the flag, `-Wall` turns it on, so expect `on` in
    `openssf-tldr` and `off` in `bare`. Where gcc does not know the flag, and under clang,
    which has neither, the check reads `unsupported`. The allocators are the probe's own,
    paired by gcc's `malloc` attribute, and `-fno-builtin` moves neither reading. Under
    `-flto` without `-ffat-lto-objects`, gcc 11.4 to 16.2 give no `-Wmismatched-dealloc` and
    gcc 12.2 no `-Wuse-after-free`, and those checks read `off`. Silence reads `off` only
    beside both of the probe's own warnings, an unused variable and a stack object handed to
    its deallocator (`-Wfree-nonheap-object`, on by default): under `-fsyntax-only`,
    `-Wno-free-nonheap-object` or a profile that undefines `__GNUC__`, the second is missing
    and a check that draws no warning reads `indeterminate`. Two defect classes are new,
    `use-after-free` (CWE-416) and `mismatched-deallocation` (CWE-762). No other check moves.

## 0.2.0

What a pipeline that ran chard 0.1.0 changes:

1. Accept `chard_schema` `2` in a report and a matrix, and keep `1` for `detect`'s output, the
   probe listing and the error envelope. Validate each against its schema under `schema/`.
2. Read a stored 0.1.0 report with chard 0.1.0, or measure again: `table`, `matrix`, `digest`
   and `detect` refuse it. Build every matrix again from reports this release measured.
3. Accept `chard-predicate/2` where a pin on `decoder.language` names `chard-predicate/1`.
4. Give every switch over an open enumeration a default arm.
5. Where a list of check ids is fixed, add `rwx-segment-absent`, `bti-enforced`,
   `pac-ret-enforced` and `optimization-applied`.
6. Where a script tests `measure --fail-on-missing` for exit 1, take exit 4 too. Decide whether
   to pass `--allow no-check-on-target`, and if so compare `coverage.gate.excused` with the
   checks you expect excused.
7. In an explicit profile, name an input file in `--flags`, `--cxxflags` or `--ldflags` by its
   absolute path.
8. Pass ccache settings as `--env CCACHE_COMPILER=...`, `CCACHE_PATH` or `CCACHE_PREFIX`, and
   drop `CCACHE_DISABLE`, `CCACHE_NODISABLE` and `CCACHE_CONFIGPATH`.
9. Compare digests, run ids and macro-dump records only between reports of one chard build,
   and artifact digests only under `--normalize`.
10. Read `arch` in a matrix or table as the target's architecture, and expect `machine` in a
    cell's key.
11. Stop chard's child too where a supervisor stops chard, through its cgroup or container.
12. Match diagnostics on ids, rules and `context`, not on text.

Verdicts move where a check now reads a toolchain more exactly; run the checks your gate needs
on each toolchain, profile and architecture it covers before relying on 0.1.0's results.

## 0.1.0

The first publication. `chard_schema` is `1`; the schemas under `schema/` and DESIGN.md
describe the contract as published, and no earlier report, matrix or `detect` output exists for
this file to compare against.
