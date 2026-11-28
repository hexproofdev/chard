<!-- SPDX-License-Identifier: BSD-3-Clause -->

# chard: design

## The question

> Given a C toolchain on some distro, which hardening flags are *actually in effect*
> for a build, and how does that differ across distros, distro versions, and gcc vs clang?

chard answers from the artifacts it compiles and from how they run.

The terms used here:

- A **probe** is a small C or C++ program under `probes/`.
- A **check** is one question asked of a probe's build, such as whether a stack canary was
  emitted.
- A **profile** is the set of flags the measured build uses.
- A **report** is the JSON document one `chard measure` run writes, with one verdict per check.
- A **sweep** is one run of the whole probe corpus over a set of machines.

## Non-goals

- chard reads no distribution's packaging spec. It does not ask rpm, dpkg-buildflags or another
  package tool for build flags, since such a query describes only its own image. Real build
  flags can be measured with `--profile explicit --flags`.
- On Linux, it reaches no verdict from a distribution's name or version.
- It gives no verdict about a binary it did not build. `chard elf` and `chard detect --artifact`
  report what a binary contains, with no controls and no verdict. They read it as untrusted
  input (`THREAT_MODEL.md`).
- It does not rank flags. It reports which defect classes the checks bear on (`defects`) and
  what a protection also needs at run time (`boundary`), and leaves the judgement to the caller.

## The control triple

The failure chard cannot tolerate is a **clean-looking zero**: a flag reported off when the probe
never ran or the detector looked in the wrong place. A detector that finds nothing proves
nothing unless it is known to see the thing on this toolchain. So each check builds three
variants, its **arms**:

```text
measured   cc <profile flags> probe.c      <- what's reported
positive   cc <flag forced on> probe.c     <- must show the observable
negative   cc <flag forced off> probe.c    <- must NOT show it
```

The positive and negative arms are the **controls**. The measured verdict is trusted only when
the positive arm shows the observable and the negative arm does not. Otherwise the recipe is
broken on this toolchain, and the check is `probe-invalid`, never `off`, unless a wrapper forces
the flag (below).

The driver's own stderr can make an exception:

- where it says it does not know the positive control's flag or the value the flag was
  given, or refuses to enable it, the flag is one this toolchain lacks, and the check reads
  `unsupported` (`flag-unknown-to-driver`, `flag-refused-by-driver`);
- where it says it does not know the negative control's flag, the triple has no unhardened
  state to compare, and the check reads `indeterminate` (`unhardened-state-unbuildable`).

So can the builds' own files. Where the stderr of a link handed `-Wl,-z,separate-code` does
not name that keyword, and the positive control, the negative control and the measured build
all hold data in a page of code, `separate-code` reads `unsupported`
(`link-keeps-data-in-code-pages`).

A bug in a reader that hides an observable everywhere, such as a wrong padding rule for ELF
notes, also silences the positive arm. The check then reads `probe-invalid` rather than `off`.

**A wrapper can force a flag.** Wolfi's `gcc` is a script that hands the compiler a specs file,
and the file sets `-fno-strict-overflow` after the command line, so the negative arm shows the
observable against its own flag. Where the negative arm, the positive arm and the measured
build all show it, and the driver's compile command sets the arm's flag otherwise or holds
`-fhardened` (`controls.forced_negative.overridden`), chard reads the driver's `-###` listing
for the driver behind the one it ran: gcc prints the path it was run as (`COLLECT_GCC`). Where
that is another file that prints the same `--version` line, chard builds the arms again with
it. Where those arms discriminate, the detector works and the toolchain forces the flag on. The
check then takes the measured build's verdict, `controls` holds the arms the driver behind
built, and `controls.forced_negative` holds the negative arm as the named driver built it.

The compile command's word is what earns the reading. The arms the driver behind builds carry
none of the wrapper's words, so they cannot tell a forced flag from an observable the wrapper
produces another way: a linker word that marks the output, a macro, another option with the
same effect. So the word is held to be the cause: the driver behind, handed the arm's flags and
then each word of the command that sets one of them otherwise, must show the observable at the
level the measured build reads. A word that earns a lower level than a macro the wrapper
defines beside it leaves the check `probe-invalid`, and so does a command with no such word,
as for a check whose control is made of linker words, which the compile command does not carry.
The measured build's own compile command must set each such option with the same word, or the
driver behind gives no reading: a specs file can add a word only where the arm's flag is on
the line, and a different word where it is not.

`-fhardened` counts as that word only by builds. Wolfi's specs file passes it, and on x86_64
gcc 14.4, 15.2, 15.3 and 16.2 then turn the stack-clash guard on against the arm's
`-fno-stack-clash-protection`, with no `-fstack-clash-protection` in the command. No reading of
a command says what the switch set: it stands for several options, and what it turns on depends
on the other words. Beside `-fstack-check` gcc leaves the guard off, and that option's own
stack probes show the observable.

So where the command holds `-fhardened` and no other setting of the arm's options, the driver
behind is asked three things:

- Handed the arm's flags and the switch alone, it shows the observable, as for any word.
- Handed the arm's flags and every word the wrapper's command adds, it shows the observable,
  and handed those words less `-fhardened` it does not.
- The same two builds hold for the words the wrapper adds to the measured build, where they
  are not the words it adds to the arm: a specs file can add other words where the arm's flag
  is absent.

The words count as the wrapper's only where the driver behind, handed them, lists the wrapper's
compile command: the same program, each word as often, the words of one option in the same
order. The check then reads the measured build's verdict, `on` for `stack-clash-guard-page`
behind a specs file that passes `-fhardened` as Wolfi's does, and
`controls.forced_negative.overridden.by` is `-fhardened`. It says nothing of the link words the
switch also stands for. Where one of these builds does not hold, the check is `probe-invalid`
as above.

Where the listing's `COLLECT_GCC` names no other driver, as clang's listing has none, or the
driver behind does not give the reading, and the driver's compile command shows the cause
(`controls.forced_negative.overridden`), chard states the negative arm in a way the toolchain
does not set again. clang raises `-fstack-protector` to its default level where that is higher, as
Alpine's does, so the arm is built with `-fno-stack-protector`. A wrapper that defines
`_FORTIFY_SOURCE` after the command line, as nixpkgs' does, is answered in the source: the arm
is built with `-include` and a header chard writes, which sets the macro as the arm's flag
does. Where the restated arm does not show the observable, the check takes the measured
build's verdict, `controls.negative` is the restated arm and `controls.forced_negative` the arm
as its own flags built it. In every other case the check is `probe-invalid` as above.

A flag a wrapper cancels is not read this way. The same specs file's `-fno-strict-overflow`
cancels `-ftrapv`, so the positive arm is silent, and the check stays `probe-invalid` though
the driver behind shows the observable: the detector was not seen to work on what the wrapper
builds, and silence there is never `off`.

**The controls carry none of the profile's hardening flags.** They ask whether the detector can
tell on from off on this toolchain. Built on the profile, they would ask whether the profile lets
the flag be turned off.

Fedora's `%build_cflags` shows why the two questions differ. It injects hardening through a spec
file that no later flag can override, so every negative control built on that profile would
show the observable.

Some profile flags do reach the arms: those that select the target, the runtime, the headers
and the linker. None of them hardens anything. A check whose flag is off by default has no
negative control. It uses a **clean** build as its negative sample, which carries only the
target and runtime selections.

**Each arm publishes what built it:** its argv, its exit status and, where it ran, its run
record.

**One run can be chance.** `pac-ret-enforced` overwrites a saved return address with an
unsigned one and returns through it. A build that signs its returns fails to authenticate that
address and dies, except where the authentication code the CPU computes for it is zero: an
unsigned address holds zeros where a signed one holds its code. That run reaches the probe's
marker, as a build that signs nothing does. The code fills the bits between the address and
bit 55: 7 bits where addresses have 48, so one signed run in 128 reaches the marker, and 3
bits where they have 52, so one in 8 does. The kernel draws new keys for each run of a
program, so the runs are independent.

A run that reaches the marker is therefore made again, in every arm, until one does not or 16
have. A death by authentication failure reads in any run as it does in the first: present
unless the CPU is read to lack that fault (`FEAT_FPAC`), since a build that signs nothing never
dies by one, and withheld where it is. Absent is read only from 16 runs that each reached the
marker. A signed build gives that once in 2^112 measurements with 7 bits and once in 2^48
with 3, which is the chance of a wrong `off` that is left. Sixteen was chosen for the 3-bit
case: it costs a build that signs nothing fifteen more runs of a program that exits at once,
and leaves less than one wrong `off` in 10^14 measurements. A positive control that reaches
the marker is held to the same rule, where one run of it withheld the triple. The run
record's `earlier_runs` holds the runs before the last.

`pac-ret-enforced` is the one probe whose run is made again (`max_runs` in `chard probes`).
In no other probe does a key the kernel draws for the run decide how the run ends.

**A profile flag the driver refuses is left out of the line.** A compiler older than one flag of
a profile would otherwise fail every measured build. Before any probe, chard hands the driver
the profile's whole line over a one-line program. A word a tool refuses on its own stderr is
taken out and the line tried again, until it builds. The run measures the rest of the line, and
`profile.rejected_flags` names each flag left out, with the tool and its line. Only the measured
builds and a check's regime arm lose the flag. A check whose controls force it still tries it,
and reads what its own triple gives: `unsupported` where the driver refuses the control too.

The line is left as given, and its builds read `build-failed`, where:

- a refused word selects the target, the runtime, the headers or the linker;
- the refusal does not single out a whole word: half of a two-word option, one item of a `-Wl,`
  list of several, one `+` item of a value of several (`gcs` of `pac-ret+gcs`), a bare `-z`
  named fewer times than the line hands it to the linker, or a flag named on a line that names
  a second flag of the profile apart from it;
- every word of `--cxxflags` is refused, since an empty list means the C flags;
- the line still does not build without the refused words.

**A check the guide lists under a removed flag says so.** The guide's inventory lists
`ssp-level`, `canary-emitted` and `ssp-level-emitted` under `-fstack-protector-strong`, and the
controls of the last two force `-fstack-protector-all`. Under a compiler that refuses `-strong`
and takes `-all`, those two read the line without the flag: `off`, or what the compiler protects
by default. That is true of the line as built, and it is not the reading of the profile the
column names. `ssp-level`, whose control forces `-strong`, reads `unsupported`. So every check
the guide lists under a flag removed from a list its builds carry names the flag in its
observation's `profile_flags_removed`, whatever its verdict, a check withheld before any build
among them.
The key changes no verdict and no control. An explicit profile's flag is matched by the guide's
spelling of it, and a flag the guide does not name marks no check. A check the guide lists
elsewhere can read a removed flag and carries no key: `ssp-covers-small-arrays` reads `off`
without `-fstack-protector-strong`. `profile.rejected_flags` is the list of what the run was
made without.

## Four observation channels

| channel | reads | examples |
|---|---|---|
| `macro` | predefined preprocessor macros | `__SSP_STRONG__`, `_FORTIFY_SOURCE`, `__PIE__` |
| `elf-static` | the artifact: dynamic tags, program headers, symbols, notes | `DF_1_PIE`, `PT_GNU_RELRO`, `__stack_chk_fail` |
| `runtime` | the program's exit status, signal and stderr when run | the live `_FORTIFY_SOURCE` level, `-fwrapv` |
| `compiler-diag` | the compiler's stderr | `-Wformat-security`, the default `-std` |

The channels are readers, not independent witnesses. The `macro`, `elf-static` and `runtime`
channels all read one artifact: its embedded macro record, its headers, and a run of it. A
report's `corroboration` says, for each group of checks, what each member read and how many
independent witnesses that is. Every witness comes from one compiler and one flag list, so the
count separates artifacts, not toolchains.

Any input of a build can set a macro: a `-D`, a forced include, a specs file, a wrapper. A macro
reading can therefore say what the artifact does not hold. So where another check reads the
same protection from the artifact or a run of it, that check is the macro check's **twin**. A
macro that reports the operator's request has no twin, and neither do the few checks
`report::MACRO_WITHOUT_TWIN` lists with their reasons. Where the twin reads the opposite, the
macro reading is withheld as `indeterminate` under `macro-contradicted-by-artifact`, and the
twin keeps its verdict.

A twin also answers a reading that would otherwise be withheld. `cxx-assertions-symbol`, whose
positive arm and optimized measured build leave no handler symbol, reads `unsupported` under
`stdlib-leaves-no-handler-symbol` where `cxx-stdlib-assertions` is a measurement whose triple
discriminated: the assertions fire in a run and the optimized build leaves no symbol for them.
A twin never supplies an `on`, `off` or `partial`: `detect` restates each against the measured
build's own decoder.

## Verdict vocabulary

| verdict | meaning |
|---|---|
| `on` | present, and the controls show the detector sees it |
| `off` | absent, and the controls show the detector sees it |
| `partial` | present, but not at the level the OpenSSF guide asks for |
| `unsupported` | the toolchain, C library, architecture or kernel cannot provide it |
| `not-applicable` | the question has no referent in what was measured |
| `indeterminate` | ambiguous, or chard could not pose the question |
| `probe-invalid` | the controls did not discriminate |
| `build-failed` | the build the check needed failed |
| `run-failed` | the run the check needed failed |

A verdict describes the artifact, not the running system. Where the protection also needs
something outside the binary, such as ASLR for PIE, the observation's `boundary` names it.

A **level** is a word on a check's own scale, such as `explicit < basic < strong < all` for the
stack protector:

- `partial` means a level on the scale other than the ask, so only a check that grades a level
  can read it.
- On a check that grades nothing, such as PIE's code model, the word is information beside `on`.
- A level off the scale is `indeterminate`, never the strongest verdict.

`chard probes` lists each check's scale.

Each check has a **polarity**: under `harden` presence is good, and under `weaken` it is bad.

## What a withheld check is about

Each gating rule and each cause a triple withholds under has a **kind**, published as
`gating.kind` and `controls.withheld_kind`. A reader groups withheld cells by it. The kind
decides no verdict: the rule's premise does. A check withheld by neither, such as a
detector's own `indeterminate` over controls that discriminated, carries no kind.

| kind | the reason is about |
|---|---|
| `target` | the check belongs to another architecture or has none on this one |
| `artifact` | the artifact under measurement has no place for the observable |
| `toolchain` | the compiler, the linker, the C or C++ library, or the measured system's own kernel does not offer it |
| `environment` | where it was measured cannot show it: a container, a kernel the caller did not say is the system's own, a processor or machine without the feature, or an emulator |
| `instrument` | chard could not read it |

The schema lists the rules of each kind. Where a rule could sit in two:

- `no-check-on-target` and `arch-outside-table` are `target`, though they publish
  `indeterminate`: chard reads nothing on that architecture, and only a check written for it
  would change that, not a measurement somewhere else.
- `artifact-cannot-carry-observable` is `artifact`, its own kind, and not `target`: the
  artifact is what the question is asked of, and one of another type has no place for the
  observable on any architecture, whatever the toolchain did. An executable not linked as
  PIE has none for `relative-relocs`, and a static link with no dynamic section none for
  `relro`.
- `kernel-lacks-shadow-stack` is `toolchain`: the rule fires only where `--execution` said
  `host` or `vm`, since a container is withheld under `needs-vm` and an unsaid mode under
  `execution-mode-assumed` first, so the kernel is the measured system's own.
  `cpu-lacks-shadow-stack` and the machine rules are `environment`: the processor is the one
  chard's run was handed, in a guest the hypervisor's.
- `stdlib-lacks-observable` is `toolchain`, though it publishes `not-applicable`: the C++
  library in use offers another mechanism, which another check reads.
- `execution-mode-assumed` is `environment`, as `needs-vm` is: what is not known is whether
  the run's kernel is the system's own, and `--execution` says.
- `run-under-emulation` is `environment`: an emulator made the reading, and a native machine
  would not.
- `unhardened-state-unbuildable` and `loader-refuses-execstack` are `instrument`: the
  toolchain or the loader took the triple's absent arm away, which leaves chard nothing to
  compare, and says nothing about whether the protection is there.
- `target-arch-contradicted` and `target-abi-contradicted` are `instrument`: chard's own
  readings of the target disagree.
- The rules on the measured build's own flags, such as `unoptimized-build-cannot-show` and
  `canary-not-asked-for`, are `instrument`: the profile is what is measured, and the probe
  cannot read the protection in that build.
- Every cause of a withheld triple is `instrument`: the controls did not tell the flag from its
  absence. Where a rule reads further, as `libc-declared` and `flag-unknown-to-driver` do, the
  observation carries both kinds, and `gating.kind` is the one that decided.

## The driver as invoked

A report measures a compiler as it was invoked, and `toolchain` records the invocation, each
part read from the driver itself. chard decides no verdict by these keys.

- `driver` is the path run, and `driver_resolved` that path with its links followed.
  Where `--cc` gave a bare name, `driver_search` holds the index of the entry of `PATH` the
  driver was found in (`entry`) and every file of that name on `PATH`, once each and in order
  (`found`), so another driver of the same name later on `PATH` shows. `PATH` itself is not
  published.
- `wrapper` says the driver is a wrapper around another driver (`around`). gcc's `-###` listing
  names the driver that printed it (`COLLECT_GCC`); clang's names the program that runs its
  `-cc1` compile. Where that is another file than the driver resolves to, and both print the
  same `--version` line, the driver is a wrapper. A compiler cache's masquerade entry is one.
  The key says what stands behind and nothing of whether a wrapper hardens.
- `wrapper.added` lists the words of the compile command the wrapper lists for an empty compile
  that the driver behind does not list, as the compiler is handed them. It is empty where the
  wrapper added no word to that command; a word it removes or replaces does not show, beyond
  the replacing word. `wrapper.added_unread` stands in its place where the two compile commands
  could not be compared. The specs and configuration files a driver read are in `config_files`.
- `wrapper_unread` says why the listing could not tell. It never means there is no wrapper.
- `config_added` says what each file of `config_files`, alone, adds to that compile command
  (`added`) and takes from it (`removed`). chard opens no file: the driver lists the empty
  compile with the file and again without it, clang under `--no-default-config` with and
  without `--config=`, gcc with and without `-specs=`, and behind a wrapper the driver listed
  is the one behind. The two commands are compared word by word, in order. So a file the
  driver includes is followed; what a file adds to a link, or only under an
  optimization flag or for C++, does not show. `added_unread` stands in their place where
  there are not two listings to compare, as where gcc reads a `specs` file from its own
  directory with no word naming it, or clang 14 refuses `--no-default-config`.

The compiler runs in a cleared environment, so a default a wrapper takes from the environment
is not in the reading. Where the driver is a wrapper, a warning says so and names `--env`, which
passes a variable through. No default changes: the environment stays cleared.

## One binary

chard is a single Rust binary. The machine under test needs only the toolchain under test, with
no Python. ELF is parsed with safe Rust over bytes, never by running `readelf`, whose output
format drifts across binutils versions.

## Containers vs VMs

A container covers `macro`, `compiler-diag`, `elf-static` and the runtime checks that do not
depend on the kernel. Behaviour the kernel enforces needs the run's own kernel, because a
container shares its host's.

Four checks declare `needs_vm`: `noexecstack-enforced`, `shadow-stack-enforced`,
`bti-enforced` and `pac-ret-enforced`.

They are measured only on the caller's word that the kernel is the system's own. chard cannot
confirm that word, but it refuses it where a sign of a container contradicts it. Where the
architecture gate lets the four through:

| `--execution` | the four checks read |
|---|---|
| `host` or `vm` | a measurement |
| `container` | `indeterminate` under `needs-vm` |
| not given | `indeterminate` under `execution-mode-assumed` |

Both withhold the reading as `indeterminate`, so they fail `--fail-on-missing`, and `--allow`
excuses neither. A plain `chard measure` on a bare host therefore needs `--execution host`. A
kernel or machine without the feature is named by its own rule, such as
`kernel-lacks-shadow-stack` or `machine-lacks-bti`. A run in a container uses its host's kernel,
so its kernel-dependent readings belong to the host, not to the distribution in the container.
