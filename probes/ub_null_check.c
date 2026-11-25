/* SPDX-License-Identifier: BSD-3-Clause */

/* -fno-delete-null-pointer-checks probe (elf-static channel).
 *
 * The shape has a kernel CVE behind it. CVE-2009-1897 in the tun driver was a
 * dereference followed by a null check: `struct sock *sk = tun->sk;` and then, later,
 * `if (!tun) return;`. The compiler reasoned that dereferencing `tun` proved it
 * non-null, deleted the check as dead, and turned a defensive test into a null
 * dereference at address 0, which on a kernel with a mappable zero page is a
 * privilege escalation rather than a crash.
 *
 * The code was wrong; the point is that the *check the author wrote* is the thing
 * that disappeared, and nothing in the build output said so.
 *
 * ## The shape
 *
 * A load the compiler must keep, followed by a null check whose branch calls an
 * external no object defines. A compiler that takes the load as proof the pointer is
 * not null deletes the check and the call behind it, and the object it writes holds no
 * reference to `chard_null_branch_kept`. A compiler told to keep the check keeps the
 * call, and the object holds the reference. The unconditional call to
 * `chard_null_anchor` is in the object either way, which is how the reader knows it
 * attributed this function's references at all.
 *
 * Nothing runs. The probe is compiled and not linked, so the load never executes and
 * the reading does not depend on whether address 0 is mapped where chard runs.
 *
 * ## Why the load is volatile
 *
 * A dead load (`int unused = *p;`) does not do. LLVM removes it before it infers
 * anything from it, so clang keeps the check behind a dead load with the flag or
 * without it, and a probe built on one cannot tell clang's two states apart. A load
 * through a volatile-qualified lvalue survives in both compilers, and both infer from
 * it.
 *
 * ## A build that was not optimized
 *
 * It keeps every branch, this one included, whatever the flag says, so the check's
 * survival there shows nothing about the flag. The call to `chard_null_unoptimized`
 * sits behind a branch on a local zero, which every level above -O0 folds, and its
 * reference in the object marks the build as one that cannot answer.
 *
 * ## A null sanitizer
 *
 * -fsanitize=null puts its own null test before the load. Where that test aborts or
 * traps, gcc sees the probe's check as dead behind it and removes the call with the
 * flag passed, so the object would read as if the flag did nothing. The function is
 * built without that sanitizer, which leaves the flag's own effect: gcc stops
 * deleting null checks under -fsanitize=null whether or not the flag is passed, and
 * the object shows the call; clang's objects are the same with the attribute and
 * without it. gcc before 5 has no __has_attribute and gets no attribute.
 *
 * ## Measured
 *
 * The undefined `chard_null_*` symbols of the object, x86_64 unless noted:
 *
 *   -O0, either setting of the flag     anchor, branch_kept, unoptimized
 *   -O1 to -O3, -Os, -Oz, -fno-delete   anchor, branch_kept
 *   -O1 to -O3, -Os, -Oz, -fdelete      anchor
 *   -O1 to -O3, -Os, -Oz, no flag       anchor
 *
 * on gcc 9.4, 11.4, 12.2 (also i386), 13.3, 14.4, 15.2, 15.3 and 16.2 (also aarch64)
 * and clang 10.0, 14.0, 15.0, 18.1, 22.1 (also aarch64) and 23.1; gcc 9.4 and 11.4
 * have no -Oz. -Og reads as -O1 does on all of them but gcc 9.4 and 11.4, which keep
 * the check at -Og without the flag.
 *
 * Under -fsanitize=null and -fsanitize=undefined at -O2, recovering, aborting
 * (-fno-sanitize-recover) and trapping (-fsanitize-undefined-trap-on-error, and
 * -fsanitize-trap where the compiler has it), on gcc 9.4, 11.4, 12.2, 13.3, 14.4, 15.2
 * and 16.2 and clang 10.0, 14.0, 15.0, 18.1, 22.1 and 23.1: gcc keeps the call with the
 * flag and without it, clang with the flag only.
 */

#include <stdio.h>

#include "chard_selfreport.h"

CHARD_EMIT_REPORT;

#undef chard_null_anchor
#undef chard_null_branch_kept
#undef chard_null_unoptimized
#undef chard_null_probe
#undef keep
#undef p
#undef u
#undef if
#undef int
#undef void
#undef extern
#undef return
#undef volatile
#undef __attribute__
#undef used
#undef no_sanitize
#undef no_sanitize_undefined
#undef CHARD_NULL_UNSANITIZED

#if defined(__has_attribute)
#if __has_attribute(no_sanitize)
#define CHARD_NULL_UNSANITIZED __attribute__((no_sanitize("null")))
#elif __has_attribute(no_sanitize_undefined)
#define CHARD_NULL_UNSANITIZED __attribute__((no_sanitize_undefined))
#endif
#endif
#ifndef CHARD_NULL_UNSANITIZED
#define CHARD_NULL_UNSANITIZED
#endif

extern void chard_null_anchor(void);
extern void chard_null_branch_kept(void);
extern void chard_null_unoptimized(void);

CHARD_NULL_UNSANITIZED __attribute__((used)) int chard_null_probe(int *p)
{
    int keep = 0;
    int u = *(volatile int *)p;

    if (!p) {
        chard_null_branch_kept();
        return 0;
    }
    if (keep) {
        chard_null_unoptimized();
    }
    chard_null_anchor();
    return u;
}
