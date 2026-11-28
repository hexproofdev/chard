/* SPDX-License-Identifier: BSD-3-Clause */

/* -Wuse-after-free and -Wmismatched-dealloc probe (compiler-diag channel). */

/* Not the C library's allocator: each pair is the probe's own, tied by gcc's
 * malloc (deallocator) attribute, so neither reading rests on what a libc's header
 * declares or on free being a builtin (-fno-builtin silences -Wuse-after-free on a
 * hand-declared free). gcc 4.8, 7 and 9 stop on the attribute's arguments, so a
 * compiler below gcc 11 gets the plain attribute; clang says it is gcc 4, and one
 * told to say more ignores the arguments with a warning. noipa keeps gcc from
 * reading the empty bodies: at -O2 it drops a call to a deallocator it can see does
 * nothing, and the mismatched one is not diagnosed. */
#if defined(__GNUC__) && __GNUC__ >= 11
#define CHARD_RELEASED_BY(release) __attribute__((malloc, malloc(release, 1)))
#define CHARD_OPAQUE __attribute__((noipa))
#else
#define CHARD_RELEASED_BY(release) __attribute__((malloc))
#define CHARD_OPAQUE
#endif

void chard_release(void *ptr);
void chard_other_release(void *ptr);
CHARD_RELEASED_BY(chard_release) char *chard_acquire(void);
CHARD_RELEASED_BY(chard_other_release) char *chard_other_acquire(void);

static char chard_cell[2];

CHARD_OPAQUE char *chard_acquire(void)
{
    return &chard_cell[0];
}

CHARD_OPAQUE char *chard_other_acquire(void)
{
    return &chard_cell[1];
}

CHARD_OPAQUE void chard_release(void *ptr)
{
    (void) ptr;
}

CHARD_OPAQUE void chard_other_release(void *ptr)
{
    (void) ptr;
}

#pragma GCC diagnostic warning "-Wunused-variable"

int main(void)
{
    /* The canary: an unused local that must draw a warning if diagnostics are
     * being reported at all. */
    int chard_canary_unused = 0;
    char chard_stack_cell = 0;
    char *p;
    char *q;

    /* The pairing's own canary: a stack object handed to a paired deallocator,
     * which gcc diagnoses by default (-Wfree-nonheap-object) in the same pass as
     * the two warnings read here. Where it is silent, the pairing was not built
     * or that pass did not run (-fsyntax-only), and silence below is no reading. */
    chard_release(&chard_stack_cell);

    /* -Wmismatched-dealloc: one pair's pointer handed to the other pair's
     * deallocator. */
    p = chard_acquire();
    chard_other_release(p);

    /* -Wuse-after-free: a read through a pointer once its deallocator has run,
     * unconditionally, the case the warning's first level covers. A bare
     * -Wuse-after-free is that level; -Wall sets the second. */
    q = chard_other_acquire();
    *q = 1;
    chard_other_release(q);
    return *q;
}
