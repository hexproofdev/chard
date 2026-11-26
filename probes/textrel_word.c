/* SPDX-License-Identifier: BSD-3-Clause */

/*`textrel-absent`'s positive control: a second input of that arm's link alone, named after
 *`shared_object.c` on the arm's command line. chard hands it to no other build of any probe.
 *It holds an absolute address in read-only data, which a shared object can only resolve with a
 *text relocation. */

__asm__(".section .rodata\n"
        "\t.globl chard_textrel_word\n"
#if defined(__i386__)
        "\t.balign 4\n"
        "chard_textrel_word:\n"
        "\t.long chard_textrel_word\n"
#else
        "\t.balign 8\n"
        "chard_textrel_word:\n"
        "\t.quad chard_textrel_word\n"
#endif
        "\t.previous");
