/* SPDX-License-Identifier: BSD-3-Clause */

/* Executable probe linked `-no-pie`, for linker defaults a toolchain ties to the PIE link. */

#include <stdio.h>

int main(void)
{
    /* One call through the PLT, so the link has GOT slots for RELRO to cover. */
    puts("chard");
    return 0;
}
