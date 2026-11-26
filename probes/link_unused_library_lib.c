/* SPDX-License-Identifier: BSD-3-Clause */

/* The library the `as-needed` probe links and never calls. */

int chard_unused_function(void);

int chard_unused_function(void)
{
    return 7;
}
