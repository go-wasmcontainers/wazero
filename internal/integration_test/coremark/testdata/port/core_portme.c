/*
 * See core_portme.h. The harness times the region between start_time and
 * stop_time itself, so both builds are measured over the same kernel.
 */
#include "coremark.h"

volatile ee_s32 seed1_volatile = 0x0;
volatile ee_s32 seed2_volatile = 0x0;
volatile ee_s32 seed3_volatile = 0x66;
volatile ee_s32 seed4_volatile = 1; /* iterations, set by portable_init */
volatile ee_s32 seed5_volatile = 0;

ee_u32 default_num_contexts = 1;

#ifdef __wasm__

#define IMPORT(name) __attribute__((import_module("env"), import_name(#name)))

IMPORT(iterations) ee_s32 host_iterations(void);
IMPORT(start) void host_start(void);
IMPORT(stop) void host_stop(void);
IMPORT(print) void host_print(const char *fmt);

/* Only the format string reaches the host: it is enough to tell which messages
 * CoreMark emitted. */
int
ee_printf(const char *fmt, ...)
{
    host_print(fmt);
    return 0;
}

void
start_time(void)
{
    host_start();
}

void
stop_time(void)
{
    host_stop();
}

static void
set_iterations(int argc, char *argv[])
{
    (void)argc;
    (void)argv;
    seed4_volatile = host_iterations();
}

#else /* native */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static struct timespec begin, end;

int
ee_printf(const char *fmt, ...)
{
    va_list args;
    int     n;

    va_start(args, fmt);
    n = vprintf(fmt, args);
    va_end(args);
    return n;
}

void
start_time(void)
{
    clock_gettime(CLOCK_MONOTONIC, &begin);
}

void
stop_time(void)
{
    clock_gettime(CLOCK_MONOTONIC, &end);
}

static void
set_iterations(int argc, char *argv[])
{
    if (argc > 1)
        seed4_volatile = (ee_s32)atol(argv[1]);
}

#endif

CORE_TICKS
get_time(void)
{
    return 0;
}

secs_ret
time_in_secs(CORE_TICKS ticks)
{
    return (secs_ret)ticks;
}

void
portable_init(core_portable *p, int *argc, char *argv[])
{
    set_iterations(*argc, argv);
    p->portable_id = 1;
}

void
portable_fini(core_portable *p)
{
    p->portable_id = 0;
#ifndef __wasm__
    printf("elapsed_ns=%lld\n",
           (long long)(end.tv_sec - begin.tv_sec) * 1000000000LL
               + (end.tv_nsec - begin.tv_nsec));
#endif
}
