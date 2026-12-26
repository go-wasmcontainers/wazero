/*
 * CoreMark port used by ../../coremark_test.go, for wasm32 (freestanding) and
 * for a native reference build of the same sources. Derived from CoreMark's
 * barebones/core_portme.h (Copyright 2018 EEMBC, Apache License 2.0, see
 * ../LICENSE.md). Only the port is ours: the core_*.c files are unmodified.
 */
#ifndef CORE_PORTME_H
#define CORE_PORTME_H

#include <stddef.h>
#include <stdint.h>

#define HAS_FLOAT   0
#define HAS_TIME_H  0
#define USE_CLOCK   0
#define HAS_STDIO   0
#define HAS_PRINTF  0

#define COMPILER_VERSION __VERSION__
#define COMPILER_FLAGS   "-O3"
#define MEM_LOCATION     "STACK"
#define MEM_METHOD       MEM_STACK
#define SEED_METHOD      SEED_VOLATILE

typedef int16_t   ee_s16;
typedef uint16_t  ee_u16;
typedef int32_t   ee_s32;
typedef float     ee_f32;
typedef uint8_t   ee_u8;
typedef uint32_t  ee_u32;
typedef uintptr_t ee_ptr_int;
typedef size_t    ee_size_t;

#define align_mem(x) (void *)(4 + (((ee_ptr_int)(x)-1) & ~(ee_ptr_int)3))

#define CORETIMETYPE ee_u32
typedef ee_u32 CORE_TICKS;

#define MULTITHREAD       1
#define USE_PTHREAD       0
#define USE_FORK          0
#define USE_SOCKET        0
#define MAIN_HAS_NOARGC   0
#define MAIN_HAS_NORETURN 0

extern ee_u32 default_num_contexts;

typedef struct CORE_PORTABLE_S
{
    ee_u8 portable_id;
} core_portable;

void portable_init(core_portable *p, int *argc, char *argv[]);
void portable_fini(core_portable *p);

#define PERFORMANCE_RUN 1

int ee_printf(const char *fmt, ...);

#endif /* CORE_PORTME_H */
