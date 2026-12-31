/*
 * rail_core.h - Level 0 Pure ISO C11 STB Single-Header Foundation Library
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Contactless cEMV Transit Platform (1B transactions/day architecture).
 *
 * Engineering Discipline: Carmack + Torvalds + Sweeney
 *   - Pure ISO C11 (-std=c11 -Wall -Wextra -Werror -Wpedantic -Wvla)
 *   - Zero hot-path malloc/free (linear arenas, bounded buffers, zero-copy views)
 *   - Zero floating-point currency (int64_t minor units + checked 128-bit math)
 *   - Always-on release invariants, constant-time crypto, guaranteed memory wipes
 *   - Hardware cycle (rdtscp/cntvct_el0) + nanosecond per-thread HDR telemetry
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_core.h"
 *   In EXACTLY ONE .c file:   #define RAIL_CORE_IMPLEMENTATION
 *                             #include "rail_core.h"
 */

#ifndef RAIL_CORE_H
#define RAIL_CORE_H

#if !defined(_WIN32)
  #if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE) && !defined(_DEFAULT_SOURCE)
    #define _POSIX_C_SOURCE 200809L
  #endif
  #if defined(__linux__) && !defined(_DEFAULT_SOURCE) && !defined(_GNU_SOURCE)
    #define _DEFAULT_SOURCE
  #endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <limits.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef RAIL_DEF
  #define RAIL_DEF extern
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. COMPILER PORTABILITY, ATTRIBUTES & INVARIANTS                          */
/* ========================================================================= */

#define RAIL_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#define RAIL_ALIGNAS(n)               _Alignas(n)
#define RAIL_CACHELINE_SIZE           64u
#define RAIL_CACHELINE_ALIGN          RAIL_ALIGNAS(RAIL_CACHELINE_SIZE)
#define RAIL_INLINE                   static inline

#if defined(__cplusplus)
  #if defined(__GNUC__) || defined(__clang__)
    #define RAIL_RESTRICT __restrict__
  #else
    #define RAIL_RESTRICT
  #endif
#else
  #define RAIL_RESTRICT restrict
#endif

#if defined(__GNUC__) || defined(__clang__)
  #define RAIL_LIKELY(x)    __builtin_expect(!!(x), 1)
  #define RAIL_UNLIKELY(x)  __builtin_expect(!!(x), 0)
  #define RAIL_NODISCARD    __attribute__((warn_unused_result))
  #define RAIL_PRINTF(f, a) __attribute__((format(printf, f, a)))
  #define RAIL_UNUSED       __attribute__((unused))
  #define RAIL_HOT          __attribute__((hot))
  #define RAIL_COLD         __attribute__((cold))
  #define RAIL_PREFETCH_R(p) __builtin_prefetch((p), 0, 3)
  #define RAIL_PREFETCH_W(p) __builtin_prefetch((p), 1, 3)
#if defined(__clang__) && (__clang_major__ < 16)
  /* Avoid LLVM <16 CodeGen ICE in emitAlignmentAssumptionCheck under -fsanitize=undefined */
  #define RAIL_ASSUME_ALIGNED(ptr, align) (ptr)
#else
  #define RAIL_ASSUME_ALIGNED(ptr, align) __builtin_assume_aligned((ptr), (align))
#endif
  #define RAIL_COUNT_OF(arr) \
      (sizeof(arr) / sizeof((arr)[0]) + \
       sizeof(char[1 - 2 * __builtin_types_compatible_p(__typeof__(arr), __typeof__(&(arr)[0]))]) - 1u)
#else
  #define RAIL_LIKELY(x)    (x)
  #define RAIL_UNLIKELY(x)  (x)
  #define RAIL_NODISCARD
  #define RAIL_PRINTF(f, a)
  #define RAIL_UNUSED
  #define RAIL_HOT
  #define RAIL_COLD
  #define RAIL_PREFETCH_R(p) ((void)(p))
  #define RAIL_PREFETCH_W(p) ((void)(p))
  #define RAIL_ASSUME_ALIGNED(ptr, align) (ptr)
  #define RAIL_COUNT_OF(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

/* Portable CPU spin-wait relax hint (prevents SMT starvation & memory-order flushes) */
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
  #define RAIL_CPU_RELAX() __asm__ __volatile__("pause" : : : "memory")
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define RAIL_CPU_RELAX() __asm__ __volatile__("yield" : : : "memory")
#elif defined(__GNUC__) || defined(__clang__)
  #define RAIL_CPU_RELAX() __asm__ __volatile__("" : : : "memory")
#else
  #define RAIL_CPU_RELAX() ((void)0)
#endif

#ifdef RAIL_DEBUG
  #define RAIL_ASSERT(expr) \
      do { \
          if (RAIL_UNLIKELY(!(expr))) { \
              fprintf(stderr, "[RAIL_ASSERT] %s:%d: %s\n", __FILE__, __LINE__, #expr); \
              abort(); \
          } \
      } while (0)
#else
  #define RAIL_ASSERT(expr) ((void)0)
#endif

/* Always-on fail-closed production invariant (NEVER compiled out!) */
#define RAIL_CHECK(expr) \
    do { \
        if (RAIL_UNLIKELY(!(expr))) { \
            fprintf(stderr, "[RAIL_CHECK] INVARIANT FAILED at %s:%d: %s\n", \
                    __FILE__, __LINE__, #expr); \
            abort(); \
        } \
    } while (0)

#define RAIL_CHECK_RET(expr, err_code) \
    do { if (RAIL_UNLIKELY(!(expr))) return (err_code); } while (0)

#define RAIL_CHECK_GOTO(expr, err_var, err_code, label) \
    do { if (RAIL_UNLIKELY(!(expr))) { (err_var) = (err_code); goto label; } } while (0)

/* ========================================================================= */
/* 2. CORE DOMAIN TYPES & UNIFIED ERROR CODES                                */
/* ========================================================================= */

/* Integer minor currency units (GBP pence / EUR cents). ZERO floating point! */
typedef int64_t rail_money_t;

typedef enum rail_currency {
    RAIL_CCY_GBP = 0,
    RAIL_CCY_EUR = 1
} rail_currency_t;

/* Generational handle: prevents dangling pointers and ABA use-after-free */
typedef struct rail_handle {
    uint32_t idx;
    uint32_t gen; /* 0 == invalid/null handle */
} rail_handle_t;

#define RAIL_HANDLE_NULL ((rail_handle_t){ 0u, 0u })
RAIL_INLINE bool rail_handle_valid(rail_handle_t h) { return h.gen != 0u; }

typedef enum rail_err {
    RAIL_OK                  =   0,
    RAIL_ERR_INVALID         =  -1,
    RAIL_ERR_NOMEM           =  -2,
    RAIL_ERR_OVERFLOW        =  -3,
    RAIL_ERR_NOT_FOUND       =  -4,
    RAIL_ERR_CONFLICT        =  -5,
    RAIL_ERR_DENIED          =  -6,
    RAIL_ERR_AUTH            =  -7,
    RAIL_ERR_LOCKED          =  -8,
    RAIL_ERR_RATE_LIMIT      =  -9,
    RAIL_ERR_SHED            = -10,
    RAIL_ERR_TIMEOUT         = -11,
    RAIL_ERR_CRYPTO          = -12,
    RAIL_ERR_IO              = -13,
    RAIL_ERR_DB              = -14,
    RAIL_ERR_PSP_UNAVAILABLE = -15,
    RAIL_ERR_HARD_DECLINE    = -16,
    RAIL_ERR_SOFT_DECLINE    = -17,
    RAIL_ERR_SHREDDED        = -18,
    RAIL_ERR_TAMPERED        = -19,
    RAIL_ERR_CLOSED          = -20,
    RAIL_ERR_FENCED          = -21
} rail_err_t;

/**
 * rail_err_str() - Map a canonical rail_err_t code to a static ASCII label.
 * Preconditions: None; unknown codes return "UNKNOWN".
 * Ownership: Returned pointer resides in static .rodata (immutable, never freed).
 */
RAIL_DEF RAIL_COLD const char *rail_err_str(rail_err_t err);

RAIL_STATIC_ASSERT(sizeof(rail_money_t) == 8u, "rail_money_t must be 64-bit");
RAIL_STATIC_ASSERT(sizeof(rail_handle_t) == 8u, "rail_handle_t must be 64-bit");

/* ========================================================================= */
/* 3. CHECKED INTEGER ARITHMETIC & BIT UTILITIES (ZERO UB)                   */
/* ========================================================================= */

/**
 * rail_add_i64() - Overflow-checked signed 64-bit addition (zero signed-overflow UB).
 * Preconditions: @out must be non-NULL.
 * Returns: true with *out = a + b on success; false without modifying *out on overflow/NULL.
 */
RAIL_NODISCARD RAIL_INLINE bool rail_add_i64(int64_t a, int64_t b, int64_t *out)
{
    if (!out) return false;
#if defined(__GNUC__) || defined(__clang__)
    /* The builtin stores a wrapped result even on failure. Preserve *out. */
    int64_t sum;
    if (__builtin_add_overflow(a, b, &sum)) return false;
    *out = sum;
    return true;
#else
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) return false;
    *out = a + b;
    return true;
#endif
}

/**
 * rail_sub_i64() - Overflow-checked signed 64-bit subtraction (zero signed-overflow UB).
 * Preconditions: @out must be non-NULL.
 * Returns: true with *out = a - b on success; false on overflow or NULL @out.
 */
RAIL_NODISCARD RAIL_INLINE bool rail_sub_i64(int64_t a, int64_t b, int64_t *out)
{
    if (!out) return false;
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_sub_overflow(a, b, out);
#else
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) return false;
    *out = a - b;
    return true;
#endif
}

/**
 * rail_mul_i64() - Overflow-checked signed 64-bit multiplication (zero signed-overflow UB).
 * Preconditions: @out must be non-NULL.
 * Returns: true with *out = a * b on success; false on overflow or NULL @out.
 */
RAIL_NODISCARD RAIL_INLINE bool rail_mul_i64(int64_t a, int64_t b, int64_t *out)
{
    if (!out) return false;
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_mul_overflow(a, b, out);
#else
    if (a == 0 || b == 0) { *out = 0; return true; }
    if (a > 0) {
        if (b > 0) { if (a > INT64_MAX / b) return false; }
        else       { if (b < INT64_MIN / a) return false; }
    } else {
        if (b > 0) { if (a < INT64_MIN / b) return false; }
        else       { if (b < INT64_MAX / a) return false; }
    }
    *out = a * b;
    return true;
#endif
}

/**
 * rail_add_size() - Overflow-checked size_t addition for buffer/arena bounds math.
 * Preconditions: @out must be non-NULL.
 * Returns: true with *out = a + b; false on wraparound or NULL @out.
 */
RAIL_NODISCARD RAIL_INLINE bool rail_add_size(size_t a, size_t b, size_t *out)
{
    if (!out) return false;
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if (a > SIZE_MAX - b) return false;
    *out = a + b;
    return true;
#endif
}

/**
 * rail_mul_size() - Overflow-checked size_t multiplication for array allocation sizing.
 * Preconditions: @out must be non-NULL.
 * Returns: true with *out = a * b; false on wraparound or NULL @out.
 */
RAIL_NODISCARD RAIL_INLINE bool rail_mul_size(size_t a, size_t b, size_t *out)
{
    if (!out) return false;
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_mul_overflow(a, b, out);
#else
    if (b != 0u && a > SIZE_MAX / b) return false;
    *out = a * b;
    return true;
#endif
}

/**
 * rail_align_up_size() - Round @val up to a power-of-two @align without wraparound.
 * Preconditions: @out non-NULL; @align must be a non-zero power of two.
 * Returns: true with aligned value in *out; false on invalid @align or overflow.
 */
RAIL_NODISCARD RAIL_INLINE bool rail_align_up_size(size_t val, size_t align, size_t *out)
{
    size_t mask, tmp;
    if (!out || align == 0u || (align & (align - 1u)) != 0u) return false;
    mask = align - 1u;
    if (!rail_add_size(val, mask, &tmp)) return false;
    *out = tmp & ~mask;
    return true;
}

/**
 * rail_u64_clz() - Count leading zero bits in a 64-bit unsigned integer.
 * Invariant: Safe for v == 0 (returns 64 without calling __builtin_clzll(0) UB).
 */
RAIL_INLINE uint32_t rail_u64_clz(uint64_t v)
{
    if (v == 0u) return 64u;
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_clzll(v);
#else
    {
        uint32_t n = 0u;
        uint64_t m = UINT64_C(1) << 63u;
        while ((v & m) == 0u) { n++; m >>= 1u; }
        return n;
    }
#endif
}

/**
 * rail_muldiv_i64() - Exact 128-bit intermediate (a * b) / denom in pure ISO C11.
 * WHY: Prevents intermediate overflow in ORCATS basis-point splits & clock calibration
 * without relying on non-standard __int128 or floating-point rounding.
 * Preconditions: @out non-NULL, @denom != 0. Truncates toward zero.
 * Returns: true with quotient in *out; false on denom == 0 or int64_t overflow.
 */
RAIL_DEF RAIL_NODISCARD bool rail_muldiv_i64(int64_t a, int64_t b, int64_t denom, int64_t *out);

/**
 * rail_vec_add_u64() - Portable zero-intrinsic auto-vectorizing dst[i] += src[i].
 * Preconditions: @dst and @src must not overlap (restrict); safe when n == 0.
 */
RAIL_HOT RAIL_INLINE void rail_vec_add_u64(uint64_t * RAIL_RESTRICT dst,
                                           const uint64_t * RAIL_RESTRICT src,
                                           size_t n)
{
    if (!dst || !src || n == 0u) return;
    for (size_t i = 0u; i < n; ++i) {
        dst[i] += src[i];
    }
}

/**
 * rail_vec_sum_u64() - Portable auto-vectorizing sum over contiguous uint64_t array.
 * Preconditions: @vals non-NULL when n > 0; safe when vals == NULL or n == 0.
 */
RAIL_HOT RAIL_INLINE uint64_t rail_vec_sum_u64(const uint64_t * RAIL_RESTRICT vals, size_t n)
{
    uint64_t acc = 0u;
    if (!vals || n == 0u) return 0u;
    for (size_t i = 0u; i < n; ++i) {
        acc += vals[i];
    }
    return acc;
}

/**
 * rail_vec_sum_i64() - Portable auto-vectorizing sum over contiguous int64_t array.
 * Invariant: Accumulates in unsigned uint64_t (zero signed-overflow UB); caller enforces
 * per-element magnitude bounds so the mathematical sum fits in int64_t.
 */
RAIL_HOT RAIL_INLINE int64_t rail_vec_sum_i64(const int64_t * RAIL_RESTRICT vals, size_t n)
{
    uint64_t acc = 0u;
    if (!vals || n == 0u) return 0;
    for (size_t i = 0u; i < n; ++i) {
        acc += (uint64_t)vals[i];
    }
    return (int64_t)acc;
}

/**
 * rail_vec_count_bitmask_free_u64() - Branchless auto-vectorizing 64-stop seat scan.
 * WHY: Counts seats where (seats[i] & leg_mask) == 0u using AVX2/NEON/RVV SIMD without
 * architecture-specific intrinsics or data-dependent branches.
 */
RAIL_HOT RAIL_INLINE size_t rail_vec_count_bitmask_free_u64(const uint64_t * RAIL_RESTRICT seats,
                                                            size_t n,
                                                            uint64_t leg_mask)
{
    size_t avail = 0u;
    if (!seats || n == 0u) return 0u;
    for (size_t i = 0u; i < n; ++i) {
        avail += (size_t)((seats[i] & leg_mask) == 0u);
    }
    return avail;
}

/* ========================================================================= */
/* 4. ZERO-COPY VIEWS, BOUNDED BUFFERS & LINEAR ARENA                        */
/* ========================================================================= */

typedef struct rail_str {
    const char *ptr;
    size_t      len;
} rail_str_t;

typedef struct rail_bytes {
    const uint8_t *ptr;
    size_t         len;
} rail_bytes_t;

#define RAIL_STR(lit) ((rail_str_t){ (lit), sizeof(lit) - 1u })

RAIL_INLINE rail_str_t rail_str_from_cstr(const char *s)
{
    return s ? (rail_str_t){ s, strlen(s) } : (rail_str_t){ "", 0u };
}

RAIL_INLINE bool rail_str_eq(rail_str_t a, rail_str_t b)
{
    return (a.len == b.len) && (a.len == 0u || (a.ptr && b.ptr && memcmp(a.ptr, b.ptr, a.len) == 0));
}

RAIL_INLINE bool rail_str_eq_cstr(rail_str_t a, const char *cstr)
{
    return rail_str_eq(a, rail_str_from_cstr(cstr));
}

/* Bounded non-allocating output buffer */
typedef struct rail_buf {
    char  *data;
    size_t len;
    size_t cap;
    bool   truncated;
} rail_buf_t;

RAIL_INLINE void rail_buf_init(rail_buf_t *b, void *mem, size_t cap)
{
    if (!b) return;
    b->data      = (char *)mem;
    b->len       = 0u;
    b->cap       = mem ? cap : 0u;
    b->truncated = false;
    if (b->data && b->cap > 0u) b->data[0] = '\0';
}

/**
 * rail_buf_put_*() / rail_buf_printf() / rail_buf_finish_cstr() - Bounded output writer.
 * Ownership: Writes solely into caller-owned @b->data[0..cap-1]; zero heap allocation.
 * Invariant: Never writes past @b->cap; sets @b->truncated = true and returns RAIL_ERR_NOMEM on overflow.
 */
RAIL_DEF rail_err_t  rail_buf_put_bytes(rail_buf_t *b, const void *src, size_t n);
RAIL_DEF rail_err_t  rail_buf_put_cstr(rail_buf_t *b, const char *s);
RAIL_DEF rail_err_t  rail_buf_put_char(rail_buf_t *b, char c);
RAIL_DEF rail_err_t  rail_buf_put_i64(rail_buf_t *b, int64_t v);
RAIL_DEF rail_err_t  rail_buf_put_u64(rail_buf_t *b, uint64_t v);
RAIL_DEF rail_err_t  rail_buf_printf(rail_buf_t *b, const char *fmt, ...) RAIL_PRINTF(2, 3);
RAIL_DEF const char *rail_buf_finish_cstr(rail_buf_t *b);

/* Zero-malloc per-request linear bump arena (Carmack Hunk pattern) */
typedef struct rail_arena {
    uint8_t *base;
    size_t   cap;
    size_t   used;
    size_t   high_water;
} rail_arena_t;

typedef struct rail_arena_mark {
    size_t used;
} rail_arena_mark_t;

/**
 * rail_arena_init() - Bind linear arena @a to caller-owned backing slab [@backing, +@cap).
 * Ownership: Caller owns @backing lifetime; arena never calls malloc() or free().
 */
RAIL_INLINE void rail_arena_init(rail_arena_t *a, void *backing, size_t cap)
{
    if (!a) return;
    a->base       = (uint8_t *)backing;
    a->cap        = backing ? cap : 0u;
    a->used       = 0u;
    a->high_water = 0u;
}

/**
 * rail_arena_alloc() - Allocate @size bytes aligned to power-of-two @align from @a.
 * Invariant: Aligns the actual pointer address (UBSan -fsanitize=alignment safe even when
 * backing slab is an unaligned uint8_t[] array). Checks overflow before advancing @a->used.
 * Returns: Aligned non-NULL pointer into @a->base, or NULL on exhaustion/invalid args.
 */
RAIL_HOT RAIL_NODISCARD RAIL_INLINE void *rail_arena_alloc(rail_arena_t *a, size_t size, size_t align)
{
    size_t    eff_align = (align == 0u) ? alignof(max_align_t) : align;
    uintptr_t cur_addr;
    size_t    mask, pad, aligned_pos, next_pos;

    if (!a || !a->base || size == 0u) return NULL;
    if ((eff_align & (eff_align - 1u)) != 0u) return NULL;
    mask     = eff_align - 1u;
    cur_addr = (uintptr_t)(a->base + a->used);
    pad      = (size_t)((eff_align - (cur_addr & mask)) & mask);

    if (!rail_add_size(a->used, pad, &aligned_pos)) return NULL;
    if (!rail_add_size(aligned_pos, size, &next_pos)) return NULL;
    if (next_pos > a->cap) return NULL;

    a->used = next_pos;
    if (next_pos > a->high_water) a->high_water = next_pos;
    return a->base + aligned_pos;
}

/**
 * rail_arena_alloc_zero() - Zero-initialized arena allocation (prevents uninitialized-read UB).
 * Returns: Zeroed aligned pointer into @a->base, or NULL on exhaustion/invalid args.
 */
RAIL_HOT RAIL_NODISCARD RAIL_INLINE void *rail_arena_alloc_zero(rail_arena_t *a, size_t size, size_t align)
{
    void *p = rail_arena_alloc(a, size, align);
    if (p) memset(p, 0, size);
    return p;
}

/**
 * rail_arena_alloc_array_zero() - Overflow-checked zero-initialized array allocation from @a.
 * Returns: Zeroed pointer for count * elem_size bytes, or NULL on multiply overflow/exhaustion.
 */
RAIL_NODISCARD RAIL_INLINE void *rail_arena_alloc_array_zero(
    rail_arena_t *a, size_t count, size_t elem_size, size_t align)
{
    size_t total;
    if (!rail_mul_size(count, elem_size, &total)) return NULL;
    return rail_arena_alloc_zero(a, total, align);
}

/**
 * rail_arena_strdup() - Copy bounded string [@s, @len) + NUL terminator into arena @a.
 * Returns: NUL-terminated pointer owned by @a, or NULL on overflow/exhaustion/NULL args.
 */
RAIL_NODISCARD RAIL_INLINE char *rail_arena_strdup(rail_arena_t *a, const char *s, size_t len)
{
    size_t need;
    char  *dst;
    if (!a || !s) return NULL;
    if (!rail_add_size(len, 1u, &need)) return NULL;
    dst = (char *)rail_arena_alloc(a, need, 1u);
    if (!dst) return NULL;
    if (len > 0u) memcpy(dst, s, len);
    dst[len] = '\0';
    return dst;
}

/**
 * rail_arena_mark() / rail_arena_rewind() / rail_arena_reset() - O(1) nested & per-request reclaim.
 * Invariant: In RAIL_DEBUG builds, reclaimed bytes are poisoned with 0xDD to catch use-after-rewind.
 */
RAIL_INLINE rail_arena_mark_t rail_arena_mark(const rail_arena_t *a)
{
    return (rail_arena_mark_t){ a ? a->used : 0u };
}

RAIL_INLINE void rail_arena_rewind(rail_arena_t *a, rail_arena_mark_t mark)
{
    if (!a || mark.used > a->used) return;
#ifdef RAIL_DEBUG
    if (a->base && a->used > mark.used) {
        memset(a->base + mark.used, 0xDD, a->used - mark.used);
    }
#endif
    a->used = mark.used;
}

RAIL_INLINE void rail_arena_reset(rail_arena_t *a)
{
    if (!a) return;
#ifdef RAIL_DEBUG
    if (a->base && a->used > 0u) memset(a->base, 0xDD, a->used);
#endif
    a->used = 0u;
}

#define RAIL_ARENA_PUSH(arena, T) \
    ((T *)rail_arena_alloc_zero((arena), sizeof(T), alignof(T)))

#define RAIL_ARENA_PUSH_ARRAY(arena, T, count) \
    ((T *)rail_arena_alloc_array_zero((arena), (size_t)(count), sizeof(T), alignof(T)))

/**
 * rail_aligned_calloc() / rail_aligned_free() - Portable zero-initialized over-aligned cold allocator.
 * WHY: Standard calloc() only guarantees alignof(max_align_t) (8-16B), violating C11 alignment rules
 * for _Alignas(64) engine structs under Clang UBSan and breaking cache-line isolation ~75% of runs.
 * Preconditions: @align must be a non-zero power of two; @size > 0. COLD startup/teardown only.
 * Ownership: Returned pointer MUST be freed exclusively with rail_aligned_free().
 */
RAIL_DEF RAIL_UNUSED RAIL_COLD RAIL_NODISCARD void *rail_aligned_calloc(size_t align, size_t size);
RAIL_DEF RAIL_UNUSED RAIL_COLD void                 rail_aligned_free(void *ptr);

/* ========================================================================= */
/* 5. TORVALDS INTRUSIVE LISTS, CONTAINER_OF & LOCK-FREE RCU SLOT            */
/* ========================================================================= */

#if defined(__GNUC__) || defined(__clang__)
  #define RAIL_CONTAINER_OF(ptr, type, member) __extension__ ({ \
      __typeof__(((type *)0)->member) *rail__mptr = (ptr); \
      (type *)(void *)((unsigned char *)rail__mptr - offsetof(type, member)); \
  })
  #define RAIL_CONTAINER_OF_CONST(ptr, type, member) __extension__ ({ \
      const __typeof__(((type *)0)->member) *rail__mptr = (ptr); \
      (const type *)(const void *)((const unsigned char *)rail__mptr - offsetof(type, member)); \
  })
#else
  #define RAIL_CONTAINER_OF(ptr, type, member) \
      ((type *)(void *)((unsigned char *)(ptr) - offsetof(type, member)))
  #define RAIL_CONTAINER_OF_CONST(ptr, type, member) \
      ((const type *)(const void *)((const unsigned char *)(ptr) - offsetof(type, member)))
#endif

typedef struct rail_list {
    struct rail_list *next;
    struct rail_list *prev;
} rail_list_t;

RAIL_INLINE void rail_list_init(rail_list_t *head)
{
    head->next = head;
    head->prev = head;
}

RAIL_INLINE bool rail_list_empty(const rail_list_t *head)
{
    return head->next == head;
}

RAIL_INLINE void rail_list_add_tail(rail_list_t *head, rail_list_t *node)
{
    rail_list_t *prev = head->prev;
    head->prev = node;
    node->next = head;
    node->prev = prev;
    prev->next = node;
}

RAIL_INLINE void rail_list_del(rail_list_t *node)
{
    node->next->prev = node->prev;
    node->prev->next = node->next;
    node->next       = node;
    node->prev       = node;
}

#define RAIL_LIST_FOR_EACH(pos, head) \
    for ((pos) = (head)->next; (pos) != (head); (pos) = (pos)->next)

#define RAIL_LIST_FOR_EACH_SAFE(pos, tmp, head) \
    for ((pos) = (head)->next, (tmp) = (pos)->next; \
         (pos) != (head); \
         (pos) = (tmp), (tmp) = (pos)->next)

/* Linus Torvalds TED 2016 "Good Taste" pointer-to-pointer singly-linked list */
typedef struct rail_slist {
    struct rail_slist *next;
} rail_slist_t;

RAIL_INLINE bool rail_slist_remove(rail_slist_t **head, rail_slist_t *target)
{
    rail_slist_t **indirect = head;
    if (!head || !target) return false;
    while (*indirect && *indirect != target) {
        indirect = &(*indirect)->next;
    }
    if (!*indirect) return false;
    *indirect    = target->next;
    target->next = NULL;
    return true;
}

/**
 * rail_rcu_slot_t / rail_rcu_read() / rail_rcu_publish() / rail_rcu_exchange() -
 * A pointer-only read takes one acquire load. A generation read retries during publication.
 * Ownership: Published snapshots must remain immutable until all concurrent readers exit
 * their grace period before being recycled or freed. Writer calls (publish/exchange) are
 * single-writer serialized (standard RCU discipline); active_gen stores (2 * gen) when quiescent
 * and odd while an exchange is in flight so (ptr, gen) pairs are never torn.
 */
typedef struct rail_rcu_slot {
    RAIL_CACHELINE_ALIGN _Atomic(uintptr_t) active_ptr;
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t)  active_gen;
} rail_rcu_slot_t;

RAIL_HOT RAIL_INLINE const void *rail_rcu_read(const rail_rcu_slot_t *slot, uint64_t *out_gen)
{
    if (!slot) {
        if (out_gen) *out_gen = 0u;
        return NULL;
    }
    if (!out_gen) {
        return (const void *)atomic_load_explicit(&slot->active_ptr, memory_order_acquire);
    }
    for (;;) {
        uint64_t  g1 = atomic_load_explicit(&slot->active_gen, memory_order_acquire);
        uintptr_t p;
        uint64_t  g2;
        if (RAIL_UNLIKELY((g1 & 1u) != 0u)) {
            RAIL_CPU_RELAX();
            continue;
        }
        p  = atomic_load_explicit(&slot->active_ptr, memory_order_acquire);
        g2 = atomic_load_explicit(&slot->active_gen, memory_order_acquire);
        if (RAIL_LIKELY(g1 == g2)) {
            *out_gen = g1 >> 1u;
            return (const void *)p;
        }
        RAIL_CPU_RELAX();
    }
}

RAIL_INLINE const void *rail_rcu_exchange(rail_rcu_slot_t *slot, const void *next_buf)
{
    uintptr_t old;
    if (!slot) return NULL;
    atomic_fetch_add_explicit(&slot->active_gen, 1u, memory_order_release);
    old = atomic_exchange_explicit(&slot->active_ptr, (uintptr_t)next_buf, memory_order_acq_rel);
    atomic_fetch_add_explicit(&slot->active_gen, 1u, memory_order_release);
    return (const void *)old;
}

RAIL_INLINE void rail_rcu_publish(rail_rcu_slot_t *slot, const void *next_buf)
{
    (void)rail_rcu_exchange(slot, next_buf);
}

/* ========================================================================= */
/* 6. BIG-ENDIAN WIRE CODEC, CRC32C & FNV-1a64                               */
/* ========================================================================= */

RAIL_INLINE void rail_put_be16(uint8_t dst[2], uint16_t v)
{
    dst[0] = (uint8_t)(v >> 8u);
    dst[1] = (uint8_t)(v & 0xFFu);
}

RAIL_INLINE uint16_t rail_get_be16(const uint8_t src[2])
{
    return (uint16_t)(((uint16_t)src[0] << 8u) | (uint16_t)src[1]);
}

RAIL_INLINE void rail_put_be32(uint8_t dst[4], uint32_t v)
{
    dst[0] = (uint8_t)(v >> 24u);
    dst[1] = (uint8_t)(v >> 16u);
    dst[2] = (uint8_t)(v >>  8u);
    dst[3] = (uint8_t)(v & 0xFFu);
}

RAIL_INLINE uint32_t rail_get_be32(const uint8_t src[4])
{
    return ((uint32_t)src[0] << 24u) | ((uint32_t)src[1] << 16u) |
           ((uint32_t)src[2] <<  8u) | ((uint32_t)src[3]);
}

RAIL_INLINE void rail_put_be64(uint8_t dst[8], uint64_t v)
{
    rail_put_be32(dst,      (uint32_t)(v >> 32u));
    rail_put_be32(dst + 4u, (uint32_t)(v & 0xFFFFFFFFu));
}

RAIL_INLINE uint64_t rail_get_be64(const uint8_t src[8])
{
    return ((uint64_t)rail_get_be32(src) << 32u) | (uint64_t)rail_get_be32(src + 4u);
}

RAIL_HOT RAIL_INLINE uint32_t rail_get_le32(const uint8_t src[4])
{
    return ((uint32_t)src[0]) | ((uint32_t)src[1] << 8u) |
           ((uint32_t)src[2] << 16u) | ((uint32_t)src[3] << 24u);
}

/**
 * rail_crc32c() - Slicing-by-8 Castagnoli CRC32C (polynomial 0x82F63B78) over [@data, @len).
 * Preconditions: @seed == 0 for fresh calculation, or prior return value to chain segments.
 * Invariant: Pure ISO C11 (zero intrinsics); rail_crc32c("123456789", 9, 0) == 0xE3069283u.
 */
RAIL_DEF RAIL_HOT uint32_t rail_crc32c(const uint8_t *data, size_t len, uint32_t seed);

/**
 * rail_fnv1a64() - Fast non-cryptographic 64-bit FNV-1a hash for shard/table keys.
 * Security: NEVER use for MACs, tokens, or untrusted HashDoS defense (use rail_hmac_sha256).
 */
RAIL_DEF uint64_t rail_fnv1a64(const void *data, size_t len);

/* ========================================================================= */
/* 7. CANONICAL 64-BYTE INTER-SERVER mTLS RPC WIRE HEADER                    */
/* ========================================================================= */

#define RAIL_RPC_MAGIC            0x5241494Cu /* "RAIL" */
#define RAIL_RPC_VERSION          1u
#define RAIL_RPC_HDR_SIZE         64u
#define RAIL_RPC_HMAC_SIZE        32u
#define RAIL_RPC_MAX_PAYLOAD      (4u * 1024u * 1024u)
#define RAIL_RPC_REPLAY_WINDOW_MS 30000u

typedef enum rail_shard_domain {
    RAIL_DOMAIN_CONTROL     = 0,
    RAIL_DOMAIN_INVENTORY   = 1,
    RAIL_DOMAIN_SUBJECT     = 2,
    RAIL_DOMAIN_CONTACTLESS = 3,
    RAIL_DOMAIN_LEDGER      = 4,
    RAIL_DOMAIN_PAYMENT_CDE = 5
} rail_shard_domain_t;

enum rail_rpc_flags {
    RAIL_RPC_FLAG_REQUEST         = (1u << 0),
    RAIL_RPC_FLAG_RESPONSE        = (1u << 1),
    RAIL_RPC_FLAG_ZLIB_COMPRESSED = (1u << 2),
    RAIL_RPC_FLAG_HMAC_AUTH       = (1u << 3),
    RAIL_RPC_FLAG_IDEMPOTENT      = (1u << 4),
    RAIL_RPC_FLAG_HEDGED          = (1u << 5),
    RAIL_RPC_FLAG_HEDGED_COPY     = (1u << 5),
    RAIL_RPC_FLAG_READ_REPLICA_OK = (1u << 6),
    RAIL_RPC_FLAG_NO_0RTT         = (1u << 7),
    RAIL_RPC_PRIO_SHIFT           = 8u,
    RAIL_RPC_PRIO_MASK            = (3u << 8),
    RAIL_RPC_FLAG_DRAINING        = (1u << 10),
    RAIL_RPC_FLAG_DRAIN_HINT      = (1u << 10),
    RAIL_RPC_FLAG_GOSSIP_PIGGY    = (1u << 11)
};

typedef enum rail_rpc_op {
    /* 0x0000: Control Plane & SWIM Gossip */
    RAIL_RPC_OP_PING             = 0x0001,
    RAIL_RPC_OP_PING_REQ         = 0x0002,
    RAIL_RPC_OP_GOSSIP_SYNC      = 0x0003,
    RAIL_RPC_OP_DRAIN_NOTIFY     = 0x0004,
    RAIL_RPC_OP_SHARD_REDIRECT   = 0x0005,

    /* 0x0100: Inventory & Booking Plane */
    RAIL_RPC_OP_SEARCH_JOURNEYS  = 0x0101,
    RAIL_RPC_OP_SEAT_AVAIL       = 0x0102,
    RAIL_RPC_OP_SEAT_HOLD        = 0x0103,
    RAIL_RPC_OP_SEAT_COMMIT      = 0x0104,
    RAIL_RPC_OP_SEAT_RELEASE     = 0x0105,
    RAIL_RPC_OP_BOOK_CREATE      = 0x0106,
    RAIL_RPC_OP_BOOK_GET         = 0x0107,
    RAIL_RPC_OP_BOOK_CANCEL      = 0x0108,

    /* 0x0200: Contactless Transit Plane (P0 Priority) */
    RAIL_RPC_OP_TAP_EVENT        = 0x0201,
    RAIL_RPC_OP_HOTLIST_DELTA    = 0x0202,
    RAIL_RPC_OP_TAP_BATCH        = 0x0203,
    RAIL_RPC_OP_EOD_SETTLE       = 0x0204,

    /* 0x0300: Payment CDE, Double-Entry Ledger & Zero-PII Operator Portal */
    RAIL_RPC_OP_PSP_STATUS       = 0x0301,
    RAIL_RPC_OP_PSP_AUTHORIZE    = 0x0302,
    RAIL_RPC_OP_PSP_CAPTURE      = 0x0303,
    RAIL_RPC_OP_PSP_CONFIRM_3DS  = 0x0304,
    RAIL_RPC_OP_PSP_FAILOVER     = 0x0305,
    RAIL_RPC_OP_LEDGER_POST      = 0x0306,
    RAIL_RPC_OP_TOC_SETTLEMENT   = 0x0307,
    RAIL_RPC_OP_OPERATOR_AUTH    = 0x0308,
    RAIL_RPC_OP_OPERATOR_SUMMARY = 0x0309,
    RAIL_RPC_OP_OPERATOR_TXNS    = 0x030A,
    RAIL_RPC_OP_OPERATOR_METRICS = 0x030B,

    /* 0x0400: GDPR Privacy, Crypto-Shredding & Delay Repay */
    RAIL_RPC_OP_GDPR_CREATE      = 0x0401,
    RAIL_RPC_OP_GDPR_EXPORT      = 0x0402,
    RAIL_RPC_OP_GDPR_ERASE       = 0x0403,
    RAIL_RPC_OP_SHRED_NOTIFY     = 0x0404,
    RAIL_RPC_OP_DELAY_REPAY      = 0x0405,

    /* 0x0500: Telemetry & Observability */
    RAIL_RPC_OP_CLUSTER_METRICS  = 0x0501
} rail_rpc_op_t;

typedef rail_rpc_op_t rail_rpc_opcode_t;

typedef struct rail_rpc_hdr {
    uint32_t magic;
    uint8_t  version;
    uint8_t  shard_domain;
    uint16_t opcode;
    uint16_t flags;
    uint16_t status_code;
    uint32_t payload_len;
    uint64_t request_id;
    uint64_t shard_key;
    uint32_t ring_epoch;
    uint32_t deadline_ms;
    uint64_t fencing_token;
    uint32_t crc32c;
    uint32_t sender_node_id;
    uint64_t timestamp_ms;
} rail_rpc_hdr_t;

RAIL_STATIC_ASSERT(sizeof(rail_rpc_hdr_t) == 64u, "rail_rpc_hdr_t must be exactly 64 bytes");

/**
 * rail_rpc_hdr_encode() - Serialize canonical 64-byte mTLS RPC header in big-endian wire order.
 * Preconditions: @out and @h must be non-NULL (enforced via always-on RAIL_CHECK).
 * Invariant: Strict-aliasing-safe & endian-portable; NEVER cast raw wire bytes to struct.
 */
RAIL_DEF void                     rail_rpc_hdr_encode(uint8_t out[64], const rail_rpc_hdr_t *h);

/**
 * rail_rpc_hdr_decode() - Validate and decode 64-byte big-endian RPC wire header into @out.
 * Invariants: Rejects bad magic, unsupported version, or payload_len > RAIL_RPC_MAX_PAYLOAD.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_OVERFLOW.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_rpc_hdr_decode(const uint8_t in[64], rail_rpc_hdr_t *out);

/**
 * rail_rpc_frame_crc32c() - Compute CRC32C over wire_hdr[0..47] || wire_hdr[52..63] || payload.
 * WHY: Skips the 4-byte crc32c slot at wire bytes [48..51] so header+payload verify in one pass.
 */
RAIL_DEF uint32_t                 rail_rpc_frame_crc32c(const uint8_t wire_hdr[64],
                                                        const uint8_t *payload,
                                                        size_t payload_len);

/**
 * rail_rpc_op_allows_0rtt() - Strict read-only TLS 1.3 0-RTT allowlist check.
 * Security: Returns false for ALL mutating, payment CDE, tap, operator-auth, and shred opcodes.
 */
RAIL_INLINE bool rail_rpc_op_allows_0rtt(uint16_t opcode)
{
    switch (opcode) {
        case RAIL_RPC_OP_PING:
        case RAIL_RPC_OP_GOSSIP_SYNC:
        case RAIL_RPC_OP_SEARCH_JOURNEYS:
        case RAIL_RPC_OP_SEAT_AVAIL:
        case RAIL_RPC_OP_BOOK_GET:
        case RAIL_RPC_OP_HOTLIST_DELTA:
        case RAIL_RPC_OP_CLUSTER_METRICS:
            return true;
        default:
            return false;
    }
}

/* ========================================================================= */
/* 8. HARDENED CRYPTOGRAPHY & ENCODING PRIMITIVES (OPENSSL 3.x)              */
/* ========================================================================= */

/* Guaranteed memory wipe: immune to Dead-Store Elimination across compilers/LTO */
RAIL_INLINE void rail_secure_zero(void *p, size_t n)
{
    volatile unsigned char *vp = (volatile unsigned char *)p;
    if (!p || n == 0u) return;
    while (n--) { *vp++ = 0u; }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

/* Constant-time byte comparison for HMACs, CSRF tokens, PBKDF2 digests, TOTP.
   Branchless countable XOR reduction: auto-vectorizes to SIMD XOR+OR with barrier preventing early exit. */
RAIL_HOT RAIL_NODISCARD RAIL_INLINE bool rail_ct_equal(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t        diff = 0u;
    volatile uint8_t vdiff;
    if (!a || !b) return false;
    for (size_t i = 0u; i < n; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(diff) : : "memory");
#endif
    vdiff = diff;
    return vdiff == 0u;
}

/**
 * Release this thread's cached OpenSSL contexts and retire its telemetry shard.
 * rail_thread_create calls this on worker exit. External threads must do so themselves.
 * Safe to call repeatedly.
 */
RAIL_DEF RAIL_COLD void rail_core_thread_cleanup(void);

/** Fill @out with @n random bytes via OpenSSL RAND_bytes. NULL is valid only for @n == 0. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_csprng(void *out, size_t n);

/**
 * rail_sha256() - Compute SHA-256 digest of [@data, @len) into caller-owned @out[32].
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_sha256(const void *data, size_t len, uint8_t out[32]);

/**
 * rail_hmac_sha256() - Compute keyed HMAC-SHA256 into caller-owned @out[32].
 * Security: Always compare resulting MACs with rail_ct_equal(), never memcmp().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_hmac_sha256(const void *key, size_t key_len,
                                                    const void *data, size_t data_len,
                                                    uint8_t out[32]);

/**
 * rail_hkdf_sha256() - RFC 5869 HKDF-SHA256 key derivation via OpenSSL 3 EVP_KDF.
 * Preconditions: @okm non-NULL and @okm_len > 0; @salt and @info are optional.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                                                    const uint8_t *ikm, size_t ikm_len,
                                                    const uint8_t *info, size_t info_len,
                                                    uint8_t *okm, size_t okm_len);

/**
 * rail_pbkdf2_hmac_sha256() - Salted PBKDF2-HMAC-SHA256 password KDF for Operator Portal auth.
 * Security: Caller must wipe @password via rail_secure_zero() immediately after deriving key.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pbkdf2_hmac_sha256(const char *password, size_t password_len,
                                                           const uint8_t *salt, size_t salt_len,
                                                           uint32_t iterations,
                                                           uint8_t *out, size_t out_len);

/**
 * rail_aes256_gcm_encrypt() - Authenticated AES-256-GCM encryption (96-bit IV, 128-bit tag).
 * Preconditions: Unique CSPRNG @iv[12] per (@key, message); caller owns @ct_out and @tag_out.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_aes256_gcm_encrypt(const uint8_t key[32],
                                                           const uint8_t iv[12],
                                                           const uint8_t *aad, size_t aad_len,
                                                           const uint8_t *pt, size_t pt_len,
                                                           uint8_t *ct_out,
                                                           uint8_t tag_out[16]);

/**
 * rail_aes256_gcm_decrypt() - Authenticated AES-256-GCM decryption with fail-closed wipe.
 * On decryption or authentication failure, wipe any plaintext produced by this call.
 * Input validation and context allocation can fail before the output is touched.
 * Only consume @pt_out on RAIL_OK.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_aes256_gcm_decrypt(const uint8_t key[32],
                                                           const uint8_t iv[12],
                                                           const uint8_t *aad, size_t aad_len,
                                                           const uint8_t *ct, size_t ct_len,
                                                           const uint8_t tag[16],
                                                           uint8_t *pt_out);

/**
 * rail_totp_compute() / rail_totp_verify() - RFC 6238 6-digit HMAC-SHA1 TOTP MFA (30s step).
 * Security: rail_totp_verify evaluates the full [-window..+window] range with rail_ct_equal()
 * without short-circuiting and outputs @matched_step_out for single-use replay prevention.
 */
RAIL_DEF uint32_t rail_totp_compute(const uint8_t *secret, size_t secret_len, uint64_t time_step);
RAIL_DEF bool     rail_totp_verify(const uint8_t *secret, size_t secret_len,
                                   uint64_t unix_sec, uint32_t code,
                                   uint32_t window_steps, uint64_t *matched_step_out);

/**
 * rail_hex_*() / rail_b64url_*() / rail_luhn_check() - Bounded encodings & PAN Luhn validator.
 * Ownership: All encoders/decoders write strictly into caller-sized buffers (zero malloc).
 */
RAIL_DEF size_t                    rail_hex_encode(const uint8_t *src, size_t src_len,
                                                   char *dst, size_t dst_cap);
RAIL_DEF RAIL_NODISCARD rail_err_t rail_hex_decode(const char *hex, size_t hex_len,
                                                   uint8_t *dst, size_t dst_cap, size_t *out_len);
RAIL_DEF RAIL_NODISCARD rail_err_t rail_b64url_encode(const uint8_t *src, size_t src_len,
                                                      char *dst, size_t dst_cap, size_t *out_len);
RAIL_DEF RAIL_NODISCARD rail_err_t rail_b64url_decode(const char *src, size_t src_len,
                                                      uint8_t *dst, size_t dst_cap, size_t *out_len);
RAIL_DEF bool                      rail_luhn_check(const char *digits, size_t len);

/* ========================================================================= */
/* 9. BOUNDED JSON / HTML / CSV SAFETY & NON-RECURSIVE JSON EXTRACTORS       */
/* ========================================================================= */

/**
 * rail_json_escape() / rail_html_escape() / rail_csv_escape() - Bounded output sanitizers.
 * Security: Escapes quotes/controls and '</script>' in JSON; HTML entities for XSS defense;
 * wraps & prefixes leading '=','+','-','@','\t','\r' with '\'' to neutralize CSV formula injection.
 * Returns: RAIL_OK or RAIL_ERR_NOMEM (setting @b->truncated) / RAIL_ERR_INVALID.
 */
RAIL_DEF rail_err_t rail_json_escape(rail_buf_t *b, const char *s, size_t len);
RAIL_DEF rail_err_t rail_html_escape(rail_buf_t *b, const char *s, size_t len);
RAIL_DEF rail_err_t rail_csv_escape(rail_buf_t *b, const char *s, size_t len);

/**
 * Bounded JSON extractors. The scanner visits at most 32 nested levels and
 * returns the first matching top-level key. rail_json_find_val gives the byte
 * offset after the colon and whitespace. Callers must validate the value.
 * rail_json_find_i64 rejects floats and int64 overflow.
 */
RAIL_DEF bool rail_json_find_val(const char *json, size_t json_len, const char *key,
                                 size_t *val_pos_out);
RAIL_DEF bool rail_json_find_str(const char *json, size_t json_len, const char *key,
                                 char *out, size_t out_cap, size_t *out_len);
RAIL_DEF bool rail_json_find_i64(const char *json, size_t json_len, const char *key,
                                 int64_t *out);
RAIL_DEF bool rail_json_find_bool(const char *json, size_t json_len, const char *key,
                                  bool *out);

/* ========================================================================= */
/* 10. CROSS-PLATFORM THREADING, SYNC & MEMORY LOCKING PAL                   */
/* ========================================================================= */

typedef struct rail_mutex {
    RAIL_ALIGNAS(16) uint8_t opaque[64];
} rail_mutex_t;

typedef struct rail_rwlock {
    RAIL_ALIGNAS(16) uint8_t opaque[256];
} rail_rwlock_t;

typedef void *(*rail_thread_fn)(void *arg);

typedef struct rail_thread {
    uintptr_t handle;
    uint32_t  active;
    uint32_t  pad;
} rail_thread_t;

/**
 * rail_mutex_*() / rail_rwlock_*() / rail_thread_*() / rail_mlock_mem() - Cross-platform OS PAL.
 * WHY: Keeps <windows.h> and <pthread.h> strictly out of public headers using fixed-size
 * 16-byte-aligned opaque storage verified with _Static_assert inside RAIL_CORE_IMPLEMENTATION.
 */
RAIL_DEF rail_err_t rail_mutex_init(rail_mutex_t *m);
RAIL_DEF void       rail_mutex_destroy(rail_mutex_t *m);
RAIL_DEF void       rail_mutex_lock(rail_mutex_t *m);
RAIL_DEF void       rail_mutex_unlock(rail_mutex_t *m);

RAIL_DEF rail_err_t rail_rwlock_init(rail_rwlock_t *rw);
RAIL_DEF void       rail_rwlock_destroy(rail_rwlock_t *rw);
RAIL_DEF void       rail_rwlock_rdlock(rail_rwlock_t *rw);
RAIL_DEF void       rail_rwlock_rdunlock(rail_rwlock_t *rw);
RAIL_DEF void       rail_rwlock_wrlock(rail_rwlock_t *rw);
RAIL_DEF void       rail_rwlock_wrunlock(rail_rwlock_t *rw);

RAIL_DEF rail_err_t rail_thread_create(rail_thread_t *t, rail_thread_fn fn, void *arg);
RAIL_DEF rail_err_t rail_thread_join(rail_thread_t *t);
RAIL_DEF void       rail_sleep_ms(uint32_t ms);
RAIL_DEF bool       rail_mlock_mem(void *ptr, size_t len);
RAIL_DEF bool       rail_munlock_mem(void *ptr, size_t len);

/* ========================================================================= */
/* 11. HARDWARE CYCLE & NANOSECOND PER-THREAD HDR TELEMETRY                  */
/* ========================================================================= */

/**
 * rail_cycles_start() / rail_cycles_now() - Serialized hardware cycle timers (zero syscalls).
 * WHY: Uses lfence;rdtsc;lfence at scope start and rdtscp;lfence at end on x86_64 (cntvct_el0 on ARM64)
 * so out-of-order execution never distorts sub-microsecond hot-path profiles.
 */
RAIL_INLINE uint64_t rail_cycles_start(void)
{
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) : : "memory");
    return ((uint64_t)hi << 32u) | (uint64_t)lo;
#elif defined(__aarch64__) || defined(_M_ARM64)
    uint64_t v;
    __asm__ __volatile__("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(v) : : "memory");
    return v;
#else
    return 0u;
#endif
}

RAIL_INLINE uint64_t rail_cycles_now(void)
{
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t lo, hi;
    __asm__ __volatile__("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi) : : "rcx", "memory");
    return ((uint64_t)hi << 32u) | (uint64_t)lo;
#elif defined(__aarch64__) || defined(_M_ARM64)
    uint64_t v;
    __asm__ __volatile__("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(v) : : "memory");
    return v;
#else
    return 0u;
#endif
}

/**
 * rail_clock_calibrate() / rail_ns_now() / rail_unix_ms_now() / rail_cycles_to_ns() -
 * Calibrates hardware TSC/cntvct_el0 once at boot against QPC / CLOCK_MONOTONIC_RAW using
 * overflow-proof Linux clocksource fixed-point (mult, shift) arithmetic (zero floats).
 */
RAIL_DEF RAIL_COLD void     rail_clock_calibrate(void);
RAIL_DEF uint64_t           rail_ns_now(void);
RAIL_DEF uint64_t           rail_unix_ms_now(void);
RAIL_DEF RAIL_HOT uint64_t  rail_cycles_to_ns(uint64_t cycles);
RAIL_DEF uint32_t           rail_tsc_ghz_x1000(void);

/* 160-bucket log-linear HDR histogram (exact 0..7, 4 sub-buckets/octave, covers >600s) */
#define RAIL_HDR_BUCKETS 160u

typedef struct rail_hdr_hist {
    RAIL_CACHELINE_ALIGN uint64_t buckets[RAIL_HDR_BUCKETS];
    uint64_t                      count;
    uint64_t                      sum_cycles;
    uint64_t                      min_cycles;
    uint64_t                      max_cycles;
} rail_hdr_hist_t;

typedef struct rail_hdr_summary {
    uint64_t count;
    uint64_t min_ns;
    uint64_t p50_ns;
    uint64_t p95_ns;
    uint64_t p99_ns;
    uint64_t p999_ns;
    uint64_t max_ns;
    uint64_t avg_cycles;
} rail_hdr_summary_t;

RAIL_HOT RAIL_INLINE uint32_t rail_hdr_bucket_for(uint64_t val)
{
    uint32_t msb, order, sub, idx;
    if (val < 8u) return (uint32_t)val;
    msb   = 63u - rail_u64_clz(val);
    order = msb - 2u;
    sub   = (uint32_t)((val >> (msb - 2u)) & 3u);
    idx   = ((order + 1u) << 2u) + sub;
    return (idx < RAIL_HDR_BUCKETS) ? idx : (RAIL_HDR_BUCKETS - 1u);
}

RAIL_INLINE uint64_t rail_hdr_bucket_upper(uint32_t idx)
{
    if (idx < 8u) return (uint64_t)idx;
    /* The last bucket includes all larger samples. Percentiles clamp to max_cycles. */
    if (idx >= RAIL_HDR_BUCKETS - 1u) return UINT64_MAX;
    {
        uint32_t order = (idx >> 2u) - 1u;
        uint64_t sub   = (uint64_t)(idx & 3u);
        return ((UINT64_C(5) + sub) << order) - 1u;
    }
}

RAIL_DEF void          rail_hdr_init(rail_hdr_hist_t *h);
RAIL_DEF RAIL_HOT void rail_hdr_record(rail_hdr_hist_t *h, uint64_t dt_cycles);
RAIL_DEF RAIL_HOT void rail_hdr_merge(rail_hdr_hist_t * RAIL_RESTRICT dst,
                                      const rail_hdr_hist_t * RAIL_RESTRICT src);
RAIL_DEF void          rail_hdr_summary(const rail_hdr_hist_t *h, rail_hdr_summary_t *out);

typedef enum rail_metric_id {
    RAIL_METRIC_HTTP_PARSE = 0,
    RAIL_METRIC_ARENA_RESET,
    RAIL_METRIC_ROUTE_SEARCH,
    RAIL_METRIC_ORCATS_SPLIT,
    RAIL_METRIC_SEAT_HOLD,
    RAIL_METRIC_SEAT_COMMIT,
    RAIL_METRIC_SQLITE_QUERY,
    RAIL_METRIC_PG_WIRE_QUERY,
    RAIL_METRIC_GDPR_AES_GCM,
    RAIL_METRIC_GDPR_CRYPTO_SHRED,
    RAIL_METRIC_TAP_HOTLIST_CHECK,
    RAIL_METRIC_TAP_GATE_END2END,
    RAIL_METRIC_PSP_CIRCUIT_ROUTE,
    RAIL_METRIC_PSP_AUTH_CAPTURE,
    RAIL_METRIC_LEDGER_POST,
    RAIL_METRIC_MTLS_POOL_ACQUIRE,
    RAIL_METRIC_MTLS_ENCRYPT_DECRYPT,
    RAIL_METRIC_MTLS_WIRE_RTT,
    RAIL_METRIC_OP_AUTH_PBKDF2_TOTP,
    RAIL_METRIC_OP_QUERY_FILTER,
    RAIL_METRIC_COUNT
} rail_metric_id_t;

typedef enum rail_ctr_id {
    RAIL_CTR_HOT_PATH_MALLOCS = 0,
    RAIL_CTR_RPC_BYTES_TX,
    RAIL_CTR_RPC_BYTES_RX,
    RAIL_CTR_MTLS_POOL_HITS,
    RAIL_CTR_MTLS_HANDSHAKES,
    RAIL_CTR_MTLS_SESSION_REUSES,
    RAIL_CTR_HTTP_REQUESTS,
    RAIL_CTR_HTTP_RATE_LIMITED,
    RAIL_CTR_HTTP_SHED,
    RAIL_CTR_CONTACTLESS_TAPS,
    RAIL_CTR_BOOKINGS_COMMITTED,
    RAIL_CTR_PSP_FAILOVERS,
    RAIL_CTR_GDPR_SHREDS,
    RAIL_CTR_OP_LOGINS_OK,
    RAIL_CTR_OP_LOGINS_FAIL,
    RAIL_CTR_COUNT
} rail_ctr_id_t;

typedef struct rail_telemetry_snap {
    rail_hdr_summary_t metrics[RAIL_METRIC_COUNT];
    uint64_t           counters[RAIL_CTR_COUNT];
    uint32_t           tsc_ghz_x1000;
    uint32_t           active_threads;
} rail_telemetry_snap_t;

/**
 * The first 63 active threads use exclusive shards. Additional threads share
 * an atomic overflow shard that also retains totals from retired workers.
 * A live snapshot is approximate. Reset only when all writers are quiescent.
 * Security: Prometheus & JSON exporters emit static enum labels ONLY (zero PII) and only
 * aggregated HDR percentiles (never raw per-request crypto cycle counts in public headers).
 */
RAIL_DEF const char           *rail_metric_name(rail_metric_id_t id);
RAIL_DEF const char           *rail_ctr_name(rail_ctr_id_t id);
RAIL_DEF RAIL_HOT void         rail_metric_record(rail_metric_id_t id, uint64_t start_cycles);
RAIL_DEF RAIL_HOT void         rail_metric_record_cycles(rail_metric_id_t id, uint64_t dt_cycles);
RAIL_DEF RAIL_HOT void         rail_ctr_add(rail_ctr_id_t id, uint64_t delta);
RAIL_DEF RAIL_COLD void        rail_telemetry_reset(void);
RAIL_DEF void                  rail_telemetry_snapshot(rail_telemetry_snap_t *out);
RAIL_DEF RAIL_COLD rail_err_t  rail_telemetry_prom_fmt(rail_buf_t *b);
RAIL_DEF RAIL_COLD rail_err_t  rail_telemetry_json_fmt(rail_buf_t *b);

/* ========================================================================= */
/* 12. DETERMINISTIC BINARY FLIGHT RECORDER & CONTENT-ADDRESSED RULE EPOCH   */
/* ========================================================================= */

#define RAIL_FLIGHT_RING_CAP  1024u
#define RAIL_FLIGHT_RING_MASK (RAIL_FLIGHT_RING_CAP - 1u)

RAIL_STATIC_ASSERT((RAIL_FLIGHT_RING_CAP & RAIL_FLIGHT_RING_MASK) == 0u,
                   "RAIL_FLIGHT_RING_CAP must be a power of two");

typedef enum rail_flight_kind {
    RAIL_FLIGHT_TAP          = 1,
    RAIL_FLIGHT_SEAT_HOLD    = 2,
    RAIL_FLIGHT_SEAT_COMMIT  = 3,
    RAIL_FLIGHT_PSP_AUTH     = 4,
    RAIL_FLIGHT_CONSIST_SWAP = 5,
    RAIL_FLIGHT_DELAY_PUSH   = 6,
    RAIL_FLIGHT_GOV_QUERY    = 7,
    RAIL_FLIGHT_MCT_ENDORSE  = 8,
    RAIL_FLIGHT_BOOKING      = 9
} rail_flight_kind_t;

/*
 * 64-byte cache-line-exact zero-PII deterministic flight-recorder frame.
 * Security: entity_id holds opaque IDs (booking_id/tap_id/operator_id) ONLY — NEVER passenger PII.
 */
typedef struct rail_flight_event {
    uint64_t seq;          /* Monotonic 1-based sequence number */
    uint64_t ts_utc_ms;    /* Event timestamp in UTC milliseconds */
    uint64_t epoch_prefix; /* First 8 bytes BE of active rail_rule_epoch_t.sha256 */
    uint64_t entity_id;    /* Opaque booking_id / tap_id / operator_id (ZERO PII) */
    int64_t  arg0;         /* Domain integer payload 0 (amount_minor / delay_min / seat_idx) */
    int64_t  arg1;         /* Domain integer payload 1 (new_epoch / corridor_id / leg_mask) */
    uint32_t kind;         /* rail_flight_kind_t */
    int32_t  status;       /* rail_err_t or HTTP status code */
    char     tag[8];       /* 7-char NUL-terminated ASCII code ("KGX-EDB", "LNER", "GOV") */
} rail_flight_event_t;

RAIL_STATIC_ASSERT(sizeof(rail_flight_event_t) == 64u,
                   "rail_flight_event_t must be exactly 64 bytes (1 cache line)");

/*
 * 128-byte (2 cache lines) per-slot atomic seqlock container:
 * eliminates 8-way slot_seq false sharing and guarantees C11 TSan-clean atomic word access.
 */
typedef struct rail_flight_slot {
    RAIL_ALIGNAS(64) _Atomic(uint64_t) slot_seq;
    uint64_t                           pad_[7];
    _Atomic(uint64_t)                  words[8]; /* exact 64B rail_flight_event_t */
} rail_flight_slot_t;

RAIL_STATIC_ASSERT(sizeof(rail_flight_slot_t) == 128u,
                   "rail_flight_slot_t must be exactly 128 bytes (2 cache lines)");

/* Caller-owned lock-free binary flight-recorder ring (zero malloc, zero false sharing) */
typedef struct rail_flight_ring {
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t)  write_seq;
    uint64_t                                pad_w_[7];
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t)  active_epoch_prefix;
    _Atomic(uint64_t)                       dropped_total;
    uint64_t                                pad_m_[6];
    RAIL_CACHELINE_ALIGN rail_flight_slot_t slots[RAIL_FLIGHT_RING_CAP];
} rail_flight_ring_t;

/* Content-addressed immutable rule epoch (deterministic SHA-256 over tariff/timetable/policy) */
typedef struct rail_rule_epoch {
    uint32_t tariff_ver;
    uint32_t timetable_ver;
    uint32_t policy_ver;
    uint32_t pad_;
    uint64_t computed_utc_ms;
    uint8_t  sha256[32];
    char     hex[65];
    uint64_t prefix64;
} rail_rule_epoch_t;

/**
 * rail_flight_init() - Zero-initialize caller-owned binary flight-recorder ring @r.
 * Purpose/WHY: Resets monotonic write sequence, active rule-epoch prefix, drop counter,
 *   and all 1,024 cache-line-isolated atomic seqlock slots before concurrent recording.
 * Preconditions: @r non-NULL (no-op if NULL); @epoch_prefix is rail_rule_epoch_t.prefix64 (or 0).
 * Invariants/Ownership: Caller owns @r storage (64B aligned; zero heap allocation);
 *   publishes zeroed state via release fence prior to concurrent reader/writer access.
 * Returns: void.
 */
RAIL_DEF RAIL_UNUSED void rail_flight_init(rail_flight_ring_t *r, uint64_t epoch_prefix);

/**
 * rail_flight_record() - Lock-free bounded-spin append of one 64B zero-PII event frame.
 * Purpose/WHY: Armadillo/Quake deterministic black-box telemetry capturing the latest 1,024
 *   system transitions with cache-line-isolated per-slot atomic seqlocks (zero malloc,
 *   zero 8-way false sharing, zero C11 data-race UB, zero P0 gate priority-inversion stall).
 * Preconditions: @r initialized via rail_flight_init(); @tag optional (truncated to 7 ASCII chars).
 * Invariants/Ownership: Caps wraparound slot-claim spin to 64 RAIL_CPU_RELAX() iterations;
 *   if a slot remains busy or already holds a newer sequence, increments r->dropped_total
 *   and drops immediately without stalling P0 gates. Zero PII stored in frame.
 * Returns: Assigned monotonic 1-based sequence number on commit, or 0 if @r is NULL or dropped.
 */
RAIL_DEF RAIL_UNUSED RAIL_HOT uint64_t rail_flight_record(
    rail_flight_ring_t *r,
    rail_flight_kind_t kind,
    uint64_t ts_utc_ms,
    uint64_t entity_id,
    int64_t arg0,
    int64_t arg1,
    int32_t status,
    const char *tag);

/**
 * rail_flight_snapshot() - Copy up to @max_events most-recent untorn frames oldest-to-newest.
 * Purpose/WHY: Extracts a consistent chronological black-box trace for observability/audit
 *   without blocking concurrent hot-path P0/P1 writers.
 * Preconditions: @r non-NULL; @out non-NULL when @max_events > 0; @out_total_recorded optional.
 * Invariants/Ownership: Reads all 8 payload words via C11 _Atomic(uint64_t) relaxed loads
 *   bracketed by acquire seq reads + acquire fence; discards any frame mutated mid-read
 *   so callers NEVER observe torn 64B frames or C11 TSan UB. Writes only into caller @out.
 * Returns the number of complete events copied. @out_total_recorded is the
 * reservation sequence at entry, including dropped and in-progress writes.
 */
RAIL_DEF RAIL_UNUSED size_t rail_flight_snapshot(
    const rail_flight_ring_t *r,
    rail_flight_event_t *out,
    size_t max_events,
    uint64_t *out_total_recorded);

/**
 * rail_flight_kind_str() - Map rail_flight_kind_t enum to static ASCII label.
 * Purpose/WHY: Provides stable low-cardinality event labels for JSON/Prometheus diagnostics.
 * Preconditions: None (unknown enum values map cleanly to "UNKNOWN").
 * Invariants/Ownership: Returned pointer resides in static immutable .rodata (never freed).
 * Returns: Non-NULL static ASCII string literal.
 */
RAIL_DEF RAIL_UNUSED const char *rail_flight_kind_str(rail_flight_kind_t k);

/**
 * rail_rule_epoch_compute() - Compute deterministic content-addressed SHA-256 rule epoch.
 * Purpose/WHY: Stamps bookings, taps, caps, and journals with SHA-256("RAIL-EPOCH-V1" ||
 *   BE32(tariff_ver) || BE32(timetable_ver) || BE32(policy_ver) || BE64(rules_len) || rules_bytes)
 *   for bit-exact cross-platform replay and Git-style rule bisection (zero malloc).
 * Preconditions: @out non-NULL; @rules_bytes non-NULL when @rules_len > 0.
 * Invariants/Ownership: Writes solely into caller-owned @out; zeroes @out on error.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_rule_epoch_compute(
    uint32_t tariff_ver,
    uint32_t timetable_ver,
    uint32_t policy_ver,
    const void *rules_bytes,
    size_t rules_len,
    uint64_t now_utc_ms,
    rail_rule_epoch_t *out);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_CORE_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_CORE_IMPLEMENTATION
#ifndef RAIL_CORE_IMPL_DONE
#define RAIL_CORE_IMPL_DONE

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
  #include <process.h>
#else
  #include <pthread.h>
  #include <sched.h>
  #include <time.h>
  #include <unistd.h>
  #include <sys/mman.h>
  #include <sys/time.h>
#endif

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#define RAIL_CORE__MAX_TELEM_SHARDS 64u
#define RAIL_CORE__OVERFLOW_SHARD   (RAIL_CORE__MAX_TELEM_SHARDS - 1u)

/* Bounded pause-then-yield wait helper (never burns CPU in tight userspace spinlocks) */
static inline void rail_core__spin_yield(uint32_t *spins)
{
    if (*spins < 64u) {
        RAIL_CPU_RELAX();
        (*spins)++;
    } else {
#if defined(_WIN32)
        SwitchToThread();
#else
        sched_yield();
#endif
    }
}

/* Helper for OpenSSL APIs whose signature lacks const on read-only inputs */
static inline void *rail_core__ossl_unconst(const void *p)
{
    union { const void *c; void *m; } u;
    u.c = p;
    return u.m;
}

/* ---- Error Strings ---- */

RAIL_DEF const char *rail_err_str(rail_err_t err)
{
    switch (err) {
        case RAIL_OK:                  return "OK";
        case RAIL_ERR_INVALID:         return "INVALID";
        case RAIL_ERR_NOMEM:           return "NOMEM";
        case RAIL_ERR_OVERFLOW:        return "OVERFLOW";
        case RAIL_ERR_NOT_FOUND:       return "NOT_FOUND";
        case RAIL_ERR_CONFLICT:        return "CONFLICT";
        case RAIL_ERR_DENIED:          return "DENIED";
        case RAIL_ERR_AUTH:            return "AUTH";
        case RAIL_ERR_LOCKED:          return "LOCKED";
        case RAIL_ERR_RATE_LIMIT:      return "RATE_LIMIT";
        case RAIL_ERR_SHED:            return "SHED";
        case RAIL_ERR_TIMEOUT:         return "TIMEOUT";
        case RAIL_ERR_CRYPTO:          return "CRYPTO";
        case RAIL_ERR_IO:              return "IO";
        case RAIL_ERR_DB:              return "DB";
        case RAIL_ERR_PSP_UNAVAILABLE: return "PSP_UNAVAILABLE";
        case RAIL_ERR_HARD_DECLINE:    return "HARD_DECLINE";
        case RAIL_ERR_SOFT_DECLINE:    return "SOFT_DECLINE";
        case RAIL_ERR_SHREDDED:        return "SHREDDED";
        case RAIL_ERR_TAMPERED:        return "TAMPERED";
        case RAIL_ERR_CLOSED:          return "CLOSED";
        case RAIL_ERR_FENCED:          return "FENCED";
    }
    return "UNKNOWN";
}

/* ---- Portable ISO C11 128-bit Intermediate Checked MulDiv ---- */

static uint64_t rail_core__abs_i64(int64_t v)
{
    if (v >= 0) return (uint64_t)v;
    return (uint64_t)(-(v + 1)) + 1u;
}

RAIL_DEF bool rail_muldiv_i64(int64_t a, int64_t b, int64_t denom, int64_t *out)
{
    bool     neg;
    uint64_t ua, ub, ud;
    uint64_t a_lo, a_hi, b_lo, b_hi;
    uint64_t p0, p1, p2, p3, mid, lo, hi, q;

    if (!out || denom == 0) return false;
    if (a == 0 || b == 0) {
        *out = 0;
        return true;
    }

    neg = ((a < 0) ^ (b < 0) ^ (denom < 0)) != 0;
    ua  = rail_core__abs_i64(a);
    ub  = rail_core__abs_i64(b);
    ud  = rail_core__abs_i64(denom);

    a_lo = ua & 0xFFFFFFFFu;
    a_hi = ua >> 32u;
    b_lo = ub & 0xFFFFFFFFu;
    b_hi = ub >> 32u;

    p0  = a_lo * b_lo;
    p1  = a_lo * b_hi;
    p2  = a_hi * b_lo;
    p3  = a_hi * b_hi;
    mid = (p0 >> 32u) + (p1 & 0xFFFFFFFFu) + (p2 & 0xFFFFFFFFu);
    lo  = (p0 & 0xFFFFFFFFu) | (mid << 32u);
    hi  = p3 + (p1 >> 32u) + (p2 >> 32u) + (mid >> 32u);

    if (hi == 0u) {
        q = lo / ud;
    } else {
        uint64_t rem;
        unsigned i;
        if (hi >= ud) return false; /* Quotient >= 2^64 overflows int64_t */
        rem = hi;
        q   = 0u;
        for (i = 0u; i < 64u; i++) {
            uint64_t carry = rem >> 63u;
            rem = (rem << 1u) | (lo >> 63u);
            lo <<= 1u;
            q  <<= 1u;
            if (carry || rem >= ud) {
                rem -= ud;
                q   |= 1u;
            }
        }
    }

    if (!neg) {
        if (q > (uint64_t)INT64_MAX) return false;
        *out = (int64_t)q;
    } else if (q == 0u) {
        *out = 0;
    } else if (q == (uint64_t)INT64_MAX + 1u) {
        *out = INT64_MIN;
    } else if (q > (uint64_t)INT64_MAX + 1u) {
        return false;
    } else {
        *out = -(int64_t)q;
    }
    return true;
}

/* ---- Portable Over-Aligned Cold Heap Allocator (Startup/Teardown Only) ---- */

RAIL_DEF RAIL_UNUSED RAIL_COLD void *rail_aligned_calloc(size_t align, size_t size)
{
    size_t    eff_align, extra, total;
    void     *raw;
    uintptr_t start, mask, aligned_addr;
    void     *aligned;

    if (size == 0u || align == 0u || (align & (align - 1u)) != 0u) return NULL;
    eff_align = (align < sizeof(void *)) ? sizeof(void *) : align;
    if (!rail_add_size(eff_align, sizeof(void *), &extra)) return NULL;
    if (!rail_add_size(size, extra, &total)) return NULL;

    raw = calloc(1u, total);
    if (!raw) return NULL;

    start        = (uintptr_t)raw + sizeof(void *);
    mask         = (uintptr_t)(eff_align - 1u);
    aligned_addr = (start + mask) & ~mask;
    aligned      = (void *)aligned_addr;
    ((void **)aligned)[-1] = raw;
    return aligned;
}

RAIL_DEF RAIL_UNUSED RAIL_COLD void rail_aligned_free(void *ptr)
{
    void *raw;
    if (!ptr) return;
    raw = ((void **)ptr)[-1];
    free(raw);
}

/* ---- Bounded Output Buffer ---- */

RAIL_DEF rail_err_t rail_buf_put_bytes(rail_buf_t *b, const void *src, size_t n)
{
    size_t next;
    if (!b || (!src && n > 0u)) return RAIL_ERR_INVALID;
    if (n == 0u) return RAIL_OK;
    if (!b->data || !rail_add_size(b->len, n, &next) || next > b->cap) {
        b->truncated = true;
        return RAIL_ERR_NOMEM;
    }
    memcpy(b->data + b->len, src, n);
    b->len = next;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_buf_put_cstr(rail_buf_t *b, const char *s)
{
    if (!b || !s) return RAIL_ERR_INVALID;
    return rail_buf_put_bytes(b, s, strlen(s));
}

RAIL_DEF rail_err_t rail_buf_put_char(rail_buf_t *b, char c)
{
    if (!b) return RAIL_ERR_INVALID;
    if (!b->data || b->len >= b->cap) {
        b->truncated = true;
        return RAIL_ERR_NOMEM;
    }
    b->data[b->len++] = c;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_buf_put_u64(rail_buf_t *b, uint64_t v)
{
    char   tmp[24];
    size_t pos = sizeof(tmp);
    if (!b) return RAIL_ERR_INVALID;
    do {
        tmp[--pos] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0u);
    return rail_buf_put_bytes(b, tmp + pos, sizeof(tmp) - pos);
}

RAIL_DEF rail_err_t rail_buf_put_i64(rail_buf_t *b, int64_t v)
{
    rail_err_t err;
    if (!b) return RAIL_ERR_INVALID;
    if (v < 0) {
        err = rail_buf_put_char(b, '-');
        if (err != RAIL_OK) return err;
    }
    return rail_buf_put_u64(b, rail_core__abs_i64(v));
}

RAIL_DEF rail_err_t rail_buf_printf(rail_buf_t *b, const char *fmt, ...)
{
    va_list ap;
    size_t  avail;
    int     n;
    if (!b || !fmt) return RAIL_ERR_INVALID;
    if (!b->data || b->len >= b->cap) {
        b->truncated = true;
        return RAIL_ERR_NOMEM;
    }
    avail = b->cap - b->len;
    va_start(ap, fmt);
    n = vsnprintf(b->data + b->len, avail, fmt, ap);
    va_end(ap);
    if (n < 0) return RAIL_ERR_INVALID;
    if ((size_t)n >= avail) {
        b->len       = b->cap - 1u;
        b->truncated = true;
        return RAIL_ERR_NOMEM;
    }
    b->len += (size_t)n;
    return RAIL_OK;
}

RAIL_DEF const char *rail_buf_finish_cstr(rail_buf_t *b)
{
    if (!b || !b->data || b->cap == 0u) return "";
    if (b->len < b->cap) {
        b->data[b->len] = '\0';
    } else {
        b->data[b->cap - 1u] = '\0';
        b->truncated = true;
    }
    return b->data;
}

/* ---- CRC32C (Castagnoli 0x82F63B78) & FNV-1a64 ---- */

static const uint32_t rail_core__crc32c_tab[256] = {
    0x00000000u, 0xF26B8303u, 0xE13B70F7u, 0x1350F3F4u, 0xC79A971Fu, 0x35F1141Cu, 0x26A1E7E8u, 0xD4CA64EBu,
    0x8AD958CFu, 0x78B2DBCCu, 0x6BE22838u, 0x9989AB3Bu, 0x4D43CFD0u, 0xBF284CD3u, 0xAC78BF27u, 0x5E133C24u,
    0x105EC76Fu, 0xE235446Cu, 0xF165B798u, 0x030E349Bu, 0xD7C45070u, 0x25AFD373u, 0x36FF2087u, 0xC494A384u,
    0x9A879FA0u, 0x68EC1CA3u, 0x7BBCEF57u, 0x89D76C54u, 0x5D1D08BFu, 0xAF768BBCu, 0xBC267848u, 0x4E4DFB4Bu,
    0x20BD8EDEu, 0xD2D60DDDu, 0xC186FE29u, 0x33ED7D2Au, 0xE72719C1u, 0x154C9AC2u, 0x061C6936u, 0xF477EA35u,
    0xAA64D611u, 0x580F5512u, 0x4B5FA6E6u, 0xB93425E5u, 0x6DFE410Eu, 0x9F95C20Du, 0x8CC531F9u, 0x7EAEB2FAu,
    0x30E349B1u, 0xC288CAB2u, 0xD1D83946u, 0x23B3BA45u, 0xF779DEAEu, 0x05125DADu, 0x1642AE59u, 0xE4292D5Au,
    0xBA3A117Eu, 0x4851927Du, 0x5B016189u, 0xA96AE28Au, 0x7DA08661u, 0x8FCB0562u, 0x9C9BF696u, 0x6EF07595u,
    0x417B1DBCu, 0xB3109EBFu, 0xA0406D4Bu, 0x522BEE48u, 0x86E18AA3u, 0x748A09A0u, 0x67DAFA54u, 0x95B17957u,
    0xCBA24573u, 0x39C9C670u, 0x2A993584u, 0xD8F2B687u, 0x0C38D26Cu, 0xFE53516Fu, 0xED03A29Bu, 0x1F682198u,
    0x5125DAD3u, 0xA34E59D0u, 0xB01EAA24u, 0x42752927u, 0x96BF4DCCu, 0x64D4CECFu, 0x77843D3Bu, 0x85EFBE38u,
    0xDBFC821Cu, 0x2997011Fu, 0x3AC7F2EBu, 0xC8AC71E8u, 0x1C661503u, 0xEE0D9600u, 0xFD5D65F4u, 0x0F36E6F7u,
    0x61C69362u, 0x93AD1061u, 0x80FDE395u, 0x72966096u, 0xA65C047Du, 0x5437877Eu, 0x4767748Au, 0xB50CF789u,
    0xEB1FCBADu, 0x197448AEu, 0x0A24BB5Au, 0xF84F3859u, 0x2C855CB2u, 0xDEEEDFB1u, 0xCDBE2C45u, 0x3FD5AF46u,
    0x7198540Du, 0x83F3D70Eu, 0x90A324FAu, 0x62C8A7F9u, 0xB602C312u, 0x44694011u, 0x5739B3E5u, 0xA55230E6u,
    0xFB410CC2u, 0x092A8FC1u, 0x1A7A7C35u, 0xE811FF36u, 0x3CDB9BDDu, 0xCEB018DEu, 0xDDE0EB2Au, 0x2F8B6829u,
    0x82F63B78u, 0x709DB87Bu, 0x63CD4B8Fu, 0x91A6C88Cu, 0x456CAC67u, 0xB7072F64u, 0xA457DC90u, 0x563C5F93u,
    0x082F63B7u, 0xFA44E0B4u, 0xE9141340u, 0x1B7F9043u, 0xCFB5F4A8u, 0x3DDE77ABu, 0x2E8E845Fu, 0xDCE5075Cu,
    0x92A8FC17u, 0x60C37F14u, 0x73938CE0u, 0x81F80FE3u, 0x55326B08u, 0xA759E80Bu, 0xB4091BFFu, 0x466298FCu,
    0x1871A4D8u, 0xEA1A27DBu, 0xF94AD42Fu, 0x0B21572Cu, 0xDFEB33C7u, 0x2D80B0C4u, 0x3ED04330u, 0xCCBBC033u,
    0xA24BB5A6u, 0x502036A5u, 0x4370C551u, 0xB11B4652u, 0x65D122B9u, 0x97BAA1BAu, 0x84EA524Eu, 0x7681D14Du,
    0x2892ED69u, 0xDAF96E6Au, 0xC9A99D9Eu, 0x3BC21E9Du, 0xEF087A76u, 0x1D63F975u, 0x0E330A81u, 0xFC588982u,
    0xB21572C9u, 0x407EF1CAu, 0x532E023Eu, 0xA145813Du, 0x758FE5D6u, 0x87E466D5u, 0x94B49521u, 0x66DF1622u,
    0x38CC2A06u, 0xCAA7A905u, 0xD9F75AF1u, 0x2B9CD9F2u, 0xFF56BD19u, 0x0D3D3E1Au, 0x1E6DCDEEu, 0xEC064EEDu,
    0xC38D26C4u, 0x31E6A5C7u, 0x22B65633u, 0xD0DDD530u, 0x0417B1DBu, 0xF67C32D8u, 0xE52CC12Cu, 0x1747422Fu,
    0x49547E0Bu, 0xBB3FFD08u, 0xA86F0EFCu, 0x5A048DFFu, 0x8ECEE914u, 0x7CA56A17u, 0x6FF599E3u, 0x9D9E1AE0u,
    0xD3D3E1ABu, 0x21B862A8u, 0x32E8915Cu, 0xC083125Fu, 0x144976B4u, 0xE622F5B7u, 0xF5720643u, 0x07198540u,
    0x590AB964u, 0xAB613A67u, 0xB831C993u, 0x4A5A4A90u, 0x9E902E7Bu, 0x6CFBAD78u, 0x7FAB5E8Cu, 0x8DC0DD8Fu,
    0xE330A81Au, 0x115B2B19u, 0x020BD8EDu, 0xF0605BEEu, 0x24AA3F05u, 0xD6C1BC06u, 0xC5914FF2u, 0x37FACCF1u,
    0x69E9F0D5u, 0x9B8273D6u, 0x88D28022u, 0x7AB90321u, 0xAE7367CAu, 0x5C18E4C9u, 0x4F48173Du, 0xBD23943Eu,
    0xF36E6F75u, 0x0105EC76u, 0x12551F82u, 0xE03E9C81u, 0x34F4F86Au, 0xC69F7B69u, 0xD5CF889Du, 0x27A40B9Eu,
    0x79B737BAu, 0x8BDCB4B9u, 0x988C474Du, 0x6AE7C44Eu, 0xBE2DA0A5u, 0x4C4623A6u, 0x5F16D052u, 0xAD7D5351u
};

static uint32_t       rail_core__crc32c_s8[8][256];
static _Atomic(int)   rail_core__crc32c_s8_state = 0;

static RAIL_COLD void rail_core__crc32c_init_s8(void)
{
    int expected = 0;
    if (!atomic_compare_exchange_strong(&rail_core__crc32c_s8_state, &expected, 1)) {
        uint32_t spins = 0u;
        while (atomic_load_explicit(&rail_core__crc32c_s8_state, memory_order_acquire) != 2) {
            rail_core__spin_yield(&spins);
        }
        return;
    }
    for (uint32_t i = 0u; i < 256u; ++i) {
        uint32_t c = rail_core__crc32c_tab[i];
        rail_core__crc32c_s8[0][i] = c;
        for (uint32_t t = 1u; t < 8u; ++t) {
            c = rail_core__crc32c_tab[c & 0xFFu] ^ (c >> 8u);
            rail_core__crc32c_s8[t][i] = c;
        }
    }
    atomic_store_explicit(&rail_core__crc32c_s8_state, 2, memory_order_release);
}

RAIL_DEF RAIL_HOT uint32_t rail_crc32c(const uint8_t *data, size_t len, uint32_t seed)
{
    uint32_t crc = ~seed;
    if (!data || len == 0u) return seed;

    if (len >= 8u) {
        if (RAIL_UNLIKELY(atomic_load_explicit(&rail_core__crc32c_s8_state,
                                               memory_order_acquire) != 2)) {
            rail_core__crc32c_init_s8();
        }
        while (len >= 8u) {
            uint32_t lo = crc ^ rail_get_le32(data);
            uint32_t hi = rail_get_le32(data + 4u);
            crc = rail_core__crc32c_s8[7][lo & 0xFFu] ^
                  rail_core__crc32c_s8[6][(lo >>  8u) & 0xFFu] ^
                  rail_core__crc32c_s8[5][(lo >> 16u) & 0xFFu] ^
                  rail_core__crc32c_s8[4][(lo >> 24u) & 0xFFu] ^
                  rail_core__crc32c_s8[3][hi & 0xFFu] ^
                  rail_core__crc32c_s8[2][(hi >>  8u) & 0xFFu] ^
                  rail_core__crc32c_s8[1][(hi >> 16u) & 0xFFu] ^
                  rail_core__crc32c_s8[0][(hi >> 24u) & 0xFFu];
            data += 8u;
            len  -= 8u;
        }
    }
    while (len > 0u) {
        crc = rail_core__crc32c_tab[(crc ^ *data++) & 0xFFu] ^ (crc >> 8u);
        --len;
    }
    return ~crc;
}

RAIL_DEF uint64_t rail_fnv1a64(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t       h = UINT64_C(0xCBF29CE484222325);
    size_t         i;
    if (!p) return h;
    for (i = 0u; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= UINT64_C(0x100000001B3);
    }
    return h;
}

/* ---- Canonical 64-Byte mTLS RPC Header Encode / Decode ---- */

RAIL_DEF void rail_rpc_hdr_encode(uint8_t out[64], const rail_rpc_hdr_t *h)
{
    RAIL_CHECK(out != NULL && h != NULL);
    rail_put_be32(out +  0u, h->magic);
    out[4] = h->version;
    out[5] = h->shard_domain;
    rail_put_be16(out +  6u, h->opcode);
    rail_put_be16(out +  8u, h->flags);
    rail_put_be16(out + 10u, h->status_code);
    rail_put_be32(out + 12u, h->payload_len);
    rail_put_be64(out + 16u, h->request_id);
    rail_put_be64(out + 24u, h->shard_key);
    rail_put_be32(out + 32u, h->ring_epoch);
    rail_put_be32(out + 36u, h->deadline_ms);
    rail_put_be64(out + 40u, h->fencing_token);
    rail_put_be32(out + 48u, h->crc32c);
    rail_put_be32(out + 52u, h->sender_node_id);
    rail_put_be64(out + 56u, h->timestamp_ms);
}

RAIL_DEF rail_err_t rail_rpc_hdr_decode(const uint8_t in[64], rail_rpc_hdr_t *out)
{
    rail_rpc_hdr_t tmp;
    if (!in || !out) return RAIL_ERR_INVALID;
    tmp.magic          = rail_get_be32(in +  0u);
    tmp.version        = in[4];
    tmp.shard_domain   = in[5];
    tmp.opcode         = rail_get_be16(in +  6u);
    tmp.flags          = rail_get_be16(in +  8u);
    tmp.status_code    = rail_get_be16(in + 10u);
    tmp.payload_len    = rail_get_be32(in + 12u);
    tmp.request_id     = rail_get_be64(in + 16u);
    tmp.shard_key      = rail_get_be64(in + 24u);
    tmp.ring_epoch     = rail_get_be32(in + 32u);
    tmp.deadline_ms    = rail_get_be32(in + 36u);
    tmp.fencing_token  = rail_get_be64(in + 40u);
    tmp.crc32c         = rail_get_be32(in + 48u);
    tmp.sender_node_id = rail_get_be32(in + 52u);
    tmp.timestamp_ms   = rail_get_be64(in + 56u);

    if (tmp.magic != RAIL_RPC_MAGIC) return RAIL_ERR_INVALID;
    if (tmp.version != RAIL_RPC_VERSION) return RAIL_ERR_INVALID;
    if (tmp.payload_len > RAIL_RPC_MAX_PAYLOAD) return RAIL_ERR_OVERFLOW;
    *out = tmp;
    return RAIL_OK;
}

RAIL_DEF uint32_t rail_rpc_frame_crc32c(const uint8_t wire_hdr[64],
                                        const uint8_t *payload,
                                        size_t payload_len)
{
    uint32_t crc;
    if (!wire_hdr) return 0u;
    crc = rail_crc32c(wire_hdr, 48u, 0u);
    crc = rail_crc32c(wire_hdr + 52u, 12u, crc);
    if (payload && payload_len > 0u) {
        crc = rail_crc32c(payload, payload_len, crc);
    }
    return crc;
}

/* ---- Hardened OpenSSL 3.x Crypto Primitives (Zero-Fetch / Zero-Malloc TLS Cache) ---- */

typedef struct rail_core__ossl_prov {
    EVP_CIPHER *aes256gcm;
    EVP_MD     *sha256;
    EVP_MAC    *hmac;
    EVP_KDF    *hkdf;
} rail_core__ossl_prov_t;

typedef struct rail_core__tls_crypto {
    EVP_MD_CTX     *sha256_ctx;
    EVP_MAC_CTX    *hmac_sha256_ctx;
    EVP_MAC_CTX    *hmac_sha1_ctx;
    EVP_KDF_CTX    *hkdf_ctx;
    EVP_CIPHER_CTX *aes_enc_ctx;
    EVP_CIPHER_CTX *aes_dec_ctx;
} rail_core__tls_crypto_t;

static rail_core__ossl_prov_t                rail_core__prov = { NULL, NULL, NULL, NULL };
static _Atomic(int)                          rail_core__prov_state = 0;
static _Thread_local rail_core__tls_crypto_t rail_core__tls_c = { NULL, NULL, NULL, NULL, NULL, NULL };

static RAIL_COLD bool rail_core__prov_init(void)
{
    int expected = 0;
    if (RAIL_LIKELY(atomic_load_explicit(&rail_core__prov_state, memory_order_acquire) == 2)) {
        return true;
    }
    if (!atomic_compare_exchange_strong(&rail_core__prov_state, &expected, 1)) {
        uint32_t spins = 0u;
        while (atomic_load_explicit(&rail_core__prov_state, memory_order_acquire) == 1) {
            rail_core__spin_yield(&spins);
        }
        return atomic_load_explicit(&rail_core__prov_state, memory_order_acquire) == 2;
    }

    rail_core__prov.aes256gcm = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    rail_core__prov.sha256    = EVP_MD_fetch(NULL, "SHA256", NULL);
    rail_core__prov.hmac      = EVP_MAC_fetch(NULL, "HMAC", NULL);
    rail_core__prov.hkdf      = EVP_KDF_fetch(NULL, "HKDF", NULL);

    if (!rail_core__prov.aes256gcm || !rail_core__prov.sha256 ||
        !rail_core__prov.hmac || !rail_core__prov.hkdf) {
        if (rail_core__prov.aes256gcm) { EVP_CIPHER_free(rail_core__prov.aes256gcm); rail_core__prov.aes256gcm = NULL; }
        if (rail_core__prov.sha256)    { EVP_MD_free(rail_core__prov.sha256);        rail_core__prov.sha256    = NULL; }
        if (rail_core__prov.hmac)      { EVP_MAC_free(rail_core__prov.hmac);         rail_core__prov.hmac      = NULL; }
        if (rail_core__prov.hkdf)      { EVP_KDF_free(rail_core__prov.hkdf);         rail_core__prov.hkdf      = NULL; }
        atomic_store_explicit(&rail_core__prov_state, 0, memory_order_release);
        return false;
    }
    atomic_store_explicit(&rail_core__prov_state, 2, memory_order_release);
    return true;
}

static RAIL_COLD EVP_MAC_CTX *rail_core__new_hmac_ctx(const char *digest_lit)
{
    EVP_MAC_CTX *ctx;
    OSSL_PARAM   params[2];
    char         dname[16];
    size_t       dlen = strlen(digest_lit);

    if (dlen >= sizeof(dname)) return NULL;
    memcpy(dname, digest_lit, dlen + 1u);
    ctx = EVP_MAC_CTX_new(rail_core__prov.hmac);
    if (!ctx) return NULL;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, dname, 0u);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_MAC_CTX_set_params(ctx, params) != 1) {
        EVP_MAC_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static RAIL_COLD bool rail_core__bind_aes_ctx(EVP_CIPHER_CTX *ctx, bool is_encrypt)
{
    if (is_encrypt) {
        if (EVP_EncryptInit_ex2(ctx, rail_core__prov.aes256gcm, NULL, NULL, NULL) != 1) return false;
    } else {
        if (EVP_DecryptInit_ex2(ctx, rail_core__prov.aes256gcm, NULL, NULL, NULL) != 1) return false;
    }
    return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1;
}

static RAIL_COLD void rail_core__reclaim_tls_shard(void);

RAIL_DEF RAIL_COLD void rail_core_thread_cleanup(void)
{
    if (rail_core__tls_c.sha256_ctx) {
        EVP_MD_CTX_free(rail_core__tls_c.sha256_ctx);
        rail_core__tls_c.sha256_ctx = NULL;
    }
    if (rail_core__tls_c.hmac_sha256_ctx) {
        EVP_MAC_CTX_free(rail_core__tls_c.hmac_sha256_ctx);
        rail_core__tls_c.hmac_sha256_ctx = NULL;
    }
    if (rail_core__tls_c.hmac_sha1_ctx) {
        EVP_MAC_CTX_free(rail_core__tls_c.hmac_sha1_ctx);
        rail_core__tls_c.hmac_sha1_ctx = NULL;
    }
    if (rail_core__tls_c.hkdf_ctx) {
        EVP_KDF_CTX_free(rail_core__tls_c.hkdf_ctx);
        rail_core__tls_c.hkdf_ctx = NULL;
    }
    if (rail_core__tls_c.aes_enc_ctx) {
        EVP_CIPHER_CTX_free(rail_core__tls_c.aes_enc_ctx);
        rail_core__tls_c.aes_enc_ctx = NULL;
    }
    if (rail_core__tls_c.aes_dec_ctx) {
        EVP_CIPHER_CTX_free(rail_core__tls_c.aes_dec_ctx);
        rail_core__tls_c.aes_dec_ctx = NULL;
    }
    rail_core__reclaim_tls_shard();
}

RAIL_DEF rail_err_t rail_csprng(void *out, size_t n)
{
    uint8_t *p = (uint8_t *)out;
    if (!out && n > 0u) return RAIL_ERR_INVALID;
    while (n > 0u) {
        int chunk = (n > (size_t)INT_MAX) ? INT_MAX : (int)n;
        if (RAND_bytes(p, chunk) != 1) return RAIL_ERR_CRYPTO;
        p += (size_t)chunk;
        n -= (size_t)chunk;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_sha256(const void *data, size_t len, uint8_t out[32])
{
    unsigned int md_len = 0u;
    EVP_MD_CTX  *ctx;

    if (!out || (!data && len > 0u)) return RAIL_ERR_INVALID;

    ctx = rail_core__tls_c.sha256_ctx;
    if (RAIL_UNLIKELY(!ctx)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
        ctx = EVP_MD_CTX_new();
        if (!ctx) return RAIL_ERR_NOMEM;
        rail_core__tls_c.sha256_ctx = ctx;
    }
    if (EVP_DigestInit_ex2(ctx, rail_core__prov.sha256, NULL) != 1) return RAIL_ERR_CRYPTO;
    if (len > 0u && EVP_DigestUpdate(ctx, data, len) != 1) return RAIL_ERR_CRYPTO;
    if (EVP_DigestFinal_ex(ctx, out, &md_len) != 1 || md_len != 32u) return RAIL_ERR_CRYPTO;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_hmac_sha256(const void *key, size_t key_len,
                                     const void *data, size_t data_len,
                                     uint8_t out[32])
{
    size_t       out_len = 0u;
    EVP_MAC_CTX *ctx;

    if (!out || (!key && key_len > 0u) || (!data && data_len > 0u)) return RAIL_ERR_INVALID;

    ctx = rail_core__tls_c.hmac_sha256_ctx;
    if (RAIL_UNLIKELY(!ctx)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
        ctx = rail_core__new_hmac_ctx("SHA256");
        if (!ctx) return RAIL_ERR_NOMEM;
        rail_core__tls_c.hmac_sha256_ctx = ctx;
    }
    if (EVP_MAC_init(ctx, (const unsigned char *)(key ? key : ""), key_len, NULL) != 1) {
        return RAIL_ERR_CRYPTO;
    }
    if (data_len > 0u && EVP_MAC_update(ctx, (const unsigned char *)data, data_len) != 1) {
        return RAIL_ERR_CRYPTO;
    }
    if (EVP_MAC_final(ctx, out, &out_len, 32u) != 1 || out_len != 32u) {
        return RAIL_ERR_CRYPTO;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                                     const uint8_t *ikm, size_t ikm_len,
                                     const uint8_t *info, size_t info_len,
                                     uint8_t *okm, size_t okm_len)
{
    EVP_KDF_CTX *kctx;
    OSSL_PARAM   params[5];
    size_t       pi = 0u;
    char         digest_name[] = "SHA256";

    if (!okm || okm_len == 0u || (!ikm && ikm_len > 0u)) return RAIL_ERR_INVALID;
    if ((!salt && salt_len > 0u) || (!info && info_len > 0u)) return RAIL_ERR_INVALID;

    kctx = rail_core__tls_c.hkdf_ctx;
    if (RAIL_UNLIKELY(!kctx)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
        kctx = EVP_KDF_CTX_new(rail_core__prov.hkdf);
        if (!kctx) return RAIL_ERR_NOMEM;
        rail_core__tls_c.hkdf_ctx = kctx;
    } else {
        EVP_KDF_CTX_reset(kctx);
    }

    params[pi++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0u);
    params[pi++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, rail_core__ossl_unconst(ikm ? ikm : (const uint8_t *)""), ikm_len);
    if (salt && salt_len > 0u) {
        params[pi++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, rail_core__ossl_unconst(salt), salt_len);
    }
    if (info && info_len > 0u) {
        params[pi++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, rail_core__ossl_unconst(info), info_len);
    }
    params[pi] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, okm, okm_len, params) != 1) {
        EVP_KDF_CTX_reset(kctx);
        return RAIL_ERR_CRYPTO;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pbkdf2_hmac_sha256(const char *password, size_t password_len,
                                            const uint8_t *salt, size_t salt_len,
                                            uint32_t iterations,
                                            uint8_t *out, size_t out_len)
{
    if (!password || !salt || !out || iterations == 0u || out_len == 0u) return RAIL_ERR_INVALID;
    if (password_len > (size_t)INT_MAX || salt_len > (size_t)INT_MAX ||
        iterations > (uint32_t)INT_MAX || out_len > (size_t)INT_MAX) {
        return RAIL_ERR_OVERFLOW;
    }
    if (RAIL_UNLIKELY(atomic_load_explicit(&rail_core__prov_state, memory_order_acquire) != 2)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
    }
    if (PKCS5_PBKDF2_HMAC(password, (int)password_len,
                          salt, (int)salt_len,
                          (int)iterations, rail_core__prov.sha256,
                          (int)out_len, out) != 1) {
        return RAIL_ERR_CRYPTO;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_aes256_gcm_encrypt(const uint8_t key[32],
                                            const uint8_t iv[12],
                                            const uint8_t *aad, size_t aad_len,
                                            const uint8_t *pt, size_t pt_len,
                                            uint8_t *ct_out,
                                            uint8_t tag_out[16])
{
    rail_err_t      err = RAIL_ERR_CRYPTO;
    EVP_CIPHER_CTX *ctx;
    int             len = 0;

    if (!key || !iv || !tag_out) return RAIL_ERR_INVALID;
    if ((!aad && aad_len > 0u) || (!pt && pt_len > 0u) || (!ct_out && pt_len > 0u)) {
        return RAIL_ERR_INVALID;
    }
    if (aad_len > (size_t)INT_MAX || pt_len > (size_t)INT_MAX) return RAIL_ERR_OVERFLOW;

    ctx = rail_core__tls_c.aes_enc_ctx;
    if (RAIL_UNLIKELY(!ctx)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return RAIL_ERR_NOMEM;
        if (!rail_core__bind_aes_ctx(ctx, true)) {
            EVP_CIPHER_CTX_free(ctx);
            return RAIL_ERR_CRYPTO;
        }
        rail_core__tls_c.aes_enc_ctx = ctx;
    }

    if (EVP_EncryptInit_ex2(ctx, NULL, key, iv, NULL) != 1) goto err_reset;
    if (aad_len > 0u) {
        if (EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto err_reset;
    }
    if (pt_len > 0u) {
        if (EVP_EncryptUpdate(ctx, ct_out, &len, pt, (int)pt_len) != 1) goto err_reset;
    }
    {
        uint8_t dummy_final[16];
        int     final_len = 0;
        if (EVP_EncryptFinal_ex(ctx, ct_out ? ct_out + len : dummy_final, &final_len) != 1) {
            goto err_reset;
        }
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) != 1) goto err_reset;

    return RAIL_OK;

err_reset:
    (void)EVP_CIPHER_CTX_reset(ctx);
    if (!rail_core__bind_aes_ctx(ctx, true)) {
        EVP_CIPHER_CTX_free(ctx);
        rail_core__tls_c.aes_enc_ctx = NULL;
    }
    return err;
}

RAIL_DEF rail_err_t rail_aes256_gcm_decrypt(const uint8_t key[32],
                                            const uint8_t iv[12],
                                            const uint8_t *aad, size_t aad_len,
                                            const uint8_t *ct, size_t ct_len,
                                            const uint8_t tag[16],
                                            uint8_t *pt_out)
{
    rail_err_t      err = RAIL_ERR_CRYPTO;
    EVP_CIPHER_CTX *ctx;
    uint8_t         tag_copy[16];
    int             len = 0;
    int             final_len = 0;

    if (!key || !iv || !tag) return RAIL_ERR_INVALID;
    if ((!aad && aad_len > 0u) || (!ct && ct_len > 0u) || (!pt_out && ct_len > 0u)) {
        return RAIL_ERR_INVALID;
    }
    if (aad_len > (size_t)INT_MAX || ct_len > (size_t)INT_MAX) return RAIL_ERR_OVERFLOW;

    ctx = rail_core__tls_c.aes_dec_ctx;
    if (RAIL_UNLIKELY(!ctx)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return RAIL_ERR_NOMEM;
        if (!rail_core__bind_aes_ctx(ctx, false)) {
            EVP_CIPHER_CTX_free(ctx);
            return RAIL_ERR_CRYPTO;
        }
        rail_core__tls_c.aes_dec_ctx = ctx;
    }

    memcpy(tag_copy, tag, 16u);

    if (EVP_DecryptInit_ex2(ctx, NULL, key, iv, NULL) != 1) goto err_cleanup;
    if (aad_len > 0u) {
        if (EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto err_cleanup;
    }
    if (ct_len > 0u) {
        if (EVP_DecryptUpdate(ctx, pt_out, &len, ct, (int)ct_len) != 1) goto err_cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_copy) != 1) goto err_cleanup;
    {
        uint8_t dummy_final[16];
        if (EVP_DecryptFinal_ex(ctx, pt_out ? pt_out + len : dummy_final, &final_len) != 1) {
            goto err_cleanup;
        }
    }

    rail_secure_zero(tag_copy, sizeof(tag_copy));
    return RAIL_OK;

err_cleanup:
    rail_secure_zero(tag_copy, sizeof(tag_copy));
    if (pt_out && ct_len > 0u) {
        rail_secure_zero(pt_out, ct_len);
    }
    (void)EVP_CIPHER_CTX_reset(ctx);
    if (!rail_core__bind_aes_ctx(ctx, false)) {
        EVP_CIPHER_CTX_free(ctx);
        rail_core__tls_c.aes_dec_ctx = NULL;
    }
    return err;
}

/* ---- RFC 6238 TOTP (6-Digit HMAC-SHA1) ---- */

RAIL_DEF uint32_t rail_totp_compute(const uint8_t *secret, size_t secret_len, uint64_t time_step)
{
    uint8_t      msg[8];
    uint8_t      digest[20];
    size_t       dlen = 0u;
    EVP_MAC_CTX *ctx;
    uint32_t     off, bin;

    if (!secret || secret_len == 0u || secret_len > (size_t)INT_MAX) return UINT32_MAX;

    ctx = rail_core__tls_c.hmac_sha1_ctx;
    if (RAIL_UNLIKELY(!ctx)) {
        if (!rail_core__prov_init()) return UINT32_MAX;
        ctx = rail_core__new_hmac_ctx("SHA1");
        if (!ctx) return UINT32_MAX;
        rail_core__tls_c.hmac_sha1_ctx = ctx;
    }

    rail_put_be64(msg, time_step);
    if (EVP_MAC_init(ctx, secret, secret_len, NULL) != 1 ||
        EVP_MAC_update(ctx, msg, sizeof(msg)) != 1 ||
        EVP_MAC_final(ctx, digest, &dlen, sizeof(digest)) != 1 || dlen != 20u) {
        rail_secure_zero(digest, sizeof(digest));
        return UINT32_MAX;
    }
    off = (uint32_t)(digest[19] & 0x0Fu);
    bin = (((uint32_t)digest[off]     & 0x7Fu) << 24u) |
          (((uint32_t)digest[off + 1] & 0xFFu) << 16u) |
          (((uint32_t)digest[off + 2] & 0xFFu) <<  8u) |
          (((uint32_t)digest[off + 3] & 0xFFu));
    rail_secure_zero(digest, sizeof(digest));
    return bin % 1000000u;
}

RAIL_DEF bool rail_totp_verify(const uint8_t *secret, size_t secret_len,
                               uint64_t unix_sec, uint32_t code,
                               uint32_t window_steps, uint64_t *matched_step_out)
{
    uint64_t base_step = unix_sec / 30u;
    uint64_t min_step  = (base_step > (uint64_t)window_steps) ? (base_step - (uint64_t)window_steps) : 0u;
    uint64_t max_step  = base_step + (uint64_t)window_steps;
    uint64_t s;
    uint8_t  want_be[4];
    bool     matched = false;
    uint64_t found_step = 0u;

    if (!secret || secret_len == 0u || code >= 1000000u || window_steps > 10u) return false;
    rail_put_be32(want_be, code);

    /* Evaluate full window without early exit to avoid leaking step offset */
    for (s = min_step; s <= max_step; s++) {
        uint32_t cand = rail_totp_compute(secret, secret_len, s);
        uint8_t  cand_be[4];
        rail_put_be32(cand_be, cand);
        if (cand < 1000000u && rail_ct_equal(cand_be, want_be, 4u)) {
            if (!matched) {
                matched    = true;
                found_step = s;
            }
        }
    }
    if (matched && matched_step_out) *matched_step_out = found_step;
    return matched;
}

/* ---- Hex, Base64URL & Luhn ---- */

RAIL_DEF size_t rail_hex_encode(const uint8_t *src, size_t src_len, char *dst, size_t dst_cap)
{
    static const char hex[] = "0123456789abcdef";
    size_t need, i;
    if (!dst || (!src && src_len > 0u)) return 0u;
    if (!rail_mul_size(src_len, 2u, &need) || !rail_add_size(need, 1u, &need) || dst_cap < need) {
        return 0u;
    }
    for (i = 0u; i < src_len; i++) {
        dst[i * 2u]      = hex[(src[i] >> 4u) & 0x0Fu];
        dst[i * 2u + 1u] = hex[src[i] & 0x0Fu];
    }
    dst[src_len * 2u] = '\0';
    return src_len * 2u;
}

static int rail_core__hex_val(char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

RAIL_DEF rail_err_t rail_hex_decode(const char *hex, size_t hex_len,
                                    uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    size_t n, i;
    if (!hex || !dst || (hex_len & 1u) != 0u) return RAIL_ERR_INVALID;
    n = hex_len / 2u;
    if (n > dst_cap) return RAIL_ERR_NOMEM;
    for (i = 0u; i < n; i++) {
        int hi = rail_core__hex_val(hex[i * 2u]);
        int lo = rail_core__hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return RAIL_ERR_INVALID;
        dst[i] = (uint8_t)((hi << 4) | lo);
    }
    if (out_len) *out_len = n;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_b64url_encode(const uint8_t *src, size_t src_len,
                                       char *dst, size_t dst_cap, size_t *out_len)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t full_groups = src_len / 3u;
    size_t rem         = src_len % 3u;
    size_t enc_len, need, i, o = 0u;

    if (!dst || (!src && src_len > 0u)) return RAIL_ERR_INVALID;
    if (!rail_mul_size(full_groups, 4u, &enc_len)) return RAIL_ERR_OVERFLOW;
    if (rem == 1u) { if (!rail_add_size(enc_len, 2u, &enc_len)) return RAIL_ERR_OVERFLOW; }
    if (rem == 2u) { if (!rail_add_size(enc_len, 3u, &enc_len)) return RAIL_ERR_OVERFLOW; }
    if (!rail_add_size(enc_len, 1u, &need) || dst_cap < need) return RAIL_ERR_NOMEM;

    for (i = 0u; i < full_groups * 3u; i += 3u) {
        uint32_t v = ((uint32_t)src[i] << 16u) | ((uint32_t)src[i + 1u] << 8u) | (uint32_t)src[i + 2u];
        dst[o++] = tbl[(v >> 18u) & 63u];
        dst[o++] = tbl[(v >> 12u) & 63u];
        dst[o++] = tbl[(v >>  6u) & 63u];
        dst[o++] = tbl[v & 63u];
    }
    if (rem == 1u) {
        uint32_t v = (uint32_t)src[i] << 16u;
        dst[o++] = tbl[(v >> 18u) & 63u];
        dst[o++] = tbl[(v >> 12u) & 63u];
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)src[i] << 16u) | ((uint32_t)src[i + 1u] << 8u);
        dst[o++] = tbl[(v >> 18u) & 63u];
        dst[o++] = tbl[(v >> 12u) & 63u];
        dst[o++] = tbl[(v >>  6u) & 63u];
    }
    dst[o] = '\0';
    if (out_len) *out_len = o;
    return RAIL_OK;
}

static int rail_core__b64url_val(char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

RAIL_DEF rail_err_t rail_b64url_decode(const char *src, size_t src_len,
                                       uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    size_t   i = 0u, o = 0u;
    uint32_t acc = 0u;
    unsigned bits = 0u;

    if (!src || !dst) return RAIL_ERR_INVALID;
    while (src_len > 0u && src[src_len - 1u] == '=') src_len--;
    if ((src_len % 4u) == 1u) return RAIL_ERR_INVALID;

    for (i = 0u; i < src_len; i++) {
        int v = rail_core__b64url_val(src[i]);
        if (v < 0) return RAIL_ERR_INVALID;
        acc   = (acc << 6u) | (uint32_t)v;
        bits += 6u;
        if (bits >= 8u) {
            bits -= 8u;
            if (o >= dst_cap) return RAIL_ERR_NOMEM;
            dst[o++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    if (bits > 0u && (acc & ((1u << bits) - 1u)) != 0u) return RAIL_ERR_INVALID;
    if (out_len) *out_len = o;
    return RAIL_OK;
}

RAIL_DEF bool rail_luhn_check(const char *digits, size_t len)
{
    uint32_t sum = 0u;
    bool     dbl = false;
    size_t   i;
    if (!digits || len < 12u || len > 19u) return false;
    for (i = len; i > 0u; i--) {
        char c = digits[i - 1u];
        uint32_t d;
        if (c < '0' || c > '9') return false;
        d = (uint32_t)(c - '0');
        if (dbl) {
            d *= 2u;
            if (d > 9u) d -= 9u;
        }
        sum += d;
        dbl = !dbl;
    }
    return (sum % 10u) == 0u;
}

/* ---- Bounded JSON / HTML / CSV Safety & Non-Recursive JSON Extractors ---- */

static size_t rail_core__scan_json_clean(const char * RAIL_RESTRICT s, size_t len)
{
    size_t i = 0u;
    /* Branchless 16-byte chunk scan: auto-vectorizes to AVX2/NEON/RVV */
    while (i + 16u <= len) {
        const uint8_t *blk = (const uint8_t *)(s + i);
        uint8_t        bad = 0u;
        for (size_t k = 0u; k < 16u; ++k) {
            uint8_t c = blk[k];
            bad |= (uint8_t)((c < 0x20u) | (c == '"') | (c == '\\') | (c == '<') | (c == '>'));
        }
        if (bad != 0u) break;
        i += 16u;
    }
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == '"' || c == '\\' || c == '<' || c == '>') break;
        ++i;
    }
    return i;
}

static size_t rail_core__scan_html_clean(const char * RAIL_RESTRICT s, size_t len)
{
    size_t i = 0u;
    while (i + 16u <= len) {
        const uint8_t *blk = (const uint8_t *)(s + i);
        uint8_t        bad = 0u;
        for (size_t k = 0u; k < 16u; ++k) {
            uint8_t c = blk[k];
            bad |= (uint8_t)((c == '&') | (c == '<') | (c == '>') | (c == '"') | (c == '\''));
        }
        if (bad != 0u) break;
        i += 16u;
    }
    while (i < len) {
        char c = s[i];
        if (c == '&' || c == '<' || c == '>' || c == '"' || c == '\'') break;
        ++i;
    }
    return i;
}

RAIL_DEF rail_err_t rail_json_escape(rail_buf_t *b, const char *s, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    size_t i = 0u;
    if (!b || (!s && len > 0u)) return RAIL_ERR_INVALID;
    while (i < len) {
        size_t clean = rail_core__scan_json_clean(s + i, len - i);
        if (clean > 0u) {
            rail_err_t err = rail_buf_put_bytes(b, s + i, clean);
            if (err != RAIL_OK) return err;
            i += clean;
            if (i >= len) break;
        }
        {
            unsigned char c   = (unsigned char)s[i++];
            rail_err_t    err = RAIL_OK;
            switch (c) {
                case '"':  err = rail_buf_put_bytes(b, "\\\"", 2u); break;
                case '\\': err = rail_buf_put_bytes(b, "\\\\", 2u); break;
                case '\b': err = rail_buf_put_bytes(b, "\\b",  2u); break;
                case '\f': err = rail_buf_put_bytes(b, "\\f",  2u); break;
                case '\n': err = rail_buf_put_bytes(b, "\\n",  2u); break;
                case '\r': err = rail_buf_put_bytes(b, "\\r",  2u); break;
                case '\t': err = rail_buf_put_bytes(b, "\\t",  2u); break;
                case '<':  err = rail_buf_put_bytes(b, "\\u003c", 6u); break;
                case '>':  err = rail_buf_put_bytes(b, "\\u003e", 6u); break;
                default:
                    if (c < 0x20u) {
                        char u[6] = { '\\', 'u', '0', '0', hex[(c >> 4u) & 0x0Fu], hex[c & 0x0Fu] };
                        err = rail_buf_put_bytes(b, u, 6u);
                    } else {
                        err = rail_buf_put_char(b, (char)c);
                    }
                    break;
            }
            if (err != RAIL_OK) return err;
        }
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_html_escape(rail_buf_t *b, const char *s, size_t len)
{
    size_t i = 0u;
    if (!b || (!s && len > 0u)) return RAIL_ERR_INVALID;
    while (i < len) {
        size_t clean = rail_core__scan_html_clean(s + i, len - i);
        if (clean > 0u) {
            rail_err_t err = rail_buf_put_bytes(b, s + i, clean);
            if (err != RAIL_OK) return err;
            i += clean;
            if (i >= len) break;
        }
        {
            char       c = s[i++];
            rail_err_t err;
            switch (c) {
                case '&':  err = rail_buf_put_bytes(b, "&amp;",  5u); break;
                case '<':  err = rail_buf_put_bytes(b, "&lt;",   4u); break;
                case '>':  err = rail_buf_put_bytes(b, "&gt;",   4u); break;
                case '"':  err = rail_buf_put_bytes(b, "&quot;", 6u); break;
                case '\'': err = rail_buf_put_bytes(b, "&#39;",  5u); break;
                default:   err = rail_buf_put_char(b, c); break;
            }
            if (err != RAIL_OK) return err;
        }
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_csv_escape(rail_buf_t *b, const char *s, size_t len)
{
    size_t     i;
    rail_err_t err;
    if (!b || (!s && len > 0u)) return RAIL_ERR_INVALID;
    err = rail_buf_put_char(b, '"');
    if (err != RAIL_OK) return err;
    if (len > 0u) {
        char f = s[0];
        if (f == '=' || f == '+' || f == '-' || f == '@' ||
            f == '\t' || f == '\r' || f == '\n') {
            err = rail_buf_put_char(b, '\''); /* Neutralize spreadsheet formula injection */
            if (err != RAIL_OK) return err;
        }
    }
    for (i = 0u; i < len; i++) {
        if (s[i] == '"') {
            err = rail_buf_put_bytes(b, "\"\"", 2u);
        } else {
            err = rail_buf_put_char(b, s[i]);
        }
        if (err != RAIL_OK) return err;
    }
    return rail_buf_put_char(b, '"');
}

/* Non-recursive bounded JSON value locator: locates value token following "key": */
static bool rail_core__json_is_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool rail_core__json_skip_str(const char *s, size_t len, size_t *pos)
{
    size_t i = *pos;
    if (i >= len || s[i] != '"') return false;
    i++;
    while (i < len) {
        if (s[i] == '\\') {
            if (i + 1u >= len) return false;
            i += 2u;
        } else if (s[i] == '"') {
            *pos = i + 1u;
            return true;
        } else {
            i++;
        }
    }
    return false;
}

RAIL_DEF bool rail_json_find_val(const char *json, size_t json_len, const char *key,
                                 size_t *val_pos_out)
{
    size_t   klen;
    size_t   i = 0u;
    unsigned depth = 0u;
    bool     expect_key = false;
    bool     in_obj[32];

    if (!json || !key || !val_pos_out) return false;
    klen = strlen(key);
    memset(in_obj, 0, sizeof(in_obj));

    while (i < json_len) {
        char c = json[i];
        if (rail_core__json_is_ws(c)) { i++; continue; }

        if (c == '{') {
            if (depth >= 32u) return false;
            in_obj[depth++] = true;
            expect_key = true;
            i++;
        } else if (c == '[') {
            if (depth >= 32u) return false;
            in_obj[depth++] = false;
            expect_key = false;
            i++;
        } else if (c == '}' || c == ']') {
            if (depth == 0u) return false;
            depth--;
            expect_key = false;
            i++;
        } else if (c == ',') {
            expect_key = (depth > 0u) ? in_obj[depth - 1u] : false;
            i++;
        } else if (c == ':') {
            expect_key = false;
            i++;
        } else if (c == '"') {
            size_t start = i;
            if (!rail_core__json_skip_str(json, json_len, &i)) return false;
            if (expect_key) {
                size_t raw_len = (i - start) - 2u;
                size_t after = i;
                while (after < json_len && rail_core__json_is_ws(json[after])) after++;
                if (after < json_len && json[after] == ':') {
                    after++;
                    while (after < json_len && rail_core__json_is_ws(json[after])) after++;
                    if (depth == 1u && in_obj[0] &&
                        raw_len == klen &&
                        (klen == 0u || memcmp(json + start + 1u, key, klen) == 0) &&
                        after < json_len) {
                        *val_pos_out = after;
                        return true;
                    }
                    i = after;
                    expect_key = false;
                    continue;
                }
            }
            expect_key = false;
        } else {
            expect_key = false;
            i++;
        }
    }
    return false;
}

RAIL_DEF bool rail_json_find_str(const char *json, size_t json_len, const char *key,
                                 char *out, size_t out_cap, size_t *out_len)
{
    size_t pos = 0u, o = 0u;
    if (!out || out_cap == 0u) return false;
    if (!rail_json_find_val(json, json_len, key, &pos)) return false;
    if (pos >= json_len || json[pos] != '"') return false;
    pos++;
    while (pos < json_len) {
        char c = json[pos++];
        if (c == '"') {
            out[o] = '\0';
            if (out_len) *out_len = o;
            return true;
        }
        /* Reject raw NUL (0x00) and all unescaped RFC 8259 control bytes (< 0x20) */
        if ((unsigned char)c < 0x20u) return false;
        if (c == '\\') {
            char esc;
            if (pos >= json_len) return false;
            esc = json[pos++];
            switch (esc) {
                case '"':  c = '"';  break;
                case '\\': c = '\\'; break;
                case '/':  c = '/';  break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                case 'u': {
                    int h0, h1, h2, h3;
                    if (pos + 4u > json_len) return false;
                    h0 = rail_core__hex_val(json[pos]);
                    h1 = rail_core__hex_val(json[pos + 1u]);
                    h2 = rail_core__hex_val(json[pos + 2u]);
                    h3 = rail_core__hex_val(json[pos + 3u]);
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
                    if (h0 == 0 && h1 == 0 && h2 == 0 && h3 == 0) return false; /* Reject \u0000 NUL smuggling */
                    pos += 4u;
                    c = (h0 == 0 && h1 == 0) ? (char)((h2 << 4) | h3) : '?';
                    break;
                }
                default: return false;
            }
        }
        if (o + 1u >= out_cap) return false;
        out[o++] = c;
    }
    return false;
}

RAIL_DEF bool rail_json_find_i64(const char *json, size_t json_len, const char *key, int64_t *out)
{
    size_t   pos = 0u;
    bool     neg = false;
    uint64_t acc = 0u;
    uint64_t limit;
    size_t   digits = 0u;

    if (!out) return false;
    if (!rail_json_find_val(json, json_len, key, &pos)) return false;
    if (pos >= json_len) return false;
    if (json[pos] == '-') { neg = true; pos++; }
    limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;

    while (pos < json_len && json[pos] >= '0' && json[pos] <= '9') {
        uint64_t d = (uint64_t)(json[pos] - '0');
        if (acc > (limit - d) / 10u) return false;
        acc = acc * 10u + d;
        digits++;
        pos++;
    }
    if (digits == 0u) return false;
    if (pos < json_len && (json[pos] == '.' || json[pos] == 'e' || json[pos] == 'E')) return false;
    if (pos < json_len && !rail_core__json_is_ws(json[pos]) &&
        json[pos] != ',' && json[pos] != '}' && json[pos] != ']') {
        return false;
    }
    if (!neg) {
        *out = (int64_t)acc;
    } else if (acc == (uint64_t)INT64_MAX + 1u) {
        *out = INT64_MIN;
    } else {
        *out = -(int64_t)acc;
    }
    return true;
}

RAIL_DEF bool rail_json_find_bool(const char *json, size_t json_len, const char *key, bool *out)
{
    size_t pos = 0u;
    if (!out) return false;
    if (!rail_json_find_val(json, json_len, key, &pos)) return false;
    if (pos + 4u <= json_len && memcmp(json + pos, "true", 4u) == 0) {
        size_t e = pos + 4u;
        if (e == json_len || rail_core__json_is_ws(json[e]) || json[e] == ',' || json[e] == '}' || json[e] == ']') {
            *out = true;
            return true;
        }
    }
    if (pos + 5u <= json_len && memcmp(json + pos, "false", 5u) == 0) {
        size_t e = pos + 5u;
        if (e == json_len || rail_core__json_is_ws(json[e]) || json[e] == ',' || json[e] == '}' || json[e] == ']') {
            *out = false;
            return true;
        }
    }
    return false;
}

/* ---- Cross-Platform Threading, Sync & Memory Locking PAL ---- */

#if defined(_WIN32)

RAIL_STATIC_ASSERT(sizeof(SRWLOCK) <= sizeof(rail_mutex_t), "rail_mutex_t too small for SRWLOCK");
RAIL_STATIC_ASSERT(sizeof(SRWLOCK) <= sizeof(rail_rwlock_t), "rail_rwlock_t too small for SRWLOCK");
RAIL_STATIC_ASSERT(sizeof(HANDLE) <= sizeof(uintptr_t), "rail_thread_t handle too small");

RAIL_DEF rail_err_t rail_mutex_init(rail_mutex_t *m)
{
    if (!m) return RAIL_ERR_INVALID;
    memset(m, 0, sizeof(*m));
    InitializeSRWLock((SRWLOCK *)(void *)m->opaque);
    return RAIL_OK;
}
RAIL_DEF void rail_mutex_destroy(rail_mutex_t *m) { (void)m; }
RAIL_DEF void rail_mutex_lock(rail_mutex_t *m)    { AcquireSRWLockExclusive((SRWLOCK *)(void *)m->opaque); }
RAIL_DEF void rail_mutex_unlock(rail_mutex_t *m)  { ReleaseSRWLockExclusive((SRWLOCK *)(void *)m->opaque); }

RAIL_DEF rail_err_t rail_rwlock_init(rail_rwlock_t *rw)
{
    if (!rw) return RAIL_ERR_INVALID;
    memset(rw, 0, sizeof(*rw));
    InitializeSRWLock((SRWLOCK *)(void *)rw->opaque);
    return RAIL_OK;
}
RAIL_DEF void rail_rwlock_destroy(rail_rwlock_t *rw)  { (void)rw; }
RAIL_DEF void rail_rwlock_rdlock(rail_rwlock_t *rw)   { AcquireSRWLockShared((SRWLOCK *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_rdunlock(rail_rwlock_t *rw) { ReleaseSRWLockShared((SRWLOCK *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_wrlock(rail_rwlock_t *rw)   { AcquireSRWLockExclusive((SRWLOCK *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_wrunlock(rail_rwlock_t *rw) { ReleaseSRWLockExclusive((SRWLOCK *)(void *)rw->opaque); }

typedef struct rail_core__thr_start {
    rail_thread_fn fn;
    void          *arg;
    _Atomic(int)   copied;
} rail_core__thr_start_t;

static unsigned __stdcall rail_core__win_trampoline(void *p)
{
    rail_core__thr_start_t *st = (rail_core__thr_start_t *)p;
    rail_thread_fn fn  = st->fn;
    void          *arg = st->arg;
    atomic_store_explicit(&st->copied, 1, memory_order_release);
    (void)fn(arg);
    rail_core_thread_cleanup();
    return 0u;
}

RAIL_DEF rail_err_t rail_thread_create(rail_thread_t *t, rail_thread_fn fn, void *arg)
{
    rail_core__thr_start_t st;
    uintptr_t              h;
    uint32_t               spins = 0u;
    if (!t || !fn) return RAIL_ERR_INVALID;
    st.fn  = fn;
    st.arg = arg;
    atomic_init(&st.copied, 0);
    h = _beginthreadex(NULL, 0u, rail_core__win_trampoline, &st, 0u, NULL);
    if (h == 0u) return RAIL_ERR_IO;
    while (atomic_load_explicit(&st.copied, memory_order_acquire) == 0) {
        rail_core__spin_yield(&spins);
    }
    t->handle = h;
    t->active = 1u;
    t->pad    = 0u;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_thread_join(rail_thread_t *t)
{
    DWORD rc;
    if (!t || !t->active) return RAIL_ERR_INVALID;
    rc = WaitForSingleObject((HANDLE)t->handle, INFINITE);
    CloseHandle((HANDLE)t->handle);
    t->handle = 0u;
    t->active = 0u;
    return (rc == WAIT_OBJECT_0) ? RAIL_OK : RAIL_ERR_IO;
}

RAIL_DEF void rail_sleep_ms(uint32_t ms) { Sleep((DWORD)ms); }
RAIL_DEF bool rail_mlock_mem(void *ptr, size_t len)   { return ptr && len > 0u && VirtualLock(ptr, len) != 0; }
RAIL_DEF bool rail_munlock_mem(void *ptr, size_t len) { return ptr && len > 0u && VirtualUnlock(ptr, len) != 0; }

#else /* POSIX */

RAIL_STATIC_ASSERT(sizeof(pthread_mutex_t) <= sizeof(rail_mutex_t), "rail_mutex_t too small");
RAIL_STATIC_ASSERT(sizeof(pthread_rwlock_t) <= sizeof(rail_rwlock_t), "rail_rwlock_t too small");
RAIL_STATIC_ASSERT(sizeof(pthread_t) <= sizeof(uintptr_t), "rail_thread_t too small");

RAIL_DEF rail_err_t rail_mutex_init(rail_mutex_t *m)
{
    if (!m) return RAIL_ERR_INVALID;
    return (pthread_mutex_init((pthread_mutex_t *)(void *)m->opaque, NULL) == 0) ? RAIL_OK : RAIL_ERR_IO;
}
RAIL_DEF void rail_mutex_destroy(rail_mutex_t *m) { if (m) pthread_mutex_destroy((pthread_mutex_t *)(void *)m->opaque); }
RAIL_DEF void rail_mutex_lock(rail_mutex_t *m)    { pthread_mutex_lock((pthread_mutex_t *)(void *)m->opaque); }
RAIL_DEF void rail_mutex_unlock(rail_mutex_t *m)  { pthread_mutex_unlock((pthread_mutex_t *)(void *)m->opaque); }

RAIL_DEF rail_err_t rail_rwlock_init(rail_rwlock_t *rw)
{
    if (!rw) return RAIL_ERR_INVALID;
    return (pthread_rwlock_init((pthread_rwlock_t *)(void *)rw->opaque, NULL) == 0) ? RAIL_OK : RAIL_ERR_IO;
}
RAIL_DEF void rail_rwlock_destroy(rail_rwlock_t *rw)  { if (rw) pthread_rwlock_destroy((pthread_rwlock_t *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_rdlock(rail_rwlock_t *rw)   { pthread_rwlock_rdlock((pthread_rwlock_t *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_rdunlock(rail_rwlock_t *rw) { pthread_rwlock_unlock((pthread_rwlock_t *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_wrlock(rail_rwlock_t *rw)   { pthread_rwlock_wrlock((pthread_rwlock_t *)(void *)rw->opaque); }
RAIL_DEF void rail_rwlock_wrunlock(rail_rwlock_t *rw) { pthread_rwlock_unlock((pthread_rwlock_t *)(void *)rw->opaque); }

typedef struct rail_core__thr_start {
    rail_thread_fn fn;
    void          *arg;
    _Atomic(int)   copied;
} rail_core__thr_start_t;

static void *rail_core__posix_trampoline(void *p)
{
    rail_core__thr_start_t *st = (rail_core__thr_start_t *)p;
    rail_thread_fn fn  = st->fn;
    void          *arg = st->arg;
    void          *rv;
    atomic_store_explicit(&st->copied, 1, memory_order_release);
    rv = fn(arg);
    rail_core_thread_cleanup();
    return rv;
}

RAIL_DEF rail_err_t rail_thread_create(rail_thread_t *t, rail_thread_fn fn, void *arg)
{
    rail_core__thr_start_t st;
    pthread_t              pt;
    uint32_t               spins = 0u;
    if (!t || !fn) return RAIL_ERR_INVALID;
    st.fn  = fn;
    st.arg = arg;
    atomic_init(&st.copied, 0);
    if (pthread_create(&pt, NULL, rail_core__posix_trampoline, &st) != 0) return RAIL_ERR_IO;
    while (atomic_load_explicit(&st.copied, memory_order_acquire) == 0) {
        rail_core__spin_yield(&spins);
    }
    t->handle = 0u;
    memcpy(&t->handle, &pt, sizeof(pt));
    t->active = 1u;
    t->pad    = 0u;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_thread_join(rail_thread_t *t)
{
    pthread_t pt;
    int       rc;
    if (!t || !t->active) return RAIL_ERR_INVALID;
    memcpy(&pt, &t->handle, sizeof(pt));
    rc = pthread_join(pt, NULL);
    t->handle = 0u;
    t->active = 0u;
    return (rc == 0) ? RAIL_OK : RAIL_ERR_IO;
}

RAIL_DEF void rail_sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec  = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&ts, NULL);
}

RAIL_DEF bool rail_mlock_mem(void *ptr, size_t len)   { return ptr && len > 0u && mlock(ptr, len) == 0; }
RAIL_DEF bool rail_munlock_mem(void *ptr, size_t len) { return ptr && len > 0u && munlock(ptr, len) == 0; }

#endif

/* ---- Hardware Cycle & Monotonic Nanosecond Calibration ---- */

typedef struct rail_core__clock_cal {
    uint64_t cycles_per_sec;
    uint32_t mult;
    uint32_t shift;
    uint32_t ghz_x1000;
    int      ready;
} rail_core__clock_cal_t;

static rail_core__clock_cal_t rail_core__cal = {
    UINT64_C(1000000000), 1u, 0u, 1000u, 0
};
static _Atomic(int) rail_core__cal_once = 0;

RAIL_DEF uint64_t rail_ns_now(void)
{
#if defined(_WIN32)
    static _Atomic(uint64_t) qpc_freq = 0u;
    LARGE_INTEGER cnt;
    uint64_t      freq = atomic_load_explicit(&qpc_freq, memory_order_relaxed);
    uint64_t      c, q, r;
    if (RAIL_UNLIKELY(freq == 0u)) {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        freq = (f.QuadPart > 0) ? (uint64_t)f.QuadPart : UINT64_C(10000000);
        atomic_store_explicit(&qpc_freq, freq, memory_order_relaxed);
    }
    QueryPerformanceCounter(&cnt);
    c = (uint64_t)cnt.QuadPart;
    q = c / freq;
    r = c % freq;
    return q * UINT64_C(1000000000) + (r * UINT64_C(1000000000)) / freq;
#else
    struct timespec ts;
  #if defined(CLOCK_MONOTONIC_RAW)
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) == 0) {
        return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    }
  #endif
  #if defined(CLOCK_MONOTONIC)
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    }
  #endif
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
#endif
}

RAIL_DEF uint64_t rail_unix_ms_now(void)
{
#if defined(_WIN32)
    FILETIME ft;
    uint64_t t100ns;
    GetSystemTimePreciseAsFileTime(&ft);
    t100ns = ((uint64_t)ft.dwHighDateTime << 32u) | (uint64_t)ft.dwLowDateTime;
    /* Windows epoch (1601-01-01) -> Unix epoch (1970-01-01): 11644473600 seconds */
    if (t100ns < UINT64_C(116444736000000000)) return 0u;
    return (t100ns - UINT64_C(116444736000000000)) / UINT64_C(10000);
#else
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * UINT64_C(1000) + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

RAIL_DEF void rail_clock_calibrate(void)
{
    int expected = 0;
    if (!atomic_compare_exchange_strong(&rail_core__cal_once, &expected, 1)) {
        while (atomic_load_explicit(&rail_core__cal_once, memory_order_acquire) != 2) {
            rail_sleep_ms(1u);
        }
        return;
    }

#if defined(__aarch64__) || defined(_M_ARM64)
    {
        uint64_t freq = 0u;
        __asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(freq));
        if (freq == 0u) freq = UINT64_C(24000000);
        rail_core__cal.cycles_per_sec = freq;
    }
#elif defined(__x86_64__) || defined(_M_X64)
    {
        uint64_t samples[3];
        unsigned k;
        for (k = 0u; k < 3u; k++) {
            uint64_t ns0 = rail_ns_now();
            uint64_t c0  = rail_cycles_start();
            uint64_t ns1, c1, dns, dc;
            rail_sleep_ms(5u);
            c1  = rail_cycles_now();
            ns1 = rail_ns_now();
            dns = (ns1 > ns0) ? (ns1 - ns0) : 1u;
            dc  = (c1 > c0)   ? (c1 - c0)   : 1u;
            /* cycles_per_sec = dc * 1e9 / dns using safe muldiv */
            {
                int64_t est = 0;
                if (rail_muldiv_i64((int64_t)dc, INT64_C(1000000000), (int64_t)dns, &est) && est > 0) {
                    samples[k] = (uint64_t)est;
                } else {
                    samples[k] = UINT64_C(2500000000);
                }
            }
        }
        /* Median of 3 samples */
        if (samples[0] > samples[1]) { uint64_t t = samples[0]; samples[0] = samples[1]; samples[1] = t; }
        if (samples[1] > samples[2]) { uint64_t t = samples[1]; samples[1] = samples[2]; samples[2] = t; }
        if (samples[0] > samples[1]) { uint64_t t = samples[0]; samples[0] = samples[1]; samples[1] = t; }
        rail_core__cal.cycles_per_sec = (samples[1] > 0u) ? samples[1] : UINT64_C(2500000000);
    }
#else
    rail_core__cal.cycles_per_sec = UINT64_C(1000000000);
#endif

    /* Compute Linux clocksource-style (mult, shift) so mult < 2^32 and (cyc * mult) >> shift == ns */
    {
        uint64_t cps   = rail_core__cal.cycles_per_sec;
        uint32_t shift = 32u;
        uint64_t mult  = 1u;
        for (shift = 32u; shift > 0u; shift--) {
            int64_t m = 0;
            if (rail_muldiv_i64(INT64_C(1000000000), (int64_t)(UINT64_C(1) << shift), (int64_t)cps, &m) &&
                m > 0 && (uint64_t)m <= UINT32_MAX) {
                mult = (uint64_t)m;
                break;
            }
        }
        if (shift == 0u) {
            uint64_t m = UINT64_C(1000000000) / (cps ? cps : 1u);
            mult = (m > UINT32_MAX) ? UINT32_MAX : (m ? m : 1u);
        }
        rail_core__cal.mult      = (uint32_t)mult;
        rail_core__cal.shift     = shift;
        rail_core__cal.ghz_x1000 = (uint32_t)(cps / UINT64_C(1000000));
        rail_core__cal.ready     = 1;
    }

    atomic_store_explicit(&rail_core__cal_once, 2, memory_order_release);
}

RAIL_DEF uint64_t rail_cycles_to_ns(uint64_t cycles)
{
    uint64_t hi, lo, m;
    uint32_t sh;
    if (RAIL_UNLIKELY(atomic_load_explicit(&rail_core__cal_once, memory_order_acquire) != 2)) {
        rail_clock_calibrate();
    }
    hi = cycles >> 32u;
    lo = cycles & 0xFFFFFFFFu;
    m  = (uint64_t)rail_core__cal.mult;
    sh = rail_core__cal.shift;
    return ((hi * m) << (32u - sh)) + ((lo * m) >> sh);
}

RAIL_DEF uint32_t rail_tsc_ghz_x1000(void)
{
    if (RAIL_UNLIKELY(atomic_load_explicit(&rail_core__cal_once, memory_order_acquire) != 2)) {
        rail_clock_calibrate();
    }
    return rail_core__cal.ghz_x1000;
}

/* ---- 160-Bucket HDR Histogram & Per-Thread Sharded Telemetry ---- */

RAIL_DEF void rail_hdr_init(rail_hdr_hist_t *h)
{
    if (!h) return;
    memset(h, 0, sizeof(*h));
    h->min_cycles = UINT64_MAX;
}

RAIL_DEF void rail_hdr_record(rail_hdr_hist_t *h, uint64_t dt_cycles)
{
    uint32_t b;
    if (!h) return;
    b = rail_hdr_bucket_for(dt_cycles);
    h->buckets[b]++;
    h->count++;
    h->sum_cycles += dt_cycles;
    if (dt_cycles < h->min_cycles) h->min_cycles = dt_cycles;
    if (dt_cycles > h->max_cycles) h->max_cycles = dt_cycles;
}

RAIL_DEF void rail_hdr_merge(rail_hdr_hist_t * RAIL_RESTRICT dst,
                             const rail_hdr_hist_t * RAIL_RESTRICT src)
{
    if (!dst || !src || src->count == 0u) return;
    rail_vec_add_u64(dst->buckets, src->buckets, RAIL_HDR_BUCKETS);
    dst->count      += src->count;
    dst->sum_cycles += src->sum_cycles;
    if (src->min_cycles < dst->min_cycles) dst->min_cycles = src->min_cycles;
    if (src->max_cycles > dst->max_cycles) dst->max_cycles = src->max_cycles;
}

static uint64_t rail_core__hdr_pct_cycles(const rail_hdr_hist_t *h, uint64_t permille_x10)
{
    uint64_t target, acc = 0u;
    uint32_t i;
    if (h->count == 0u) return 0u;
    /* Overflow-safe ceil(count * permille_x10 / 10000) */
    target = (h->count / UINT64_C(10000)) * permille_x10 +
             ((h->count % UINT64_C(10000)) * permille_x10 + UINT64_C(9999)) / UINT64_C(10000);
    if (target == 0u) target = 1u;
    for (i = 0u; i < RAIL_HDR_BUCKETS; i++) {
        acc += h->buckets[i];
        if (acc >= target) {
            uint64_t ub = rail_hdr_bucket_upper(i);
            return (ub > h->max_cycles) ? h->max_cycles : ub;
        }
    }
    return h->max_cycles;
}

RAIL_DEF void rail_hdr_summary(const rail_hdr_hist_t *h, rail_hdr_summary_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!h || h->count == 0u) return;
    out->count      = h->count;
    out->min_ns     = rail_cycles_to_ns(h->min_cycles);
    out->p50_ns     = rail_cycles_to_ns(rail_core__hdr_pct_cycles(h, 5000u));
    out->p95_ns     = rail_cycles_to_ns(rail_core__hdr_pct_cycles(h, 9500u));
    out->p99_ns     = rail_cycles_to_ns(rail_core__hdr_pct_cycles(h, 9900u));
    out->p999_ns    = rail_cycles_to_ns(rail_core__hdr_pct_cycles(h, 9990u));
    out->max_ns     = rail_cycles_to_ns(h->max_cycles);
    out->avg_cycles = h->sum_cycles / h->count;
}

typedef struct rail_core__hdr_atomic {
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t) buckets[RAIL_HDR_BUCKETS];
    _Atomic(uint64_t) count;
    _Atomic(uint64_t) sum_cycles;
    _Atomic(uint64_t) min_cycles;
    _Atomic(uint64_t) max_cycles;
} rail_core__hdr_atomic_t;

typedef struct rail_core__telem_shard {
    RAIL_CACHELINE_ALIGN rail_core__hdr_atomic_t hist[RAIL_METRIC_COUNT];
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t)       counters[RAIL_CTR_COUNT];
    _Atomic(uint32_t)                            in_use;
} rail_core__telem_shard_t;

static rail_core__telem_shard_t rail_core__shards[RAIL_CORE__MAX_TELEM_SHARDS];
static _Atomic(int)             rail_core__overflow_state = 0;
/* Retired workers also leave counters in this shard. Count only current owners. */
static _Atomic(uint32_t)        rail_core__overflow_users = 0u;
static _Thread_local int32_t    rail_core__tls_slot       = -1;

static RAIL_COLD void rail_core__init_overflow_shard(void)
{
    int expected = 0;
    if (atomic_load_explicit(&rail_core__overflow_state, memory_order_acquire) == 2) return;
    if (!atomic_compare_exchange_strong(&rail_core__overflow_state, &expected, 1)) {
        uint32_t spins = 0u;
        while (atomic_load_explicit(&rail_core__overflow_state, memory_order_acquire) != 2) {
            rail_core__spin_yield(&spins);
        }
        return;
    }
    for (uint32_t m = 0u; m < (uint32_t)RAIL_METRIC_COUNT; ++m) {
        atomic_store_explicit(&rail_core__shards[RAIL_CORE__OVERFLOW_SHARD].hist[m].min_cycles,
                              UINT64_MAX, memory_order_relaxed);
    }
    atomic_store_explicit(&rail_core__shards[RAIL_CORE__OVERFLOW_SHARD].in_use, 2u, memory_order_release);
    atomic_store_explicit(&rail_core__overflow_state, 2, memory_order_release);
}

static RAIL_COLD void rail_core__reclaim_tls_shard(void)
{
    int32_t                   slot = rail_core__tls_slot;
    rail_core__telem_shard_t *sh, *ov;

    if (slot < 0) return;
    rail_core__tls_slot = -1;
    if ((uint32_t)slot == RAIL_CORE__OVERFLOW_SHARD) {
        atomic_fetch_sub_explicit(&rail_core__overflow_users, 1u, memory_order_relaxed);
        return;
    }

    sh = &rail_core__shards[slot];
    rail_core__init_overflow_shard();
    ov = &rail_core__shards[RAIL_CORE__OVERFLOW_SHARD];

    /* Mark slot draining (3) so snapshots skip it while folding into overflow shard 63 */
    atomic_store_explicit(&sh->in_use, 3u, memory_order_release);

    for (uint32_t c = 0u; c < (uint32_t)RAIL_CTR_COUNT; ++c) {
        uint64_t v = atomic_load_explicit(&sh->counters[c], memory_order_relaxed);
        if (v != 0u) {
            atomic_fetch_add_explicit(&ov->counters[c], v, memory_order_relaxed);
            atomic_store_explicit(&sh->counters[c], 0u, memory_order_relaxed);
        }
    }

    for (uint32_t m = 0u; m < (uint32_t)RAIL_METRIC_COUNT; ++m) {
        uint64_t cnt = atomic_load_explicit(&sh->hist[m].count, memory_order_relaxed);
        if (cnt != 0u) {
            uint64_t sum = atomic_load_explicit(&sh->hist[m].sum_cycles, memory_order_relaxed);
            uint64_t mn  = atomic_load_explicit(&sh->hist[m].min_cycles, memory_order_relaxed);
            uint64_t mx  = atomic_load_explicit(&sh->hist[m].max_cycles, memory_order_relaxed);
            uint64_t om, ox;
            for (uint32_t b = 0u; b < RAIL_HDR_BUCKETS; ++b) {
                uint64_t bv = atomic_load_explicit(&sh->hist[m].buckets[b], memory_order_relaxed);
                if (bv != 0u) {
                    atomic_fetch_add_explicit(&ov->hist[m].buckets[b], bv, memory_order_relaxed);
                    atomic_store_explicit(&sh->hist[m].buckets[b], 0u, memory_order_relaxed);
                }
            }
            atomic_fetch_add_explicit(&ov->hist[m].sum_cycles, sum, memory_order_relaxed);
            om = atomic_load_explicit(&ov->hist[m].min_cycles, memory_order_relaxed);
            while (mn < om &&
                   !atomic_compare_exchange_weak_explicit(&ov->hist[m].min_cycles, &om, mn,
                                                          memory_order_relaxed, memory_order_relaxed)) {
            }
            ox = atomic_load_explicit(&ov->hist[m].max_cycles, memory_order_relaxed);
            while (mx > ox &&
                   !atomic_compare_exchange_weak_explicit(&ov->hist[m].max_cycles, &ox, mx,
                                                          memory_order_relaxed, memory_order_relaxed)) {
            }
            atomic_fetch_add_explicit(&ov->hist[m].count, cnt, memory_order_release);
            atomic_store_explicit(&sh->hist[m].count, 0u, memory_order_relaxed);
            atomic_store_explicit(&sh->hist[m].sum_cycles, 0u, memory_order_relaxed);
            atomic_store_explicit(&sh->hist[m].min_cycles, UINT64_MAX, memory_order_relaxed);
            atomic_store_explicit(&sh->hist[m].max_cycles, 0u, memory_order_relaxed);
        }
    }

    /* Recycle exclusive slot (0) for subsequent threads */
    atomic_store_explicit(&sh->in_use, 0u, memory_order_release);
}

static rail_core__telem_shard_t *rail_core__get_shard(bool *is_exclusive)
{
    int32_t slot = rail_core__tls_slot;
    if (RAIL_UNLIKELY(slot < 0)) {
        for (uint32_t s = 0u; s < RAIL_CORE__OVERFLOW_SHARD; ++s) {
            uint32_t expected = 0u;
            if (atomic_compare_exchange_strong_explicit(
                    &rail_core__shards[s].in_use, &expected, 3u,
                    memory_order_acq_rel, memory_order_acquire)) {
                for (uint32_t m = 0u; m < (uint32_t)RAIL_METRIC_COUNT; ++m) {
                    for (uint32_t b = 0u; b < RAIL_HDR_BUCKETS; ++b) {
                        atomic_store_explicit(&rail_core__shards[s].hist[m].buckets[b],
                                              0u, memory_order_relaxed);
                    }
                    atomic_store_explicit(&rail_core__shards[s].hist[m].count, 0u, memory_order_relaxed);
                    atomic_store_explicit(&rail_core__shards[s].hist[m].sum_cycles, 0u, memory_order_relaxed);
                    atomic_store_explicit(&rail_core__shards[s].hist[m].min_cycles, UINT64_MAX, memory_order_relaxed);
                    atomic_store_explicit(&rail_core__shards[s].hist[m].max_cycles, 0u, memory_order_relaxed);
                }
                for (uint32_t c = 0u; c < (uint32_t)RAIL_CTR_COUNT; ++c) {
                    atomic_store_explicit(&rail_core__shards[s].counters[c], 0u, memory_order_relaxed);
                }
                atomic_store_explicit(&rail_core__shards[s].in_use, 1u, memory_order_release);
                slot = (int32_t)s;
                break;
            }
        }
        if (slot < 0) {
            /* Shard 63 is permanently reserved as multi-writer overflow (never races slots 0..62!) */
            rail_core__init_overflow_shard();
            atomic_fetch_add_explicit(&rail_core__overflow_users, 1u, memory_order_relaxed);
            slot = (int32_t)RAIL_CORE__OVERFLOW_SHARD;
        }
        rail_core__tls_slot = slot;
    }
    *is_exclusive = ((uint32_t)slot < RAIL_CORE__OVERFLOW_SHARD);
    return &rail_core__shards[slot];
}

static void rail_core__a_inc(_Atomic(uint64_t) *ctr, uint64_t delta, bool exclusive)
{
    if (RAIL_LIKELY(exclusive)) {
        uint64_t v = atomic_load_explicit(ctr, memory_order_relaxed);
        atomic_store_explicit(ctr, v + delta, memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(ctr, delta, memory_order_relaxed);
    }
}

RAIL_DEF const char *rail_metric_name(rail_metric_id_t id)
{
    static const char *const names[RAIL_METRIC_COUNT] = {
        "http_parse",
        "arena_reset",
        "route_search",
        "orcats_split",
        "seat_hold",
        "seat_commit",
        "sqlite_query",
        "pg_wire_query",
        "gdpr_aes_gcm",
        "gdpr_crypto_shred",
        "tap_hotlist_check",
        "tap_gate_end2end",
        "psp_circuit_route",
        "psp_auth_capture",
        "ledger_post",
        "mtls_pool_acquire",
        "mtls_encrypt_decrypt",
        "mtls_wire_rtt",
        "op_auth_pbkdf2_totp",
        "op_query_filter"
    };
    if ((uint32_t)id >= (uint32_t)RAIL_METRIC_COUNT) return "unknown";
    return names[id];
}

RAIL_DEF const char *rail_ctr_name(rail_ctr_id_t id)
{
    static const char *const names[RAIL_CTR_COUNT] = {
        "hot_path_mallocs",
        "rpc_bytes_tx",
        "rpc_bytes_rx",
        "mtls_pool_hits",
        "mtls_handshakes",
        "mtls_session_reuses",
        "http_requests",
        "http_rate_limited",
        "http_shed",
        "contactless_taps",
        "bookings_committed",
        "psp_failovers",
        "gdpr_shreds",
        "op_logins_ok",
        "op_logins_fail"
    };
    if ((uint32_t)id >= (uint32_t)RAIL_CTR_COUNT) return "unknown";
    return names[id];
}

RAIL_DEF void rail_metric_record_cycles(rail_metric_id_t id, uint64_t dt_cycles)
{
    bool                      excl = true;
    rail_core__telem_shard_t *sh;
    rail_core__hdr_atomic_t  *h;
    uint32_t                  b;
    uint64_t                  mn, mx;

    if ((uint32_t)id >= (uint32_t)RAIL_METRIC_COUNT) return;
    sh = rail_core__get_shard(&excl);
    h  = &sh->hist[id];
    b  = rail_hdr_bucket_for(dt_cycles);

    /* Update buckets, sum, min, and max BEFORE publishing count (release) so concurrent
     * snapshots never observe count > 0 with uninitialized min_cycles == UINT64_MAX! */
    rail_core__a_inc(&h->buckets[b], 1u, excl);
    rail_core__a_inc(&h->sum_cycles, dt_cycles, excl);

    mn = atomic_load_explicit(&h->min_cycles, memory_order_relaxed);
    if (RAIL_UNLIKELY(dt_cycles < mn)) {
        if (excl) {
            atomic_store_explicit(&h->min_cycles, dt_cycles, memory_order_relaxed);
        } else {
            while (dt_cycles < mn &&
                   !atomic_compare_exchange_weak_explicit(&h->min_cycles, &mn, dt_cycles,
                                                          memory_order_relaxed, memory_order_relaxed)) {
            }
        }
    }
    mx = atomic_load_explicit(&h->max_cycles, memory_order_relaxed);
    if (RAIL_UNLIKELY(dt_cycles > mx)) {
        if (excl) {
            atomic_store_explicit(&h->max_cycles, dt_cycles, memory_order_relaxed);
        } else {
            while (dt_cycles > mx &&
                   !atomic_compare_exchange_weak_explicit(&h->max_cycles, &mx, dt_cycles,
                                                          memory_order_relaxed, memory_order_relaxed)) {
            }
        }
    }

    if (RAIL_LIKELY(excl)) {
        uint64_t cprev = atomic_load_explicit(&h->count, memory_order_relaxed);
        atomic_store_explicit(&h->count, cprev + 1u, memory_order_release);
    } else {
        atomic_fetch_add_explicit(&h->count, 1u, memory_order_release);
    }
}

RAIL_DEF void rail_metric_record(rail_metric_id_t id, uint64_t start_cycles)
{
    uint64_t end = rail_cycles_now();
    uint64_t dt  = (end >= start_cycles) ? (end - start_cycles) : 0u;
    rail_metric_record_cycles(id, dt);
}

RAIL_DEF void rail_ctr_add(rail_ctr_id_t id, uint64_t delta)
{
    bool                      excl = true;
    rail_core__telem_shard_t *sh;
    if ((uint32_t)id >= (uint32_t)RAIL_CTR_COUNT || delta == 0u) return;
    sh = rail_core__get_shard(&excl);
    rail_core__a_inc(&sh->counters[id], delta, excl);
}

RAIL_DEF void rail_telemetry_reset(void)
{
    uint32_t s, m, b, c;
    for (s = 0u; s < RAIL_CORE__MAX_TELEM_SHARDS; s++) {
        uint32_t st = atomic_load_explicit(&rail_core__shards[s].in_use, memory_order_acquire);
        if (st != 1u && st != 2u) {
            continue;
        }
        for (m = 0u; m < (uint32_t)RAIL_METRIC_COUNT; m++) {
            for (b = 0u; b < RAIL_HDR_BUCKETS; b++) {
                atomic_store_explicit(&rail_core__shards[s].hist[m].buckets[b], 0u, memory_order_relaxed);
            }
            atomic_store_explicit(&rail_core__shards[s].hist[m].count, 0u, memory_order_relaxed);
            atomic_store_explicit(&rail_core__shards[s].hist[m].sum_cycles, 0u, memory_order_relaxed);
            atomic_store_explicit(&rail_core__shards[s].hist[m].min_cycles, UINT64_MAX, memory_order_relaxed);
            atomic_store_explicit(&rail_core__shards[s].hist[m].max_cycles, 0u, memory_order_relaxed);
        }
        for (c = 0u; c < (uint32_t)RAIL_CTR_COUNT; c++) {
            atomic_store_explicit(&rail_core__shards[s].counters[c], 0u, memory_order_relaxed);
        }
    }
}

RAIL_DEF void rail_telemetry_snapshot(rail_telemetry_snap_t *out)
{
    uint32_t s, m, b, c, active = 0u;
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->tsc_ghz_x1000 = rail_tsc_ghz_x1000();

    for (s = 0u; s < RAIL_CORE__OVERFLOW_SHARD; s++) {
        uint32_t st = atomic_load_explicit(&rail_core__shards[s].in_use, memory_order_acquire);
        if (st == 1u) active++;
    }
    out->active_threads = active + atomic_load_explicit(&rail_core__overflow_users, memory_order_relaxed);

    for (m = 0u; m < (uint32_t)RAIL_METRIC_COUNT; m++) {
        rail_hdr_hist_t merged;
        rail_hdr_init(&merged);
        for (s = 0u; s < RAIL_CORE__MAX_TELEM_SHARDS; s++) {
            uint32_t st = atomic_load_explicit(&rail_core__shards[s].in_use, memory_order_acquire);
            uint64_t cnt, mn, mx;
            if (st != 1u && st != 2u) {
                continue;
            }
            cnt = atomic_load_explicit(&rail_core__shards[s].hist[m].count, memory_order_acquire);
            if (cnt == 0u) continue;
            merged.count      += cnt;
            merged.sum_cycles += atomic_load_explicit(&rail_core__shards[s].hist[m].sum_cycles, memory_order_relaxed);
            mn = atomic_load_explicit(&rail_core__shards[s].hist[m].min_cycles, memory_order_relaxed);
            mx = atomic_load_explicit(&rail_core__shards[s].hist[m].max_cycles, memory_order_relaxed);
            if (mn < merged.min_cycles) merged.min_cycles = mn;
            if (mx > merged.max_cycles) merged.max_cycles = mx;
            for (b = 0u; b < RAIL_HDR_BUCKETS; b++) {
                merged.buckets[b] += atomic_load_explicit(&rail_core__shards[s].hist[m].buckets[b],
                                                          memory_order_relaxed);
            }
        }
        if (merged.count > 0u && merged.min_cycles == UINT64_MAX) {
            merged.min_cycles = 0u;
        }
        rail_hdr_summary(&merged, &out->metrics[m]);
    }

    for (c = 0u; c < (uint32_t)RAIL_CTR_COUNT; c++) {
        uint64_t sum = 0u;
        for (s = 0u; s < RAIL_CORE__MAX_TELEM_SHARDS; s++) {
            uint32_t st = atomic_load_explicit(&rail_core__shards[s].in_use, memory_order_acquire);
            if (st != 1u && st != 2u) {
                continue;
            }
            sum += atomic_load_explicit(&rail_core__shards[s].counters[c], memory_order_relaxed);
        }
        out->counters[c] = sum;
    }
}

/* Prometheus text exposition v0.0.4 (static enum labels ONLY; zero PII / zero timing oracle) */
RAIL_DEF rail_err_t rail_telemetry_prom_fmt(rail_buf_t *b)
{
    rail_telemetry_snap_t snap;
    uint32_t              i;
    rail_err_t            err;

    if (!b) return RAIL_ERR_INVALID;
    rail_telemetry_snapshot(&snap);

    err = rail_buf_printf(b,
        "# HELP rail_tsc_ghz_x1000 Calibrated hardware timer frequency (MHz)\n"
        "# TYPE rail_tsc_ghz_x1000 gauge\n"
        "rail_tsc_ghz_x1000 %u\n"
        "# HELP rail_telemetry_threads Active sharded telemetry threads\n"
        "# TYPE rail_telemetry_threads gauge\n"
        "rail_telemetry_threads %u\n",
        snap.tsc_ghz_x1000, snap.active_threads);
    if (err != RAIL_OK) return err;

    for (i = 0u; i < (uint32_t)RAIL_CTR_COUNT; i++) {
        err = rail_buf_printf(b, "# TYPE rail_%s_total counter\nrail_%s_total %llu\n",
                              rail_ctr_name((rail_ctr_id_t)i),
                              rail_ctr_name((rail_ctr_id_t)i),
                              (unsigned long long)snap.counters[i]);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(b,
        "# HELP rail_op_latency_ns Aggregated per-operation nanosecond percentiles\n"
        "# TYPE rail_op_latency_ns gauge\n");
    if (err != RAIL_OK) return err;

    for (i = 0u; i < (uint32_t)RAIL_METRIC_COUNT; i++) {
        const char               *nm = rail_metric_name((rail_metric_id_t)i);
        const rail_hdr_summary_t *hs = &snap.metrics[i];
        err = rail_buf_printf(b,
            "rail_op_count_total{op=\"%s\"} %llu\n"
            "rail_op_latency_ns{op=\"%s\",q=\"p50\"} %llu\n"
            "rail_op_latency_ns{op=\"%s\",q=\"p95\"} %llu\n"
            "rail_op_latency_ns{op=\"%s\",q=\"p99\"} %llu\n"
            "rail_op_latency_ns{op=\"%s\",q=\"p999\"} %llu\n"
            "rail_op_avg_cycles{op=\"%s\"} %llu\n",
            nm, (unsigned long long)hs->count,
            nm, (unsigned long long)hs->p50_ns,
            nm, (unsigned long long)hs->p95_ns,
            nm, (unsigned long long)hs->p99_ns,
            nm, (unsigned long long)hs->p999_ns,
            nm, (unsigned long long)hs->avg_cycles);
        if (err != RAIL_OK) return err;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_telemetry_json_fmt(rail_buf_t *b)
{
    rail_telemetry_snap_t snap;
    uint32_t              i;
    uint64_t              hs_total, reuse_bps = 0u;
    rail_err_t            err;

    if (!b) return RAIL_ERR_INVALID;
    rail_telemetry_snapshot(&snap);

    hs_total = snap.counters[RAIL_CTR_MTLS_HANDSHAKES] + snap.counters[RAIL_CTR_MTLS_SESSION_REUSES];
    if (hs_total > 0u) {
        reuse_bps = (snap.counters[RAIL_CTR_MTLS_SESSION_REUSES] * UINT64_C(10000)) / hs_total;
    }

    err = rail_buf_printf(b,
        "{\"tsc_ghz_x1000\":%u,\"active_threads\":%u,\"mtls_session_reuse_bps\":%llu,\"counters\":{",
        snap.tsc_ghz_x1000, snap.active_threads, (unsigned long long)reuse_bps);
    if (err != RAIL_OK) return err;

    for (i = 0u; i < (uint32_t)RAIL_CTR_COUNT; i++) {
        err = rail_buf_printf(b, "%s\"%s\":%llu",
                              (i > 0u) ? "," : "",
                              rail_ctr_name((rail_ctr_id_t)i),
                              (unsigned long long)snap.counters[i]);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(b, "},\"histograms\":{");
    if (err != RAIL_OK) return err;

    for (i = 0u; i < (uint32_t)RAIL_METRIC_COUNT; i++) {
        const rail_hdr_summary_t *hs = &snap.metrics[i];
        err = rail_buf_printf(b,
            "%s\"%s\":{\"count\":%llu,\"min_ns\":%llu,\"p50_ns\":%llu,\"p95_ns\":%llu,"
            "\"p99_ns\":%llu,\"p999_ns\":%llu,\"max_ns\":%llu,\"avg_cycles\":%llu}",
            (i > 0u) ? "," : "",
            rail_metric_name((rail_metric_id_t)i),
            (unsigned long long)hs->count,
            (unsigned long long)hs->min_ns,
            (unsigned long long)hs->p50_ns,
            (unsigned long long)hs->p95_ns,
            (unsigned long long)hs->p99_ns,
            (unsigned long long)hs->p999_ns,
            (unsigned long long)hs->max_ns,
            (unsigned long long)hs->avg_cycles);
        if (err != RAIL_OK) return err;
    }

    return rail_buf_put_cstr(b, "}}");
}

/* ========================================================================= */
/* 12. DETERMINISTIC BINARY FLIGHT RECORDER & CONTENT-ADDRESSED RULE EPOCH   */
/* ========================================================================= */

#define RAIL_CORE__FLIGHT_INPROG_BIT (UINT64_C(1) << 63u)

RAIL_DEF RAIL_UNUSED const char *rail_flight_kind_str(rail_flight_kind_t k)
{
    switch (k) {
        case RAIL_FLIGHT_TAP:          return "TAP";
        case RAIL_FLIGHT_SEAT_HOLD:    return "SEAT_HOLD";
        case RAIL_FLIGHT_SEAT_COMMIT:  return "SEAT_COMMIT";
        case RAIL_FLIGHT_PSP_AUTH:     return "PSP_AUTH";
        case RAIL_FLIGHT_CONSIST_SWAP: return "CONSIST_SWAP";
        case RAIL_FLIGHT_DELAY_PUSH:   return "DELAY_PUSH";
        case RAIL_FLIGHT_GOV_QUERY:    return "GOV_QUERY";
        case RAIL_FLIGHT_MCT_ENDORSE:  return "MCT_ENDORSE";
        case RAIL_FLIGHT_BOOKING:      return "BOOKING";
    }
    return "UNKNOWN";
}

RAIL_DEF RAIL_UNUSED void rail_flight_init(rail_flight_ring_t *r, uint64_t epoch_prefix)
{
    if (!r) return;
    atomic_store_explicit(&r->write_seq, 0u, memory_order_relaxed);
    atomic_store_explicit(&r->active_epoch_prefix, epoch_prefix, memory_order_relaxed);
    atomic_store_explicit(&r->dropped_total, 0u, memory_order_relaxed);
    for (uint32_t i = 0u; i < RAIL_FLIGHT_RING_CAP; ++i) {
        atomic_store_explicit(&r->slots[i].slot_seq, 0u, memory_order_relaxed);
        for (size_t wi = 0u; wi < 8u; ++wi) {
            atomic_store_explicit(&r->slots[i].words[wi], 0u, memory_order_relaxed);
        }
    }
    atomic_thread_fence(memory_order_release);
}

RAIL_DEF RAIL_UNUSED RAIL_HOT uint64_t rail_flight_record(
    rail_flight_ring_t *r,
    rail_flight_kind_t kind,
    uint64_t ts_utc_ms,
    uint64_t entity_id,
    int64_t arg0,
    int64_t arg1,
    int32_t status,
    const char *tag)
{
    uint64_t            seq, in_prog, cur;
    uint32_t            idx;
    rail_flight_slot_t *slot;
    rail_flight_event_t ev;
    uint64_t            ev_w[8];

    if (RAIL_UNLIKELY(!r)) return 0u;

    seq     = atomic_fetch_add_explicit(&r->write_seq, 1u, memory_order_acq_rel) + 1u;
    idx     = (uint32_t)((seq - 1u) & RAIL_FLIGHT_RING_MASK);
    in_prog = seq | RAIL_CORE__FLIGHT_INPROG_BIT;
    slot    = &r->slots[idx];

    /* Assemble 64B frame on stack BEFORE claiming slot to minimize INPROG window */
    ev.seq          = seq;
    ev.ts_utc_ms    = ts_utc_ms;
    ev.epoch_prefix = atomic_load_explicit(&r->active_epoch_prefix, memory_order_relaxed);
    ev.entity_id    = entity_id;
    ev.arg0         = arg0;
    ev.arg1         = arg1;
    ev.kind         = (uint32_t)kind;
    ev.status       = status;
    {
        size_t ti = 0u;
        if (tag) {
            while (ti < 7u && tag[ti] != '\0') {
                ev.tag[ti] = tag[ti];
                ti++;
            }
        }
        while (ti < 8u) {
            ev.tag[ti++] = '\0';
        }
    }
    memcpy(ev_w, &ev, sizeof(ev_w));

    /* Bounded spin (max 64 RAIL_CPU_RELAX) -> never stall P0 gates on preempted P3 writer */
    cur = atomic_load_explicit(&slot->slot_seq, memory_order_relaxed);
    for (uint32_t spins = 0u; ; ) {
        if (RAIL_UNLIKELY((cur & RAIL_CORE__FLIGHT_INPROG_BIT) != 0u)) {
            if (++spins >= 64u) {
                atomic_fetch_add_explicit(&r->dropped_total, 1u, memory_order_relaxed);
                return 0u;
            }
            RAIL_CPU_RELAX();
            cur = atomic_load_explicit(&slot->slot_seq, memory_order_relaxed);
            continue;
        }
        if (RAIL_UNLIKELY(cur >= seq)) {
            /* Newer lap already owns or committed this slot -> drop stale frame */
            atomic_fetch_add_explicit(&r->dropped_total, 1u, memory_order_relaxed);
            return 0u;
        }
        if (RAIL_LIKELY(atomic_compare_exchange_weak_explicit(
                &slot->slot_seq, &cur, in_prog,
                memory_order_acquire, memory_order_relaxed))) {
            break;
        }
        if (++spins >= 64u) {
            atomic_fetch_add_explicit(&r->dropped_total, 1u, memory_order_relaxed);
            return 0u;
        }
        RAIL_CPU_RELAX();
    }

    /* Order INPROG marker strictly before relaxed atomic payload writes (ARM64 + x86_64) */
    atomic_thread_fence(memory_order_release);
    for (size_t wi = 0u; wi < 8u; ++wi) {
        atomic_store_explicit(&slot->words[wi], ev_w[wi], memory_order_relaxed);
    }

    /* Release-publish completed 64B frame */
    atomic_store_explicit(&slot->slot_seq, seq, memory_order_release);
    return seq;
}

RAIL_DEF RAIL_UNUSED size_t rail_flight_snapshot(
    const rail_flight_ring_t *r,
    rail_flight_event_t *out,
    size_t max_events,
    uint64_t *out_total_recorded)
{
    uint64_t head, want, start_seq;
    size_t   copied = 0u;

    if (!r) {
        if (out_total_recorded) *out_total_recorded = 0u;
        return 0u;
    }

    head = atomic_load_explicit(&r->write_seq, memory_order_acquire);
    if (out_total_recorded) *out_total_recorded = head;
    if (head == 0u || !out || max_events == 0u) return 0u;

    want = head;
    if (want > (uint64_t)RAIL_FLIGHT_RING_CAP) want = (uint64_t)RAIL_FLIGHT_RING_CAP;
    if (want > (uint64_t)max_events)           want = (uint64_t)max_events;
    start_seq = (head - want) + 1u;

    for (uint64_t i = 0u; i < want && copied < max_events; ++i) {
        uint64_t                  target_seq = start_seq + i;
        uint32_t                  idx        = (uint32_t)((target_seq - 1u) & RAIL_FLIGHT_RING_MASK);
        const rail_flight_slot_t *slot       = &r->slots[idx];
        uint64_t                  s1, s2;
        uint64_t                  tmp_w[8];
        rail_flight_event_t       tmp;

        s1 = atomic_load_explicit(&slot->slot_seq, memory_order_acquire);
        /* Only this generation belongs to the snapshot. A dropped reservation
         * can leave an older event here, and a writer may already have wrapped. */
        if (s1 != target_seq) continue;
        for (size_t wi = 0u; wi < 8u; ++wi) {
            tmp_w[wi] = atomic_load_explicit(&slot->words[wi], memory_order_relaxed);
        }
        atomic_thread_fence(memory_order_acquire);
        s2 = atomic_load_explicit(&slot->slot_seq, memory_order_acquire);
        if (s1 != s2) continue; /* Writer overlapped copy -> discard safely */
        memcpy(&tmp, tmp_w, sizeof(tmp));
        if (tmp.seq != s1) continue;

        out[copied++] = tmp;
    }

    return copied;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_rule_epoch_compute(
    uint32_t tariff_ver,
    uint32_t timetable_ver,
    uint32_t policy_ver,
    const void *rules_bytes,
    size_t rules_len,
    uint64_t now_utc_ms,
    rail_rule_epoch_t *out)
{
    static const uint8_t domain_prefix[13] = {
        'R','A','I','L','-','E','P','O','C','H','-','V','1'
    };
    uint8_t      hdr[33];
    EVP_MD_CTX  *ctx;
    unsigned int md_len = 0u;

    if (!out || (rules_len > 0u && !rules_bytes)) return RAIL_ERR_INVALID;
    memset(out, 0, sizeof(*out));

    memcpy(hdr, domain_prefix, sizeof(domain_prefix));
    rail_put_be32(hdr + 13u, tariff_ver);
    rail_put_be32(hdr + 17u, timetable_ver);
    rail_put_be32(hdr + 21u, policy_ver);
    rail_put_be64(hdr + 25u, (uint64_t)rules_len);

    ctx = rail_core__tls_c.sha256_ctx;
    if (RAIL_UNLIKELY(!ctx)) {
        if (!rail_core__prov_init()) return RAIL_ERR_CRYPTO;
        ctx = EVP_MD_CTX_new();
        if (!ctx) return RAIL_ERR_CRYPTO;
        rail_core__tls_c.sha256_ctx = ctx;
    }

    if (EVP_DigestInit_ex2(ctx, rail_core__prov.sha256, NULL) != 1 ||
        EVP_DigestUpdate(ctx, hdr, sizeof(hdr)) != 1 ||
        (rules_len > 0u && EVP_DigestUpdate(ctx, rules_bytes, rules_len) != 1) ||
        EVP_DigestFinal_ex(ctx, out->sha256, &md_len) != 1 ||
        md_len != 32u) {
        rail_secure_zero(out, sizeof(*out));
        return RAIL_ERR_CRYPTO;
    }

    out->tariff_ver      = tariff_ver;
    out->timetable_ver   = timetable_ver;
    out->policy_ver      = policy_ver;
    out->pad_            = 0u;
    out->computed_utc_ms = now_utc_ms;
    (void)rail_hex_encode(out->sha256, 32u, out->hex, sizeof(out->hex));
    out->prefix64        = rail_get_be64(out->sha256);
    return RAIL_OK;
}

#undef RAIL_CORE__FLIGHT_INPROG_BIT
#undef RAIL_CORE__OVERFLOW_SHARD
#undef RAIL_CORE__MAX_TELEM_SHARDS

#endif /* RAIL_CORE_IMPL_DONE */
#endif /* RAIL_CORE_IMPLEMENTATION */
