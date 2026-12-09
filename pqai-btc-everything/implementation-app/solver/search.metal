/* search.metal: the solver's kernels for an Apple GPU, for search_metal (metal_shim.h, metal_runtime.mm).
 *
 *   kernel_pool                       modes 4 and 9, the P2WSH lock (9: an OP_RETURN nonce)
 *   kernel_nonce, kernel_nonce4        modes 5 and 7, a legacy lock's nonce component
 *   kernel_subset_<P>, kernel_subset_runs_<P>   modes 6 and 8, a subset component with P deletions
 * Each is search.cu's kernel of the same name; a template kernel of search.cu is one kernel for each P here.
 *
 * The job layouts, the round constants and the SHA-256 round come from shared.h, which search.cu shares.
 * The functions below are search.cu's, line for line, with the address spaces that Metal asks for on every pointer:
 * `device` for the job, `thread` for a try's arrays, `constant` for tables of constants; a function that search.cu calls
 * with pointers of both kinds is a template here. __umul64hi is mulhi, __funnelshift_r a rotation, atomicAdd
 * atomic_fetch_add_explicit on a 32-bit counter.
 */
#include <metal_stdlib>
using namespace metal;

#define QSB_U32 uint
#define QSB_U64 ulong
#define QSB_U8 uchar
#define QSB_REPORT(cnt, hits, r, v) do {                                                         \
        uint p_ = atomic_fetch_add_explicit((cnt), 1u, memory_order_relaxed);                     \
        if (p_ < MAX_HITS) { (hits)[2 * p_] = (r); (hits)[2 * p_ + 1] = (v); }                    \
    } while (0)

/* a rotation to the right by n, 0 < n < 32 */
#define ROR32(x, n) rotate((uint)(x), (uint)(32 - (n)))

#include "shared.h"

typedef uint u32;
typedef ulong u64;

constant u32 K256[64] = {K256_VALUES};
/* the group order n, and 2^256 - n and 2^256 - p for the folds of mulmod */
constant u64 MN[4] = {0xBFD25E8CD0364141UL, 0xBAAEDCE6AF48A03BUL, 0xFFFFFFFFFFFFFFFEUL, 0xFFFFFFFFFFFFFFFFUL};
constant u64 MP[4] = {0xFFFFFFFEFFFFFC2FUL, 0xFFFFFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFFFFFUL, 0xFFFFFFFFFFFFFFFFUL};
constant u64 CN[3] = {0x402DA1732FC9BEBFUL, 0x4551231950B75FC4UL, 1UL};
constant u64 CP[1] = {0x1000003D1UL};

/* ============================================================ hashes */

/* One SHA-256 compression. `m` is the block as 16 big-endian words. */
static void sha256_compress(thread u32 *s, thread const u32 *m) {
    u32 w[16];
    for (int i = 0; i < 16; i++) w[i] = m[i];
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int i = 0; i < 64; i++) {
        if (i >= 16) SHA_SCHEDULE(w, i);
        SHA_ROUND(K256[i] + w[i & 15]);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

/* One compression of a block whose schedule is known in advance: kw[i] = K[i] + W[i]. */
static void sha256_compress_kw(thread u32 *s, device const u32 *kw) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int i = 0; i < 64; i++) SHA_ROUND(kw[i]);
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

static void sha256_init(thread u32 *s) {
    s[0] = 0x6a09e667; s[1] = 0xbb67ae85; s[2] = 0x3c6ef372; s[3] = 0xa54ff53a;
    s[4] = 0x510e527f; s[5] = 0x9b05688c; s[6] = 0x1f83d9ab; s[7] = 0x5be0cd19;
}

/* ============================================================ exact modular arithmetic */

static void mul64(u64 a, u64 b, thread u64 *lo, thread u64 *hi) {
    *lo = a * b;
    *hi = mulhi(a, b);
}

/* x[0..8) := x[0..4) + x[4..8) * c, where c = 2^256 - m has nc limbs. The value modulo m is unchanged. */
static void fold(thread u64 *x, constant u64 *c, int nc) {
    u64 r[8];
    for (int i = 0; i < 8; i++) r[i] = i < 4 ? x[i] : 0;
    for (int i = 0; i < 4; i++) {
        u64 carry = 0;
        for (int j = 0; j < nc; j++) {
            u64 lo, hi;
            mul64(x[4 + i], c[j], &lo, &hi);
            u64 t = r[i + j] + lo;
            u64 c1 = t < lo;
            u64 t2 = t + carry;
            u64 c2 = t2 < carry;
            r[i + j] = t2;
            carry = hi + c1 + c2;
        }
        for (int k = i + nc; k < 8 && carry; k++) {
            u64 t = r[k] + carry;
            carry = t < carry;
            r[k] = t;
        }
    }
    for (int i = 0; i < 8; i++) x[i] = r[i];
}

/* r = a * b mod m, fully reduced. m is the group order n when order is set and the field prime p otherwise. */
template <typename PB>
static void mulmod(thread u64 *r, thread const u64 *a, PB b, int order) {
    u64 p[8];
    for (int i = 0; i < 8; i++) p[i] = 0;
    for (int i = 0; i < 4; i++) {
        u64 carry = 0;
        for (int j = 0; j < 4; j++) {
            u64 lo, hi;
            mul64(a[i], b[j], &lo, &hi);
            u64 t = p[i + j] + lo;
            u64 c1 = t < lo;
            u64 t2 = t + carry;
            u64 c2 = t2 < carry;
            p[i + j] = t2;
            carry = hi + c1 + c2;
        }
        p[i + 4] = carry;
    }
    for (int k = 0; k < 4; k++) {
        if (order) fold(p, CN, 3); else fold(p, CP, 1);
    }
    int ge = 1;
    for (int i = 3; i >= 0; i--) {
        u64 m = order ? MN[i] : MP[i];
        if (p[i] > m) break;
        if (p[i] < m) { ge = 0; break; }
    }
    if (ge) {
        u64 borrow = 0;
        for (int i = 0; i < 4; i++) {
            u64 m = order ? MN[i] : MP[i];
            u64 t = p[i] - m;
            u64 b1 = p[i] < m;
            u64 t2 = t - borrow;
            u64 b2 = t < borrow;
            p[i] = t2;
            borrow = b1 | b2;
        }
    }
    for (int i = 0; i < 4; i++) r[i] = p[i];
}

/* r = a - b mod n, for a and b below n. */
template <typename PA, typename PB>
static void submod_n(thread u64 *r, PA a, PB b) {
    u64 borrow = 0;
    for (int i = 0; i < 4; i++) {
        u64 t = a[i] - b[i];
        u64 b1 = a[i] < b[i];
        u64 t2 = t - borrow;
        u64 b2 = t < borrow;
        r[i] = t2;
        borrow = b1 | b2;
    }
    if (borrow) {
        u64 carry = 0;
        for (int i = 0; i < 4; i++) {
            u64 t = r[i] + MN[i];
            u64 c1 = t < r[i];
            u64 t2 = t + carry;
            u64 c2 = t2 < carry;
            r[i] = t2;
            carry = c1 | c2;
        }
    }
}

template <typename PA, typename PB>
static int le256(PA a, PB b) {
    for (int i = 3; i >= 0; i--) {
        if (a[i] < b[i]) return 1;
        if (a[i] > b[i]) return 0;
    }
    return 1;
}

/* One SHA-256 compression that starts at round `skip`. v: the working variables after the first skip rounds. */
static void sha256_compress_from(thread u32 *out, device const u32 *s, device const u32 *v, int skip, thread const u32 *m) {
    u32 w[16];
    for (int i = 0; i < 16; i++) w[i] = m[i];
    u32 a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5], g = v[6], h = v[7];
    for (int i = 0; i < 16; i++)
        if (i >= skip) SHA_ROUND(K256[i] + w[i]);
    for (int i = 16; i < 64; i++) {
        SHA_SCHEDULE(w, i);
        SHA_ROUND(K256[i] + w[i & 15]);
    }
    out[0] = s[0] + a; out[1] = s[1] + b; out[2] = s[2] + c; out[3] = s[3] + d;
    out[4] = s[4] + e; out[5] = s[5] + f; out[6] = s[6] + g; out[7] = s[7] + h;
}

/* A digest reduced below n, from the state of the first SHA-256: the second SHA-256 and one subtraction. */
static void finish_z(thread const u32 *st, thread u64 *z) {
    u32 w[16], zs[8];
    for (int i = 0; i < 8; i++) w[i] = st[i];
    w[8] = 0x80000000;
    for (int i = 9; i < 15; i++) w[i] = 0;
    w[15] = 256;
    sha256_init(zs);
    sha256_compress(zs, w);
    for (int i = 0; i < 4; i++) z[i] = ((u64)zs[6 - 2 * i] << 32) | zs[7 - 2 * i];
    if (le256(MN, z)) {
        u64 borrow = 0;
        for (int i = 0; i < 4; i++) {
            u64 t = z[i] - MN[i];
            u64 b1 = z[i] < MN[i];
            u64 t2 = t - borrow;
            u64 b2 = t < borrow;
            z[i] = t2;
            borrow = b1 | b2;
        }
    }
}

/* search.cu's legacy_finish */
static void legacy_finish(thread const u32 *st, thread u64 *z) { finish_z(st, z); }

/* K + W of a digest's second block, made by the host (metal_shim.h) when no byte of the lock lies in it. */
struct DigestKw { u32 ok[GATE_MAX][GATE_DIG]; u32 kw[GATE_MAX][GATE_DIG][64]; };

/* One digest of a gate (or of a legacy component, at a sequence number), reduced below n: search.cu's gate_digest.
 * A second block whose K + W the host made is compressed from it, without the schedule. */
static void gate_digest(device const DevJob *j, device const DigestKw *x2, int g, int d, u32 lock, thread u64 *z) {
    u32 st[8], w[16];
    int nb = (int)j->g_blocks[g][d], at = (int)j->g_lock[g][d];
    u32 x = ((lock & 0xff) << 24) | ((lock & 0xff00) << 8) | ((lock >> 8) & 0xff00) | (lock >> 24);
    int wi = at >> 2, sh = 8 * (at & 3);
    for (int i = 0; i < 16; i++) {
        u32 v = j->g_w[g][d][i];
        if (i == wi) v |= x >> sh;
        if (sh && i == wi + 1) v |= x << (32 - sh);
        w[i] = v;
    }
    sha256_compress_from(st, j->g_mid[g][d], j->g_pre[g][d], (int)j->g_skip[g][d], w);
    if (nb == 2) {
        if (x2->ok[g][d]) sha256_compress_kw(st, x2->kw[g][d]);
        else {
            for (int i = 0; i < 16; i++) w[i] = j->g_w[g][d][16 + i];
            if (sh && wi == 15) w[0] |= x << (32 - sh);       /* the lock's last bytes, in the second block */
            sha256_compress(st, w);
        }
    }
    finish_z(st, z);
}

/* Mode 9: search.cu's outputs_hash and gate_digest_out. */
static void outputs_hash(device const DevJob *j, u32 ctr, thread u32 *H) {
    u32 st[8], w[16];
    u32 x = ((ctr & 0xff) << 24) | ((ctr & 0xff00) << 8) | ((ctr >> 8) & 0xff00) | (ctr >> 24);
    int wi = (int)j->o_cat >> 2, sh = 8 * ((int)j->o_cat & 3);
    for (int i = 0; i < 8; i++) st[i] = j->o_mid[i];
    for (int i = 0; i < 16; i++) {
        u32 v = j->o_w[i];
        if (i == wi) v |= x >> sh;
        if (sh && i == wi + 1) v |= x << (32 - sh);
        w[i] = v;
    }
    sha256_compress(st, w);
    for (int i = 0; i < 8; i++) w[i] = st[i];
    w[8] = 0x80000000;
    for (int i = 9; i < 15; i++) w[i] = 0;
    w[15] = 256;
    sha256_init(H);
    sha256_compress(H, w);
}

static void gate_digest_out(device const DevJob *j, device const DigestKw *x2, int g, int d, thread const u32 *H, thread u64 *z) {
    u32 st[8], w[16], X[9];
    int nb = (int)j->g_blocks[g][d], at = (int)j->g_lock[g][d];
    int wi = at >> 2, sh = 8 * (at & 3);
    /* hashOutputs shifted to its byte offset once: the nine words it touches */
    if (sh) {
        X[0] = H[0] >> sh;
        for (int k = 1; k < 8; k++) X[k] = (H[k - 1] << (32 - sh)) | (H[k] >> sh);
        X[8] = H[7] << (32 - sh);
    } else {
        for (int k = 0; k < 8; k++) X[k] = H[k];
        X[8] = 0;
    }
    for (int i = 0; i < 16; i++) {
        u32 v = j->g_w[g][d][i], o = (u32)(i - wi);
        if (o < 9u) v |= X[o];
        w[i] = v;
    }
    sha256_compress_from(st, j->g_mid[g][d], j->g_pre[g][d], (int)j->g_skip[g][d], w);
    if (nb == 2) {
        if (x2->ok[g][d]) sha256_compress_kw(st, x2->kw[g][d]);    /* hashOutputs ends in the first block */
        else {
            for (int i = 0; i < 16; i++) {
                u32 v = j->g_w[g][d][16 + i], o = (u32)(16 + i - wi);
                if (o < 9u) v |= X[o];
                w[i] = v;
            }
            sha256_compress(st, w);
        }
    }
    finish_z(st, z);
}

/* T = (r, u), u = min(t, n - t), has the exact length: floor < u <= bound. */
static int length_window(thread const u64 *t, device const u64 *bound, device const u64 *floor_) {
    u64 neg[4];
    const u64 Z[4] = {0, 0, 0, 0};
    submod_n(neg, Z, t);
    int small = le256(t, neg);
    u64 d[4];
    for (int i = 0; i < 4; i++) d[i] = small ? t[i] : neg[i];
    return le256(d, bound) && !le256(d, floor_);
}

/* ============================================================ mode 4: the P2WSH lock */

static int pool_window(device const DevJob *j, int g, thread const u64 *t) {
    return length_window(t, j->g_bound[g], j->g_floor[g]);
}

static int pool_next(thread const u32 *m, thread const u32 *used, thread const u32 *allow, int from, int n) {
    for (int b = from; b < n; b++)
        if (((m[b >> 5] >> (b & 31)) & 1) && ((allow[b >> 5] >> (b & 31)) & 1) && !((used[b >> 5] >> (b & 31)) & 1)) return b;
    return -1;
}

static int pool_in_arm(device const DevJob *j, int o, int arm) {
    if (!j->p_banked) return 1;
    int C = (int)j->p_C, B = (int)j->p_B;
    return o < C || (o >= C + arm * B && o < C + (arm + 1) * B);
}

static int pool_place(device const DevJob *j, thread u32 (*mask)[POOL_WORDS], int arm) {
    int ng = (int)j->g_count, np = (int)j->p_n;
    u32 used[POOL_WORDS] = {0, 0, 0, 0, 0}, allow[POOL_WORDS] = {0, 0, 0, 0, 0};
    for (int o = 0; o < np; o++) if (pool_in_arm(j, o, arm)) allow[o >> 5] |= 1u << (o & 31);
    int choice[GATE_MAX], gi = 0;
    choice[0] = -1;
    while (1) {
        if (choice[gi] >= 0) used[choice[gi] >> 5] &= ~(1u << (choice[gi] & 31));
        int c = pool_next(mask[gi], used, allow, choice[gi] + 1, np);
        if (c < 0) {
            choice[gi] = -1;
            if (gi == 0) return 0;
            gi--;
            continue;
        }
        choice[gi] = c;
        used[c >> 5] |= 1u << (c & 31);
        if (gi == ng - 1) return 1;
        gi++;
        choice[gi] = -1;
    }
}

static int pool_candidate(device const DevJob *j, device const DigestKw *x2, u64 index) {
    u32 lock = j->g_start + (u32)index;
    int ng = (int)j->g_count, np = (int)j->p_n, arms = j->p_banked ? 2 : 1;
    u32 H[8];
    if (j->o_on) outputs_hash(j, lock, H);
    u32 used[2][POOL_WORDS] = {{0, 0, 0, 0, 0}, {0, 0, 0, 0, 0}};
    int alive = arms == 2 ? 3 : 1;
    u32 mask[GATE_MAX][POOL_WORDS];
    u64 dg[GATE_MAX + 1][4];
    u32 have = 0;
    for (int g = 0; g < ng; g++) {
        u64 x[4], y[4], diff[4], base[4];
        if (j->p_chain) {
            int mx = (int)j->c_x[g], my = (int)j->c_y[g];
            if (!((have >> mx) & 1)) { if (j->o_on) gate_digest_out(j, x2, mx / GATE_DIG, mx % GATE_DIG, H, dg[mx]); else gate_digest(j, x2, mx / GATE_DIG, mx % GATE_DIG, lock, dg[mx]); have |= 1u << mx; }
            if (!((have >> my) & 1)) { if (j->o_on) gate_digest_out(j, x2, my / GATE_DIG, my % GATE_DIG, H, dg[my]); else gate_digest(j, x2, my / GATE_DIG, my % GATE_DIG, lock, dg[my]); have |= 1u << my; }
            for (int i = 0; i < 4; i++) { x[i] = dg[mx][i]; y[i] = dg[my][i]; }
        } else {
            if (j->o_on) gate_digest_out(j, x2, g, 0, H, x); else gate_digest(j, x2, g, 0, lock, x);
            if (j->o_on) gate_digest_out(j, x2, g, 1, H, y); else gate_digest(j, x2, g, 1, lock, y);
        }
        submod_n(diff, y, x);
        if (j->p_shared) {
            if (j->p_half) {
                const u64 Z[4] = {0, 0, 0, 0};
                u64 neg[4];
                submod_n(neg, Z, diff);
                submod_n(base, diff, neg);
            } else mulmod(base, diff, j->p_kinv[0], 1);
            int nt = (int)j->p_ntarg, lo = 0, hi = nt;
            while (lo < hi) {
                int mid = (lo + hi) / 2;
                if (le256(base, j->p_targ[mid])) hi = mid; else lo = mid + 1;
            }
            int near[6] = {lo - 2, lo - 1, lo, lo + 1, 0, nt - 1}, got[2] = {-1, -1};
            for (int c = 0; c < 6; c++) {
                int t_i = near[c];
                if (t_i < 0 || t_i >= nt) continue;
                u64 t[4];
                submod_n(t, base, j->p_targ[t_i]);
                if (!pool_window(j, g, t)) continue;
                int o = (int)j->p_tid[t_i];
                for (int a = 0; a < arms; a++) if (pool_in_arm(j, o, a)) got[a] = o;
            }
            for (int a = 0; a < arms; a++) {
                if (!((alive >> a) & 1)) continue;
                int o = got[a];
                if (o < 0 || ((used[a][o >> 5] >> (o & 31)) & 1)) { alive &= ~(1 << a); continue; }
                used[a][o >> 5] |= 1u << (o & 31);
            }
            if (!alive) return 0;
        } else {
            for (int w = 0; w < POOL_WORDS; w++) mask[g][w] = 0;
            int any = 0;
            for (int o = 0; o < np; o++) {
                u64 t[4], u[4];
                mulmod(base, diff, j->p_kinv[o], 1);
                submod_n(t, base, j->p_s0[o]);
                const u64 Z[4] = {0, 0, 0, 0};
                u64 ns[4];
                submod_n(ns, Z, j->p_s0[o]);
                submod_n(u, base, ns);
                if (pool_window(j, g, t) || pool_window(j, g, u)) { mask[g][o >> 5] |= 1u << (o & 31); any = 1; }
            }
            if (!any) return 0;
        }
    }
    if (j->p_shared) return 1;
    for (int a = 0; a < arms; a++) if (pool_place(j, mask, a)) return 1;
    return 0;
}

/* ============================================================ the legacy lock: modes 5 to 8 */

/* The predicate of a mode-5 or mode-6 component: d = 2 (z0 - z1), then t = d + e for e = s0 and e = n - s0. */
template <typename P0, typename P1, typename PS, typename PN>
static int legacy_pass(P0 z0, P1 z1, PS s0, PN ns0, device const u64 *bound, device const u64 *floor_) {
    const u64 Z[4] = {0, 0, 0, 0};
    u64 diff[4], neg[4], d[4], t[4];
    submod_n(diff, z0, z1);
    submod_n(neg, Z, diff);
    submod_n(d, diff, neg);
    submod_n(t, d, ns0);
    if (length_window(t, bound, floor_)) return 1;
    submod_n(t, d, s0);
    return length_window(t, bound, floor_);
}

/* d = 2 (z0 - z1) mod n, for digests below n. */
template <typename P0, typename P1>
static void legacy_double(thread u64 *d, P0 z0, P1 z1) {
    const u64 Z[4] = {0, 0, 0, 0};
    u64 diff[4], neg[4];
    submod_n(diff, z0, z1);
    submod_n(neg, Z, diff);
    submod_n(d, diff, neg);
}

/* The sorted lookup of modes 7 and 8: x = n - d, the keys just below and just above x (wrapping around), t = key - x
 * must give T of exactly D bytes. Returns the key's id, or -1. */
template <typename PK, typename PI>
static int key_lookup(PK keys, PI kid, int nk, thread const u64 *d, device const u64 *bound, device const u64 *floor_) {
    const u64 Z[4] = {0, 0, 0, 0};
    u64 x[4];
    submod_n(x, Z, d);
    int lo = 0, hi = nk;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (le256(x, keys[mid])) hi = mid; else lo = mid + 1;
    }
    int below = lo == 0 ? nk - 1 : lo - 1, above = lo == nk ? 0 : lo;
    u64 t[4];
    submod_n(t, keys[below], x);
    if (length_window(t, bound, floor_)) return (int)kid[below];
    submod_n(t, keys[above], x);
    if (length_window(t, bound, floor_)) return (int)kid[above];
    return -1;
}

/* The subset of a rank, in lexicographic order of the positions: c[0] < c[1] < ... < c[P - 1], indices into pos. */
template <int P>
static void subset_unrank(device const SubJob *j, u64 r, thread int *c) {
    int x = 0, n = (int)j->n_ent;
    for (int i = 0; i < P; i++) {
        int left = P - 1 - i;
        while (1) {
            u64 b = j->binom[n - 1 - x][left];
            if (r < b) break;
            r -= b;
            x++;
        }
        c[i] = x++;
    }
}

/* The end of a try of modes 6 and 8, from the hash state at q: the blocks of post that every nonce of the job shares,
 * then for each nonce its own last blocks, the second hash and the predicate. A hit is (rank, (key id << 8) | nonce). */
static void subset_end(device const SubJob *j, thread const u32 *at_q, u64 rank, device atomic_uint *hit_cnt, device u64 *hits) {
    u32 st[8];
    for (int x = 0; x < 8; x++) st[x] = at_q[x];
    for (u32 o = 0; o < j->v_blk; o++) sha256_compress_kw(st, j->post_kw[o]);
    for (u32 v = 0; v < j->n_var; v++) {
        u32 sv[8];
        for (int x = 0; x < 8; x++) sv[x] = st[x];
        for (u32 o = 0; o < j->v_nblk; o++) sha256_compress_kw(sv, j->var_kw[v][o]);
        u64 z1[4];
        legacy_finish(sv, z1);
        int m = 0;
        if (j->n_keys) {
            u64 d[4];
            legacy_double(d, j->z0v[v], z1);
            m = key_lookup(j->keys, j->kid, (int)j->n_keys, d, j->bound, j->floor_);
        } else if (!legacy_pass(j->z0v[v], z1, j->s0, j->ns0, j->bound, j->floor_)) m = -1;
        if (m >= 0) QSB_REPORT(hit_cnt, hits, rank, ((u64)m << 8) | v);
    }
}

/* Modes 6 and 8, one rank a thread: from the hash state before the first deleted push, the blocks up to q gathered from
 * base, skipping the P deleted pushes; the rest are the shared words of post. */
template <int P>
static void subset_candidate(device const SubJob *j, u64 rank, device atomic_uint *hit_cnt, device u64 *hits) {
    int c[P];
    subset_unrank<P>(j, rank, c);
    u32 p[P];
    for (int i = 0; i < P; i++) p[i] = j->pos[c[i]];
    u32 st[8], w[16];
    for (int i = 0; i < 8; i++) st[i] = j->mid[c[0]][i];
    u32 m = j->mid_at[c[0]], bo = m - j->cofs;
    int k = 0;
    const u32 last_del = j->cofs + p[P - 1] - (P - 1) * SUB_PUSH;
    while (m < j->q) {
        if (last_del <= m) {
            sha256_compress_kw(st, j->full_kw[m >> 6]);
            m += 64;
            continue;
        }
        for (int wi = 0; wi < 16; wi++) {
            while (k < P && bo == p[k]) { bo += SUB_PUSH; k++; }
            if (k == P || p[k] >= bo + 4) {
                w[wi] = j->bw[bo & 3][bo >> 2];
                bo += 4;
                continue;
            }
            u32 v = 0;
            for (int b = 0; b < 4; b++) {
                while (k < P && bo == p[k]) { bo += SUB_PUSH; k++; }
                v = (v << 8) | j->base[bo++];
            }
            w[wi] = v;
        }
        sha256_compress(st, w);
        m += 64;
    }
    subset_end(j, st, rank, hit_cnt, hits);
}

/* Modes 6 and 8 with runs: `run` consecutive ranks a thread, each resumed from the first deletion that differs from
 * the rank before (search.cu's kernel_subset_runs). */
template <int P>
static void subset_runs(device const SubJob *j, u64 base, u32 count, u32 run, u64 first, device atomic_uint *hit_cnt,
                        device u64 *hits) {
    if (first >= count) return;
    u64 last = first + run < count ? first + run : count;
    int c[P];
    subset_unrank<P>(j, base + first, c);
    int dm[P];
    for (int k = 0; k < P; k++) dm[k] = (int)(j->cofs + j->pos[c[k]]) - k * SUB_PUSH;
    u32 S[P][8];
    u32 sb[P];
    for (int x = 0; x < 8; x++) S[0][x] = j->mid[c[0]][x];
    sb[0] = j->mid_at[c[0]];
    int j0 = 0;
    for (u64 r = first;;) {
        u32 st[8], w[16];
        for (int x = 0; x < 8; x++) st[x] = S[j0][x];
        u32 m = sb[j0];
        for (; m < j->q; m += 64) {
            for (int k = 0; k < P; k++)
                if (k >= j0 && (u32)dm[k] >= m && (u32)dm[k] < m + 64) {
                    for (int x = 0; x < 8; x++) S[k][x] = st[x];
                    sb[k] = m;
                }
            if (dm[P - 1] <= (int)m) {
                sha256_compress_kw(st, j->full_kw[m >> 6]);
                continue;
            }
            for (int wi = 0; wi < 16; wi++) {
                int at = (int)m + 4 * wi, n = 0, split = 0;
                for (int k = 0; k < P; k++) {
                    n += dm[k] <= at;
                    split |= dm[k] > at && dm[k] < at + 4;
                }
                if (!split) {
                    u32 bo = (u32)(at - (int)j->cofs + n * SUB_PUSH);
                    w[wi] = j->bw[bo & 3][bo >> 2];
                } else {
                    u32 v = 0;
                    for (int b = 0; b < 4; b++) {
                        int nb = 0;
                        for (int k = 0; k < P; k++) nb += dm[k] <= at + b;
                        v = (v << 8) | j->base[at + b - (int)j->cofs + nb * SUB_PUSH];
                    }
                    w[wi] = v;
                }
            }
            sha256_compress(st, w);
        }
        for (int k = 0; k < P; k++)
            if (k >= j0 && (u32)dm[k] >= j->q) {
                for (int x = 0; x < 8; x++) S[k][x] = st[x];
                sb[k] = j->q;
            }
        subset_end(j, st, base + r, hit_cnt, hits);
        if (++r == last) break;
        int i = P - 1;
        while (c[i] == (int)j->n_ent - P + i) i--;
        c[i]++;
        for (int k = 0; k < P; k++)
            if (k > i) c[k] = c[k - 1] + 1;
        for (int k = 0; k < P; k++)
            if (k >= i) dm[k] = (int)(j->cofs + j->pos[c[k]]) - k * SUB_PUSH;
        j0 = i;
    }
}

/* ============================================================ kernels */

/* What a launch passes besides the job and the hits: the first try, the tries, and for runs the ranks a thread. */
struct LaunchArgs { u64 base; u32 count; u32 run; };

kernel void kernel_pool(device const DevJob *job [[buffer(0)]], constant LaunchArgs &a [[buffer(1)]],
                        device atomic_uint *hit_cnt [[buffer(2)]], device u64 *hits [[buffer(3)]],
                        device const DigestKw *x2 [[buffer(4)]], uint idx [[thread_position_in_grid]]) {
    if (idx >= a.count) return;
    if (pool_candidate(job, x2, a.base + idx)) QSB_REPORT(hit_cnt, hits, a.base + idx, 1);
}

/* Mode 5 */
kernel void kernel_nonce(device const DevJob *j [[buffer(0)]], constant LaunchArgs &a [[buffer(1)]],
                         device atomic_uint *hit_cnt [[buffer(2)]], device u64 *hits [[buffer(3)]],
                         device const DigestKw *x2 [[buffer(4)]], uint idx [[thread_position_in_grid]]) {
    if (idx >= a.count) return;
    u32 seq = j->g_start + (u32)(a.base + idx);
    u64 z1[4], z0[4];
    gate_digest(j, x2, 0, 0, seq, z1);
    gate_digest(j, x2, 0, 1, seq, z0);
    if (legacy_pass(z0, z1, j->p_s0[0], j->p_s0[1], j->g_bound[0], j->g_floor[0])) QSB_REPORT(hit_cnt, hits, a.base + idx, 1);
}

/* Mode 7 */
kernel void kernel_nonce4(device const DevJob *j [[buffer(0)]], constant LaunchArgs &a [[buffer(1)]],
                          device atomic_uint *hit_cnt [[buffer(2)]], device u64 *hits [[buffer(3)]],
                          device const DigestKw *x2 [[buffer(4)]], uint idx [[thread_position_in_grid]]) {
    if (idx >= a.count) return;
    u32 seq = j->g_start + (u32)(a.base + idx);
    u64 z1[4], z0[4], d[4];
    gate_digest(j, x2, 0, 0, seq, z1);
    gate_digest(j, x2, 0, 1, seq, z0);
    legacy_double(d, z0, z1);
    int m = key_lookup(j->p_targ, j->p_tid, (int)j->p_ntarg, d, j->g_bound[0], j->g_floor[0]);
    if (m >= 0) QSB_REPORT(hit_cnt, hits, a.base + idx, (u64)m);
}

/* Modes 6 and 8: one kernel for each number of deletions P, as search.cu's templates are instantiated */
#define SUBSET_KERNELS(P)                                                                                           \
    kernel void kernel_subset_##P(device const SubJob *j [[buffer(0)]], constant LaunchArgs &a [[buffer(1)]],        \
                                  device atomic_uint *hit_cnt [[buffer(2)]], device u64 *hits [[buffer(3)]],         \
                                  uint idx [[thread_position_in_grid]]) {                                            \
        if (idx >= a.count) return;                                                                                 \
        subset_candidate<P>(j, a.base + idx, hit_cnt, hits);                                                        \
    }                                                                                                               \
    kernel void kernel_subset_runs_##P(device const SubJob *j [[buffer(0)]], constant LaunchArgs &a [[buffer(1)]],   \
                                       device atomic_uint *hit_cnt [[buffer(2)]], device u64 *hits [[buffer(3)]],    \
                                       uint idx [[thread_position_in_grid]]) {                                       \
        subset_runs<P>(j, a.base, a.count, a.run, (u64)idx * a.run, hit_cnt, hits);                                \
    }
SUBSET_KERNELS(1) SUBSET_KERNELS(2) SUBSET_KERNELS(3) SUBSET_KERNELS(4) SUBSET_KERNELS(5) SUBSET_KERNELS(6) SUBSET_KERNELS(7)

/* The layouts as the GPU sees them, in the order of metal_shim.h's lists: the size, then the offset of every field. */
#define OFF(f) (u64)((device const char *)&j->f - (device const char *)j)
kernel void layout_devjob(device const DevJob *j [[buffer(0)]], device u64 *out [[buffer(1)]], uint idx [[thread_position_in_grid]]) {
    if (idx != 0) return;
    out[0] = sizeof(DevJob);
    out[1] = OFF(mode); out[2] = OFF(g_count); out[3] = OFF(g_start); out[4] = OFF(g_floor);
    out[5] = OFF(p_n); out[6] = OFF(p_shared); out[7] = OFF(p_ntarg); out[8] = OFF(p_banked); out[9] = OFF(p_C);
    out[10] = OFF(p_B); out[11] = OFF(p_chain); out[12] = OFF(p_half); out[13] = OFF(p_ndig); out[14] = OFF(c_x);
    out[15] = OFF(c_y); out[16] = OFF(p_kinv); out[17] = OFF(p_s0); out[18] = OFF(p_targ); out[19] = OFF(p_tid);
    out[20] = OFF(g_blocks); out[21] = OFF(g_lock); out[22] = OFF(g_skip); out[23] = OFF(g_mid); out[24] = OFF(g_pre);
    out[25] = OFF(g_w); out[26] = OFF(g_bound); out[27] = OFF(o_on); out[28] = OFF(o_cat); out[29] = OFF(o_mid);
    out[30] = OFF(o_w);
}
kernel void layout_subjob(device const SubJob *j [[buffer(0)]], device u64 *out [[buffer(1)]], uint idx [[thread_position_in_grid]]) {
    if (idx != 0) return;
    out[0] = sizeof(SubJob);
    out[1] = OFF(z0); out[2] = OFF(bound); out[3] = OFF(floor_); out[4] = OFF(s0); out[5] = OFF(ns0);
    out[6] = OFF(n_keys); out[7] = OFF(keys); out[8] = OFF(kid); out[9] = OFF(n_ent); out[10] = OFF(picks);
    out[11] = OFF(base_len); out[12] = OFF(cofs); out[13] = OFF(q); out[14] = OFF(n_post); out[15] = OFF(pos);
    out[16] = OFF(mid); out[17] = OFF(mid_at); out[18] = OFF(binom); out[19] = OFF(base); out[20] = OFF(post);
    out[21] = OFF(post_kw); out[22] = OFF(n_var); out[23] = OFF(v_blk); out[24] = OFF(v_nblk); out[25] = OFF(z0v);
    out[26] = OFF(var_post); out[27] = OFF(var_kw); out[28] = OFF(bw); out[29] = OFF(full_kw);
}
#undef OFF
