/* metal_shim.h: lets the host code of search.cu run on an Apple GPU through Metal (search_metal).
 *
 * search_metal.cpp includes this header, then search.cu with QSB_HOST_BUILD, so search.cu's host code compiles as for
 * the CPU build and reads every job as it does. This header takes the place of host_shim.h (it defines the same include guard) and changes two things:
 *   - device memory is Metal buffers in shared storage (metal_runtime.mm): on Apple silicon the CPU and the GPU use the
 *     same memory, so cudaMemcpy is memcpy into the buffer;
 *   - QSB_LAUNCH runs the kernel of the same name in search.metal on the GPU, for every mode, 4 to 8.
 * Before a kernel's first launch, the GPU's layout of its job (the size and the offset of every field) is compared
 * with the host's, and the run stops if any differs.
 */
#ifndef QSB_HOST_SHIM_H
#define QSB_HOST_SHIM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <vector>

/* As in host_shim.h: search.cu's kernels are still compiled as C++ functions, never called. */
#define __device__
#define __global__
#define __constant__ static const
#define __forceinline__ inline
#define __noinline__ __attribute__((noinline))

static inline uint64_t __umul64hi(uint64_t a, uint64_t b) { return (uint64_t)(((unsigned __int128)a * b) >> 64); }

struct qsb_dim { unsigned x; };
static thread_local qsb_dim blockIdx, threadIdx, blockDim;
static int qsb_host_threads = 1;             /* set from --threads by search.cu's main; the GPU does not use it */

/* ---- metal_runtime.mm */
extern "C" {
void *qsb_mtl_alloc(size_t n);
void qsb_mtl_free(void *p);
void qsb_mtl_check_layout(const char *probe, const char *what, const uint64_t *host, int n);
void qsb_mtl_launch(const char *kernel, const void *job, uint64_t base, uint32_t count, uint32_t run, uint32_t threads,
                    uint32_t *hit_cnt, uint64_t *hits, const void *aux, uint64_t end);
void qsb_mtl_before_write(const void *p);
}

/* ---- the CUDA runtime calls the solver makes */
typedef int cudaError_t;
enum { cudaSuccess = 0, cudaMemcpyHostToDevice = 1, cudaMemcpyDeviceToHost = 2, cudaLimitStackSize = 0 };
static inline cudaError_t cudaMalloc(void **p, size_t n) { *p = qsb_mtl_alloc(n ? n : 1); return *p ? cudaSuccess : 2; }
static inline cudaError_t cudaFree(void *p) { qsb_mtl_free(p); return cudaSuccess; }
static inline cudaError_t cudaMemcpy(void *dst, const void *src, size_t n, int kind) {
    if (kind == cudaMemcpyHostToDevice) qsb_mtl_before_write(dst);
    memcpy(dst, src, n);
    return cudaSuccess;
}
static inline cudaError_t cudaDeviceSynchronize() { return cudaSuccess; }   /* every launch waits for the GPU */
static inline cudaError_t cudaGetLastError() { return cudaSuccess; }        /* a GPU error stops the run in the launch */
static inline cudaError_t cudaSetDevice(int) { return cudaSuccess; }
static inline cudaError_t cudaDeviceSetLimit(int, size_t) { return cudaSuccess; }
static inline const char *cudaGetErrorString(cudaError_t) { return "Metal build"; }
static inline uint32_t atomicAdd(uint32_t *p, uint32_t v) { return __sync_fetch_and_add(p, v); }

/* ---- launches: QSB_LAUNCH(kernel, grid, block, ...) calls qsb_launch_<kernel>(...); grid and block are CUDA's */
#define QSB_LAUNCH(kernel, grid, block, ...) qsb_launch_##kernel(__VA_ARGS__)

template <class J> static void qsb_check_devjob() {
    static int done = 0;
    if (done) return;
    const uint64_t host[] = {
        sizeof(J), offsetof(J, mode), offsetof(J, g_count), offsetof(J, g_start), offsetof(J, g_floor),
        offsetof(J, p_n), offsetof(J, p_shared), offsetof(J, p_ntarg), offsetof(J, p_banked), offsetof(J, p_C),
        offsetof(J, p_B), offsetof(J, p_chain), offsetof(J, p_half), offsetof(J, p_ndig), offsetof(J, c_x),
        offsetof(J, c_y), offsetof(J, p_kinv), offsetof(J, p_s0), offsetof(J, p_targ), offsetof(J, p_tid),
        offsetof(J, g_blocks), offsetof(J, g_lock), offsetof(J, g_skip), offsetof(J, g_mid), offsetof(J, g_pre),
        offsetof(J, g_w), offsetof(J, g_bound), offsetof(J, o_on), offsetof(J, o_cat), offsetof(J, o_mid),
        offsetof(J, o_w)};
    qsb_mtl_check_layout("layout_devjob", "DevJob", host, (int)(sizeof(host) / sizeof(host[0])));
    done = 1;
}

template <class J> static void qsb_check_subjob() {
    static int done = 0;
    if (done) return;
    const uint64_t host[] = {
        sizeof(J), offsetof(J, z0), offsetof(J, bound), offsetof(J, floor_), offsetof(J, s0), offsetof(J, ns0),
        offsetof(J, n_keys), offsetof(J, keys), offsetof(J, kid), offsetof(J, n_ent), offsetof(J, picks),
        offsetof(J, base_len), offsetof(J, cofs), offsetof(J, q), offsetof(J, n_post), offsetof(J, pos),
        offsetof(J, mid), offsetof(J, mid_at), offsetof(J, binom), offsetof(J, base), offsetof(J, post),
        offsetof(J, post_kw), offsetof(J, n_var), offsetof(J, v_blk), offsetof(J, v_nblk), offsetof(J, z0v),
        offsetof(J, var_post), offsetof(J, var_kw), offsetof(J, bw), offsetof(J, full_kw)};
    qsb_mtl_check_layout("layout_subjob", "SubJob", host, (int)(sizeof(host) / sizeof(host[0])));
    done = 1;
}

/* K + W of each digest's second block, for search.metal's gate_digest (its struct DigestKw): made when no byte of the
 * lock lies in that block, so that it is the same for every try. ok is 0 where it is not made. */
struct QsbDigestKw { uint32_t ok[10][8]; uint32_t kw[10][8][64]; };

static inline uint32_t qsb_ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

template <class J> static const QsbDigestKw *qsb_digest_kw(const J *job) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    static QsbDigestKw *x2 = NULL;
    if (!x2) x2 = (QsbDigestKw *)qsb_mtl_alloc(sizeof(QsbDigestKw));
    if (!x2) { fprintf(stderr, "search: Metal: out of memory\n"); exit(3); }
    static_assert(sizeof(job->g_w) == sizeof(uint32_t) * 10 * 8 * 32, "QsbDigestKw follows DevJob's tables");
    for (int g = 0; g < 10; g++)
        for (int d = 0; d < 8; d++) {
            x2->ok[g][d] = job->g_blocks[g][d] == 2 && job->g_lock[g][d] + (job->o_on ? 32 : 4) <= 64;
            if (!x2->ok[g][d]) continue;
            uint32_t w[64];
            for (int i = 0; i < 16; i++) w[i] = job->g_w[g][d][16 + i];
            for (int i = 16; i < 64; i++) {
                uint32_t a = w[i - 15], b = w[i - 2];
                w[i] = w[i - 16] + (qsb_ror(a, 7) ^ qsb_ror(a, 18) ^ (a >> 3)) + w[i - 7] + (qsb_ror(b, 17) ^ qsb_ror(b, 19) ^ (b >> 10));
            }
            for (int i = 0; i < 64; i++) x2->kw[g][d][i] = K[i] + w[i];
        }
    return x2;
}

/* modes 4, 5 and 7: a thread a try. The digests' second blocks are made again at every launch, since the job may change
 * between launches (the next job file): 80 schedules, a few microseconds. */
template <class J> static void qsb_launch_kernel_pool(J *job, uint64_t base, uint32_t count, uint32_t *hit_cnt, uint64_t *hits) {
    qsb_check_devjob<J>();
    qsb_mtl_launch("kernel_pool", job, base, count, 1, count, hit_cnt, hits, qsb_digest_kw(job), 0);
}
template <class J> static void qsb_launch_kernel_nonce(J *job, uint64_t base, uint32_t count, uint32_t *hit_cnt, uint64_t *hits) {
    qsb_check_devjob<J>();
    qsb_mtl_launch("kernel_nonce", job, base, count, 1, count, hit_cnt, hits, qsb_digest_kw(job), 0);
}
template <class J> static void qsb_launch_kernel_nonce4(J *job, uint64_t base, uint32_t count, uint32_t *hit_cnt, uint64_t *hits) {
    qsb_check_devjob<J>();
    qsb_mtl_launch("kernel_nonce4", job, base, count, 1, count, hit_cnt, hits, qsb_digest_kw(job), 0);
}

/* modes 6 and 8: search.cu's template kernels kernel_subset<P> and kernel_subset_runs<P> are search.metal's
 * kernel_subset_P and kernel_subset_runs_P */
template <int P, class J> static void qsb_launch_kernel_subset(J *job, uint64_t base, uint32_t count, uint32_t *hit_cnt, uint64_t *hits) {
    qsb_check_subjob<J>();
    char name[32];
    snprintf(name, sizeof name, "kernel_subset_%d", P);
    qsb_mtl_launch(name, job, base, count, 1, count, hit_cnt, hits, NULL, 0);
}
template <int P, class J> static void qsb_launch_kernel_subset_runs(J *job, uint64_t base, uint32_t count, uint32_t run,
                                                                   uint32_t *hit_cnt, uint64_t *hits) {
    qsb_check_subjob<J>();
    char name[32];
    snprintf(name, sizeof name, "kernel_subset_runs_%d", P);
    qsb_mtl_launch(name, job, base, count, run, (count + run - 1) / run, hit_cnt, hits, NULL, job->binom[job->n_ent][job->picks]);
}

#endif
