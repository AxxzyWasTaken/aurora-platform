#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/userfaultfd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#if defined(__has_include)
#if __has_include(<vulkan/vk_icd.h>)
#include <vulkan/vk_icd.h>
#endif
#endif

#ifndef VK_VERSION_1_4
typedef VkMemoryMapInfoKHR VkMemoryMapInfo;
typedef VkMemoryUnmapInfoKHR VkMemoryUnmapInfo;
typedef PFN_vkMapMemory2KHR PFN_vkMapMemory2;
typedef PFN_vkUnmapMemory2KHR PFN_vkUnmapMemory2;
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#ifndef UFFD_USER_MODE_ONLY
#define UFFD_USER_MODE_ONLY 1
#endif
#ifndef UFFD_FEATURE_WP_ASYNC
#define UFFD_FEATURE_WP_ASYNC (1ULL << 15)
#endif

static void *real_lib = NULL;
static PFN_vkGetInstanceProcAddr real_gipa = NULL;
static PFN_vkGetInstanceProcAddr real_gpdpa = NULL;
static VkResult (*real_negotiate)(uint32_t *) = NULL;
static pthread_once_t init_once = PTHREAD_ONCE_INIT;

static size_t g_page_size = 16384;
static size_t g_min_promote_size = 64 * 1024;
static int g_debug = 0;
static int g_stats = 0;

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void ensure_init(void) {
    const char *path = getenv("EGPU_SHADOW_REAL_ICD");
    if (!path || !*path) {
        if (access("/opt/nvidia-620/lib/libGLX_nvidia.so.0", R_OK) == 0)
            path = "/opt/nvidia-620/lib/libGLX_nvidia.so.0";
        else if (access("/usr/lib/libGLX_nvidia.so.0", R_OK) == 0)
            path = "/usr/lib/libGLX_nvidia.so.0";
        else if (access("/usr/lib64/libGLX_nvidia.so.0", R_OK) == 0)
            path = "/usr/lib64/libGLX_nvidia.so.0";
        else
            path = "libGLX_nvidia.so.0";
    }
    const char *ms = getenv("EGPU_SHADOW_MIN_SIZE");
    if (ms && *ms) g_min_promote_size = strtoull(ms, NULL, 0);
    const char *dbg = getenv("EGPU_SHADOW_DEBUG");
    if (dbg && *dbg) g_debug = atoi(dbg);
    const char *st = getenv("EGPU_SHADOW_STATS");
    if (st && *st) g_stats = atoi(st);

    g_page_size = (size_t)sysconf(_SC_PAGESIZE);
    real_lib = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
    if (!real_lib) {
        fprintf(stderr, "[egpu-shadow] dlopen(%s) failed: %s\n", path, dlerror());
        return;
    }
    real_gipa = (PFN_vkGetInstanceProcAddr)dlsym(real_lib, "vk_icdGetInstanceProcAddr");
    real_gpdpa = (PFN_vkGetInstanceProcAddr)dlsym(real_lib, "vk_icdGetPhysicalDeviceProcAddr");
    real_negotiate = dlsym(real_lib, "vk_icdNegotiateLoaderICDInterfaceVersion");
    if (g_debug || g_stats)
        fprintf(stderr, "[egpu-shadow] v7 loaded %s (page=%zu min_size=%zu stats=%d)\n",
                path, g_page_size, g_min_promote_size, g_stats);
}

#define MAX_SHADOWS 2048
#define MAX_QUEUES 64
#define RING_SIZE 256
#define MAX_SCAN_REGIONS 2048
#define COPY_COALESCE_GAP 512

/* 4 GiB contiguous virtual shadow arena (PROT_NONE, zero physical RAM) */
#define ARENA_GRAN_SHIFT 16
#define ARENA_GRAN (1ULL << ARENA_GRAN_SHIFT) /* 64 KiB */
#define ARENA_SIZE (4ULL << 30)               /* 4 GiB */
#define ARENA_CHUNKS (ARENA_SIZE >> ARENA_GRAN_SHIFT) /* 65536 */
#define MAX_ARENA_SPANS (MAX_SHADOWS + 32)

typedef struct {
    size_t offset;
    size_t len;
} ArenaSpan;

typedef struct {
    VkBuffer src;
    VkBuffer dst;
    VkBufferCopy region;
} PendingCopy;

typedef struct {
    VkDeviceMemory real_mem;
    VkDeviceMemory staging_mem;
    VkBuffer real_buf;
    VkBuffer staging_buf;
    void *staging_ptr;
    void *shadow_ptr;
    uint64_t *page_inited;
    size_t alloc_size;
    size_t map_size;
    size_t arena_off;
    size_t arena_len;
    _Atomic bool in_use;
    bool reserved;
    bool in_arena;
    bool is_mapped;
    bool ever_mapped;
    bool needs_final_scan;
} ShadowAlloc;

typedef struct DeviceState {
    VkDevice device;
    VkPhysicalDevice phys_dev;
    PFN_vkGetDeviceProcAddr gdpa;
    PFN_vkDestroyDevice DestroyDevice;
    PFN_vkGetDeviceQueue GetDeviceQueue;
    PFN_vkGetDeviceQueue2 GetDeviceQueue2;
    PFN_vkAllocateMemory AllocateMemory;
    PFN_vkFreeMemory FreeMemory;
    PFN_vkMapMemory MapMemory;
    PFN_vkMapMemory2 MapMemory2;
    PFN_vkUnmapMemory UnmapMemory;
    PFN_vkUnmapMemory2 UnmapMemory2;
    PFN_vkFlushMappedMemoryRanges FlushMappedMemoryRanges;
    PFN_vkInvalidateMappedMemoryRanges InvalidateMappedMemoryRanges;
    PFN_vkQueueSubmit QueueSubmit;
    PFN_vkQueueSubmit2 QueueSubmit2;
    PFN_vkCreateBuffer CreateBuffer;
    PFN_vkDestroyBuffer DestroyBuffer;
    PFN_vkBindBufferMemory BindBufferMemory;
    PFN_vkCreateCommandPool CreateCommandPool;
    PFN_vkDestroyCommandPool DestroyCommandPool;
    PFN_vkAllocateCommandBuffers AllocateCommandBuffers;
    PFN_vkBeginCommandBuffer BeginCommandBuffer;
    PFN_vkEndCommandBuffer EndCommandBuffer;
    PFN_vkResetCommandBuffer ResetCommandBuffer;
    PFN_vkCmdCopyBuffer CmdCopyBuffer;
    PFN_vkCmdPipelineBarrier CmdPipelineBarrier;
    PFN_vkCreateSemaphore CreateSemaphore;
    PFN_vkDestroySemaphore DestroySemaphore;
    PFN_vkWaitSemaphores WaitSemaphores;
    PFN_vkGetSemaphoreCounterValue GetSemaphoreCounterValue;
    PFN_vkDeviceWaitIdle DeviceWaitIdle;
    PFN_vkQueueWaitIdle QueueWaitIdle;

    int vram_mtype;
    int upload_mtype;
    int sys_cached_mtype;

    int uffd;
    int pagemap_fd;
    bool uffd_ok;

    /* Contiguous virtual arena so all shadow allocs coalesce into 1 PAGEMAP_SCAN ioctl */
    void *arena_base;
    void *arena_raw;
    size_t arena_raw_size;
    size_t arena_gran;
    _Atomic int16_t *arena_slot; /* ARENA_CHUNKS entries -> ShadowAlloc index or -1 */
    ArenaSpan free_spans[MAX_ARENA_SPANS];
    int free_span_count;

    /* Dedicated private DMA queue (zero app waitSemaphores -> deadlock-free!) */
    VkQueue dma_queue;
    uint32_t dma_family;
    bool dma_ready;
    VkCommandPool dma_pool;
    VkCommandBuffer dma_cmds[RING_SIZE];
    uint64_t dma_slot_val[RING_SIZE];
    VkSemaphore dma_tl_sem;
    uint64_t dma_tl_val;
    _Atomic uint64_t dma_completed_tl;
    uint32_t dma_ring_idx;

    /* Persistent scratch arrays guarded by submit_lock (zero malloc/realloc per submit) */
    struct page_region *scratch_regions;
    PendingCopy *scratch_copies;
    size_t scratch_copy_cap;
    VkBufferCopy *scratch_regs;
    size_t scratch_reg_cap;

    pthread_mutex_t lock;
    pthread_mutex_t submit_lock;
    ShadowAlloc shadows[MAX_SHADOWS];
    int shadow_count;
    VkQueue known_queues[MAX_QUEUES];
    _Atomic int queue_count;

    uint64_t total_promoted_bytes;
    uint64_t total_dma_bytes;
    uint64_t total_scanned_bytes;
    uint64_t total_dma_submits;
    uint64_t total_dma_regions;

    /* Stats counters (only sampled when EGPU_SHADOW_STATS=1, guarded by submit_lock) */
    uint64_t st_last_print_ns;
    uint64_t st_submits;
    uint64_t st_dirty_submits;
    uint64_t st_ioctls;
    uint64_t st_scan_ns;
    uint64_t st_diff_ns;
    uint64_t st_dma_submit_ns;
    uint64_t st_app_submit_ns;
    uint64_t st_max_flush_ns;
    uint64_t st_scan_bytes;
    uint64_t st_dma_bytes;
    uint64_t st_ring_waits;
    uint64_t st_tl_queries;

    struct DeviceState *next;
} DeviceState;

static pthread_mutex_t g_dev_lock = PTHREAD_MUTEX_INITIALIZER;
static DeviceState *g_devs = NULL;
static _Atomic(DeviceState *) g_single_dev = NULL;

static void update_single_dev_locked(void) {
    if (g_devs && !g_devs->next)
        atomic_store_explicit(&g_single_dev, g_devs, memory_order_release);
    else
        atomic_store_explicit(&g_single_dev, NULL, memory_order_release);
}

static inline DeviceState *find_dev(VkDevice dev) {
    DeviceState *s = atomic_load_explicit(&g_single_dev, memory_order_acquire);
    if (s && s->device == dev) return s;
    pthread_mutex_lock(&g_dev_lock);
    for (DeviceState *d = g_devs; d; d = d->next) {
        if (d->device == dev) {
            pthread_mutex_unlock(&g_dev_lock);
            return d;
        }
    }
    pthread_mutex_unlock(&g_dev_lock);
    return NULL;
}

static inline DeviceState *find_dev_by_queue(VkQueue q) {
    DeviceState *s = atomic_load_explicit(&g_single_dev, memory_order_acquire);
    if (s) {
        int qc = atomic_load_explicit(&s->queue_count, memory_order_acquire);
        for (int i = 0; i < qc; i++) {
            if (s->known_queues[i] == q) return s;
        }
    }
    pthread_mutex_lock(&g_dev_lock);
    for (DeviceState *d = g_devs; d; d = d->next) {
        pthread_mutex_lock(&d->lock);
        int qc = atomic_load_explicit(&d->queue_count, memory_order_relaxed);
        for (int i = 0; i < qc; i++) {
            if (d->known_queues[i] == q) {
                pthread_mutex_unlock(&d->lock);
                pthread_mutex_unlock(&g_dev_lock);
                return d;
            }
        }
        pthread_mutex_unlock(&d->lock);
    }
    pthread_mutex_unlock(&g_dev_lock);
    return NULL;
}

static void init_arena(DeviceState *ds) {
    size_t gran = (g_page_size > ARENA_GRAN) ? g_page_size : ARENA_GRAN;
    ds->arena_gran = gran;
    ds->arena_raw_size = ARENA_SIZE + gran;
    void *raw = mmap(NULL, ds->arena_raw_size, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) return;
    uintptr_t aligned = ((uintptr_t)raw + gran - 1) & ~(gran - 1);
    _Atomic int16_t *slots = malloc(ARENA_CHUNKS * sizeof(_Atomic int16_t));
    if (!slots) {
        munmap(raw, ds->arena_raw_size);
        return;
    }
    for (size_t i = 0; i < ARENA_CHUNKS; i++)
        atomic_init(&slots[i], (int16_t)-1);
    ds->arena_raw = raw;
    ds->arena_base = (void *)aligned;
    ds->arena_slot = slots;
    ds->free_spans[0] = (ArenaSpan){ .offset = 0, .len = ARENA_SIZE };
    ds->free_span_count = 1;
}

static void destroy_arena(DeviceState *ds) {
    if (ds->arena_raw) {
        munmap(ds->arena_raw, ds->arena_raw_size);
        ds->arena_raw = NULL;
        ds->arena_base = NULL;
    }
    free(ds->arena_slot);
    ds->arena_slot = NULL;
}

static bool arena_alloc_locked(DeviceState *ds, size_t len, size_t *out_off) {
    if (!ds->arena_base) return false;
    for (int i = 0; i < ds->free_span_count; i++) {
        if (ds->free_spans[i].len >= len) {
            *out_off = ds->free_spans[i].offset;
            ds->free_spans[i].offset += len;
            ds->free_spans[i].len -= len;
            if (ds->free_spans[i].len == 0) {
                memmove(&ds->free_spans[i], &ds->free_spans[i + 1],
                        (size_t)(ds->free_span_count - i - 1) * sizeof(ArenaSpan));
                ds->free_span_count--;
            }
            return true;
        }
    }
    return false;
}

static void arena_free_locked(DeviceState *ds, size_t off, size_t len) {
    if (!ds->arena_base || len == 0) return;
    int pos = 0;
    while (pos < ds->free_span_count && ds->free_spans[pos].offset < off) pos++;
    if (ds->free_span_count < MAX_ARENA_SPANS) {
        memmove(&ds->free_spans[pos + 1], &ds->free_spans[pos],
                (size_t)(ds->free_span_count - pos) * sizeof(ArenaSpan));
        ds->free_spans[pos] = (ArenaSpan){ .offset = off, .len = len };
        ds->free_span_count++;
    }
    /* Coalesce with next */
    if (pos + 1 < ds->free_span_count &&
        ds->free_spans[pos].offset + ds->free_spans[pos].len == ds->free_spans[pos + 1].offset) {
        ds->free_spans[pos].len += ds->free_spans[pos + 1].len;
        memmove(&ds->free_spans[pos + 1], &ds->free_spans[pos + 2],
                (size_t)(ds->free_span_count - pos - 2) * sizeof(ArenaSpan));
        ds->free_span_count--;
    }
    /* Coalesce with prev */
    if (pos > 0 &&
        ds->free_spans[pos - 1].offset + ds->free_spans[pos - 1].len == ds->free_spans[pos].offset) {
        ds->free_spans[pos - 1].len += ds->free_spans[pos].len;
        memmove(&ds->free_spans[pos], &ds->free_spans[pos + 1],
                (size_t)(ds->free_span_count - pos - 1) * sizeof(ArenaSpan));
        ds->free_span_count--;
    }
}

static void init_uffd(DeviceState *ds) {
    ds->uffd = -1;
    ds->pagemap_fd = -1;
    ds->uffd_ok = false;

    int uffd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    if (uffd < 0) return;
    struct uffdio_api api = { .api = UFFD_API, .features = UFFD_FEATURE_WP_ASYNC };
    if (ioctl(uffd, UFFDIO_API, &api) < 0 || !(api.features & UFFD_FEATURE_WP_ASYNC)) {
        close(uffd);
        return;
    }
    int pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (pm < 0) {
        close(uffd);
        return;
    }
    ds->uffd = uffd;
    ds->pagemap_fd = pm;
    ds->uffd_ok = true;
}

static uint64_t push_copy(DeviceState *ds, size_t *cnt,
                          VkBuffer src, VkBuffer dst, size_t off, size_t len) {
    if (len == 0) return 0;
    if (*cnt > 0) {
        PendingCopy *prev = &ds->scratch_copies[*cnt - 1];
        if (prev->src == src && prev->dst == dst) {
            VkDeviceSize prev_start = prev->region.srcOffset;
            VkDeviceSize prev_end = prev_start + prev->region.size;
            if (off >= prev_start && off <= prev_end + COPY_COALESCE_GAP) {
                VkDeviceSize new_end = off + len;
                if (new_end > prev_end) {
                    uint64_t added = (uint64_t)(new_end - prev_end);
                    prev->region.size = new_end - prev_start;
                    return added;
                }
                return 0;
            }
        }
    }
    if (*cnt == ds->scratch_copy_cap) {
        size_t ncap = ds->scratch_copy_cap ? (ds->scratch_copy_cap * 2) : 256;
        PendingCopy *nc = realloc(ds->scratch_copies, ncap * sizeof(PendingCopy));
        if (!nc) return 0;
        ds->scratch_copies = nc;
        ds->scratch_copy_cap = ncap;
    }
    ds->scratch_copies[(*cnt)++] = (PendingCopy){
        .src = src,
        .dst = dst,
        .region = { .srcOffset = off, .dstOffset = off, .size = len },
    };
    return (uint64_t)len;
}

static inline bool chunk64_equal(const uint8_t *a, const uint8_t *b) {
#if defined(__aarch64__)
    uint8x16_t d0 = veorq_u8(vld1q_u8(a + 0),  vld1q_u8(b + 0));
    uint8x16_t d1 = veorq_u8(vld1q_u8(a + 16), vld1q_u8(b + 16));
    uint8x16_t d2 = veorq_u8(vld1q_u8(a + 32), vld1q_u8(b + 32));
    uint8x16_t d3 = veorq_u8(vld1q_u8(a + 48), vld1q_u8(b + 48));
    uint8x16_t acc = vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3));
    return vmaxvq_u32(vreinterpretq_u32_u8(acc)) == 0;
#else
    uint64_t acc = 0;
    for (size_t i = 0; i < 64; i += 8) {
        uint64_t va, vb;
        memcpy(&va, a + i, 8);
        memcpy(&vb, b + i, 8);
        acc |= (va ^ vb);
    }
    return acc == 0;
#endif
}

/*
 * First-touch page upload: NVIDIA VRAM is NOT zero-initialized, so we ALWAYS
 * memcpy + DMA-copy the ENTIRE page once to overwrite any stale VRAM bytes.
 */
static void diff_first_touch_page(DeviceState *ds, ShadowAlloc *sa,
                                  size_t off, size_t len,
                                  size_t *copy_cnt, uint64_t *dma_bytes) {
    const uint8_t *src = (const uint8_t *)sa->shadow_ptr + off;
    uint8_t *dst = (uint8_t *)sa->staging_ptr + off;

    memcpy(dst, src, len);
    *dma_bytes += push_copy(ds, copy_cnt, sa->staging_buf, sa->real_buf, off, len);
}

/*
 * NEON-accelerated sub-page diff on an already-initialized dirty page.
 * Compares shadow_ptr vs staging_ptr in 64-byte unrolled NEON chunks with
 * 64-bit boundary refinement. Only called for pages returned by PAGEMAP_SCAN.
 */
static bool diff_initialized_page(DeviceState *ds, ShadowAlloc *sa,
                                  size_t off, size_t len,
                                  size_t *copy_cnt, uint64_t *dma_bytes) {
    const uint8_t *src = (const uint8_t *)sa->shadow_ptr + off;
    uint8_t *dst = (uint8_t *)sa->staging_ptr + off;
    bool any_dirty = false;
    size_t pos = 0;

    while (pos < len) {
        while (pos + 64 <= len && chunk64_equal(src + pos, dst + pos))
            pos += 64;
        if (pos >= len) break;

        size_t scan_lim = (pos + 64 <= len) ? (pos + 64) : len;
        if (pos + 64 > len && memcmp(src + pos, dst + pos, len - pos) == 0)
            break;

        size_t dstart = pos;
        while (dstart + 8 <= scan_lim) {
            uint64_t ws, wd;
            memcpy(&ws, src + dstart, 8);
            memcpy(&wd, dst + dstart, 8);
            if (ws != wd) break;
            dstart += 8;
        }
        while (dstart < scan_lim && src[dstart] == dst[dstart]) dstart++;
        if (dstart >= scan_lim) {
            pos = scan_lim;
            continue;
        }

        size_t dend = scan_lim;
        while (dend + 64 <= len && !chunk64_equal(src + dend, dst + dend))
            dend += 64;
        if (dend < len && dend + 64 > len && memcmp(src + dend, dst + dend, len - dend) != 0)
            dend = len;
        size_t orig_dend = dend;

        while (dend >= dstart + 8) {
            uint64_t ws, wd;
            memcpy(&ws, src + dend - 8, 8);
            memcpy(&wd, dst + dend - 8, 8);
            if (ws != wd) break;
            dend -= 8;
        }
        while (dend > dstart && src[dend - 1] == dst[dend - 1]) dend--;

        if (dend <= dstart) {
            pos = orig_dend;
            continue;
        }

        size_t astart = dstart & ~(size_t)3;
        size_t aend = (dend + 3) & ~(size_t)3;
        if (aend > len) aend = len;
        size_t alen = aend - astart;

        memcpy(dst + astart, src + astart, alen);
        *dma_bytes += push_copy(ds, copy_cnt, sa->staging_buf, sa->real_buf, off + astart, alen);
        any_dirty = true;
        pos = (orig_dend > aend) ? orig_dend : aend;
    }
    return any_dirty;
}

static bool diff_and_stage_page(DeviceState *ds, ShadowAlloc *sa, size_t page_idx,
                                size_t *copy_cnt, uint64_t *dma_bytes, uint64_t *scan_bytes) {
    size_t ps = g_page_size;
    size_t off = page_idx * ps;
    if (off >= sa->alloc_size) return false;
    size_t len = ps;
    if (off + len > sa->alloc_size) len = sa->alloc_size - off;
    *scan_bytes += len;

    size_t word = page_idx >> 6;
    uint64_t bit = 1ULL << (page_idx & 63);
    if (!(sa->page_inited[word] & bit)) {
        sa->page_inited[word] |= bit;
        diff_first_touch_page(ds, sa, off, len, copy_cnt, dma_bytes);
        return true;
    }
    return diff_initialized_page(ds, sa, off, len, copy_cnt, dma_bytes);
}

static void diff_and_stage_range(DeviceState *ds, ShadowAlloc *sa,
                                 size_t off, size_t len,
                                 size_t *copy_cnt, uint64_t *dma_bytes, uint64_t *scan_bytes) {
    size_t ps = g_page_size;
    size_t p_start = off / ps;
    size_t p_end = (off + len + ps - 1) / ps;
    size_t max_pages = (sa->alloc_size + ps - 1) / ps;
    if (p_end > max_pages) p_end = max_pages;

    for (size_t p = p_start; p < p_end; p++)
        diff_and_stage_page(ds, sa, p, copy_cnt, dma_bytes, scan_bytes);
}

static inline void update_dma_completed(DeviceState *ds, uint64_t val) {
    uint64_t cur = atomic_load_explicit(&ds->dma_completed_tl, memory_order_relaxed);
    while (val > cur &&
           !atomic_compare_exchange_weak_explicit(&ds->dma_completed_tl, &cur, val,
                                                  memory_order_release, memory_order_relaxed)) {
    }
}

static inline uint64_t query_dma_completed(DeviceState *ds, bool count_stats) {
    uint64_t cur = atomic_load_explicit(&ds->dma_completed_tl, memory_order_acquire);
    if (!ds->GetSemaphoreCounterValue) return cur;
    uint64_t live = 0;
    if (count_stats && g_stats) ds->st_tl_queries++;
    if (ds->GetSemaphoreCounterValue(ds->device, ds->dma_tl_sem, &live) == VK_SUCCESS && live > cur) {
        update_dma_completed(ds, live);
        return live;
    }
    return cur;
}

/*
 * Wait for DMA timeline semaphore to reach `need`, avoiding vkWaitSemaphores
 * (which spins in clock_gettime inside libnvidia-eglcore.so) whenever the
 * cached completed counter or a single vkGetSemaphoreCounterValue confirms completion.
 */
static void wait_dma_tl(DeviceState *ds, uint64_t need, bool count_ring_wait, bool count_stats) {
    if (need == 0) return;
    if (need <= atomic_load_explicit(&ds->dma_completed_tl, memory_order_acquire))
        return;

    if (need <= query_dma_completed(ds, count_stats))
        return;

    if (count_ring_wait && count_stats && g_stats) ds->st_ring_waits++;
    VkSemaphoreWaitInfo wi = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO,
        .semaphoreCount = 1,
        .pSemaphores = &ds->dma_tl_sem,
        .pValues = &need,
    };
    ds->WaitSemaphores(ds->device, &wi, UINT64_MAX);
    update_dma_completed(ds, need);
}

static void maybe_print_stats_locked(DeviceState *ds, uint64_t now) {
    if (!g_stats) return;
    if (ds->st_last_print_ns == 0) {
        ds->st_last_print_ns = now;
        return;
    }
    uint64_t elapsed = now - ds->st_last_print_ns;
    if (elapsed < 2000000000ULL) return;
    double sec = (double)elapsed * 1e-9;
    double sub_s = ds->st_submits / sec;
    double avg_scan_us = ds->st_submits ? (ds->st_scan_ns / 1000.0) / ds->st_submits : 0.0;
    double avg_diff_us = ds->st_submits ? (ds->st_diff_ns / 1000.0) / ds->st_submits : 0.0;
    double avg_dma_us = ds->st_dirty_submits ? (ds->st_dma_submit_ns / 1000.0) / ds->st_dirty_submits : 0.0;
    double avg_app_us = ds->st_submits ? (ds->st_app_submit_ns / 1000.0) / ds->st_submits : 0.0;
    double ioctls_per_sub = ds->st_submits ? (double)ds->st_ioctls / ds->st_submits : 0.0;
    fprintf(stderr,
            "[egpu-shadow-v7 stats] %.0f sub/s (dirty %llu/%llu) ioctls/sub=%.2f wp_ioctls=0 "
            "avg_us[scan=%.1f diff=%.1f dma=%.1f app=%.1f] "
            "max_flush=%.0fus scan=%.1fMB/s dma=%.1fMB/s ring_waits=%llu tl_q=%llu\n",
            sub_s,
            (unsigned long long)ds->st_dirty_submits,
            (unsigned long long)ds->st_submits,
            ioctls_per_sub,
            avg_scan_us, avg_diff_us, avg_dma_us, avg_app_us,
            ds->st_max_flush_ns / 1000.0,
            (ds->st_scan_bytes / (1024.0 * 1024.0)) / sec,
            (ds->st_dma_bytes / (1024.0 * 1024.0)) / sec,
            (unsigned long long)ds->st_ring_waits,
            (unsigned long long)ds->st_tl_queries);

    ds->st_last_print_ns = now;
    ds->st_submits = 0;
    ds->st_dirty_submits = 0;
    ds->st_ioctls = 0;
    ds->st_scan_ns = 0;
    ds->st_diff_ns = 0;
    ds->st_dma_submit_ns = 0;
    ds->st_app_submit_ns = 0;
    ds->st_max_flush_ns = 0;
    ds->st_scan_bytes = 0;
    ds->st_dma_bytes = 0;
    ds->st_ring_waits = 0;
    ds->st_tl_queries = 0;
}

/* Must be called with ds->submit_lock held! Returns timeline value to wait on (0 if none). */
static uint64_t flush_dirty_on_dma_queue_locked(DeviceState *ds) {
    if (!ds->uffd_ok || !ds->dma_ready) return 0;

    uint64_t t_flush_start = g_stats ? now_ns() : 0;
    uint64_t scan_ns_acc = 0;
    uint64_t diff_ns_acc = 0;
    uint64_t ioctl_cnt = 0;

    struct page_region *regions = ds->scratch_regions;
    size_t copy_cnt = 0;
    uint64_t batch_dma_bytes = 0;
    uint64_t batch_scan_bytes = 0;

    /*
     * 1) Snapshot tight active VA range for contiguous arena + any standalone fallback
     *    allocs under ds->lock (microseconds), then drop ds->lock before PAGEMAP_SCAN
     *    and NEON diff so other threads' AllocateMemory/MapMemory/UnmapMemory never block.
     *    Safe because FreeMemory of any shadow alloc acquires ds->submit_lock first.
     */
    uint64_t arena_min = UINT64_MAX;
    uint64_t arena_max = 0;
    int fallback_idx[MAX_SHADOWS];
    int fallback_cnt = 0;

    pthread_mutex_lock(&ds->lock);
    for (int i = 0; i < ds->shadow_count; i++) {
        ShadowAlloc *sa = &ds->shadows[i];
        if (!atomic_load_explicit(&sa->in_use, memory_order_relaxed) || !sa->ever_mapped) continue;
        if (!sa->is_mapped && !sa->needs_final_scan) continue;
        sa->needs_final_scan = false;

        if (sa->in_arena) {
            uint64_t base = (uint64_t)(uintptr_t)sa->shadow_ptr;
            uint64_t end = base + sa->map_size;
            if (base < arena_min) arena_min = base;
            if (end > arena_max) arena_max = end;
        } else {
            fallback_idx[fallback_cnt++] = i;
        }
    }
    pthread_mutex_unlock(&ds->lock);

    /*
     * 2) Atomic PAGEMAP_SCAN(PM_SCAN_WP_MATCHING) across the active arena.
     *    - Omits PM_SCAN_CHECK_WPASYNC so PROT_NONE holes between arena slots are skipped cleanly.
     *    - Atomically returns ONLY pages dirtied since the last submit AND re-arms WP + TLB flush
     *      in kernel space (0 UFFDIO_WRITEPROTECT ioctls per submit, 0 scanning of clean pages).
     *    - Because WP + TLB flush finishes before PAGEMAP_SCAN returns, any concurrent CPU write
     *      afterward faults and sets PAGE_IS_WRITTEN for the next submit (race-free!).
     */
    if (arena_min < arena_max) {
        uint64_t arena_base = (uint64_t)(uintptr_t)ds->arena_base;
        uint64_t cur = arena_min;
        while (cur < arena_max) {
            struct pm_scan_arg arg;
            memset(&arg, 0, sizeof(arg));
            arg.size = sizeof(arg);
            arg.flags = PM_SCAN_WP_MATCHING;
            arg.start = cur;
            arg.end = arena_max;
            arg.vec = (uint64_t)(uintptr_t)regions;
            arg.vec_len = MAX_SCAN_REGIONS;
            arg.category_mask = PAGE_IS_WRITTEN;
            arg.return_mask = PAGE_IS_WRITTEN;

            uint64_t ts0 = g_stats ? now_ns() : 0;
            int n = ioctl(ds->pagemap_fd, PAGEMAP_SCAN, &arg);
            ioctl_cnt++;
            if (g_stats) scan_ns_acc += now_ns() - ts0;
            if (n < 0) break;

            if (n > 0) {
                uint64_t td0 = g_stats ? now_ns() : 0;
                for (int r = 0; r < n; r++) {
                    uint64_t rs = regions[r].start;
                    uint64_t re = regions[r].end;
                    if (rs < arena_base || re <= rs) continue;
                    uint64_t rcur = rs;
                    while (rcur < re) {
                        size_t chunk = (size_t)((rcur - arena_base) >> ARENA_GRAN_SHIFT);
                        if (chunk >= ARENA_CHUNKS) break;
                        int16_t slot = atomic_load_explicit(&ds->arena_slot[chunk], memory_order_acquire);
                        if (slot < 0) {
                            rcur = arena_base + ((uint64_t)(chunk + 1) << ARENA_GRAN_SHIFT);
                            continue;
                        }
                        ShadowAlloc *sa = &ds->shadows[slot];
                        if (!atomic_load_explicit(&sa->in_use, memory_order_acquire)) {
                            rcur = arena_base + ((uint64_t)(chunk + 1) << ARENA_GRAN_SHIFT);
                            continue;
                        }
                        uint64_t sa_base = (uint64_t)(uintptr_t)sa->shadow_ptr;
                        uint64_t sa_alloc_end = sa_base + sa->alloc_size;
                        uint64_t sa_arena_end = sa_base + sa->arena_len;
                        if (rcur < sa_alloc_end) {
                            uint64_t cend = (re < sa_alloc_end) ? re : sa_alloc_end;
                            size_t off = (size_t)(rcur - sa_base);
                            size_t len = (size_t)(cend - rcur);
                            diff_and_stage_range(ds, sa, off, len,
                                                 &copy_cnt, &batch_dma_bytes, &batch_scan_bytes);
                        }
                        rcur = (re < sa_arena_end) ? re : sa_arena_end;
                    }
                }
                if (g_stats) diff_ns_acc += now_ns() - td0;
            }
            if (arg.walk_end <= cur) break;
            cur = arg.walk_end;
        }
    }

    /* 3) Standalone fallback allocations (only if promoted upload memory exceeded 4 GiB) */
    for (int f = 0; f < fallback_cnt; f++) {
        ShadowAlloc *sa = &ds->shadows[fallback_idx[f]];
        uint64_t base = (uint64_t)(uintptr_t)sa->shadow_ptr;
        uint64_t cur = base;
        uint64_t end = base + sa->map_size;

        while (cur < end) {
            struct pm_scan_arg arg;
            memset(&arg, 0, sizeof(arg));
            arg.size = sizeof(arg);
            arg.flags = PM_SCAN_WP_MATCHING;
            arg.start = cur;
            arg.end = end;
            arg.vec = (uint64_t)(uintptr_t)regions;
            arg.vec_len = MAX_SCAN_REGIONS;
            arg.category_mask = PAGE_IS_WRITTEN;
            arg.return_mask = PAGE_IS_WRITTEN;

            uint64_t ts0 = g_stats ? now_ns() : 0;
            int n = ioctl(ds->pagemap_fd, PAGEMAP_SCAN, &arg);
            ioctl_cnt++;
            if (g_stats) scan_ns_acc += now_ns() - ts0;
            if (n < 0) break;

            if (n > 0) {
                uint64_t td0 = g_stats ? now_ns() : 0;
                for (int r = 0; r < n; r++) {
                    uint64_t rs = regions[r].start;
                    uint64_t re = regions[r].end;
                    if (rs < base || re <= rs) continue;
                    size_t off = (size_t)(rs - base);
                    if (off >= sa->alloc_size) continue;
                    size_t len = (size_t)(re - rs);
                    if (off + len > sa->alloc_size) len = sa->alloc_size - off;
                    diff_and_stage_range(ds, sa, off, len,
                                         &copy_cnt, &batch_dma_bytes, &batch_scan_bytes);
                }
                if (g_stats) diff_ns_acc += now_ns() - td0;
            }
            if (arg.walk_end <= cur) break;
            cur = arg.walk_end;
        }
    }

    if (g_stats) {
        ds->st_ioctls += ioctl_cnt;
        ds->st_scan_ns += scan_ns_acc;
        ds->st_diff_ns += diff_ns_acc;
        ds->st_scan_bytes += batch_scan_bytes;
        ds->st_dma_bytes += batch_dma_bytes;
    }

    if (copy_cnt == 0) {
        if (g_stats) {
            uint64_t fl = now_ns() - t_flush_start;
            if (fl > ds->st_max_flush_ns) ds->st_max_flush_ns = fl;
        }
        if (ds->dma_tl_val == 0) return 0;
        if (ds->dma_tl_val <= atomic_load_explicit(&ds->dma_completed_tl, memory_order_acquire))
            return 0;
        if (ds->dma_tl_val <= query_dma_completed(ds, true))
            return 0;
        return ds->dma_tl_val;
    }

    uint64_t tdma0 = g_stats ? now_ns() : 0;

    uint32_t idx = ds->dma_ring_idx;
    ds->dma_ring_idx = (idx + 1) % RING_SIZE;

    /* Avoid vkWaitSemaphores spin when the ring slot from 256 submits ago is already done */
    wait_dma_tl(ds, ds->dma_slot_val[idx], true, true);

    VkCommandBuffer cb = ds->dma_cmds[idx];
    ds->ResetCommandBuffer(cb, 0);

    VkCommandBufferBeginInfo bi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    ds->BeginCommandBuffer(cb, &bi);

    PendingCopy *copies = ds->scratch_copies;
    size_t k = 0;
    while (k < copy_cnt) {
        size_t j = k + 1;
        while (j < copy_cnt && copies[j].src == copies[k].src && copies[j].dst == copies[k].dst)
            j++;
        size_t count = j - k;
        if (count > ds->scratch_reg_cap) {
            size_t ncap = ds->scratch_reg_cap ? ds->scratch_reg_cap : 256;
            while (ncap < count) ncap *= 2;
            VkBufferCopy *nr = realloc(ds->scratch_regs, ncap * sizeof(VkBufferCopy));
            if (nr) {
                ds->scratch_regs = nr;
                ds->scratch_reg_cap = ncap;
            }
        }
        if (count <= ds->scratch_reg_cap) {
            for (size_t m = 0; m < count; m++) ds->scratch_regs[m] = copies[k + m].region;
            ds->CmdCopyBuffer(cb, copies[k].src, copies[k].dst, (uint32_t)count, ds->scratch_regs);
        }
        k = j;
    }

    VkMemoryBarrier post_mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
    };
    ds->CmdPipelineBarrier(cb,
                           VK_PIPELINE_STAGE_TRANSFER_BIT,
                           VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                           0, 1, &post_mb, 0, NULL, 0, NULL);
    ds->EndCommandBuffer(cb);

    uint64_t sig_val = ++ds->dma_tl_val;
    ds->dma_slot_val[idx] = sig_val;

    VkCommandBufferSubmitInfo cbsi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO,
        .commandBuffer = cb,
    };
    VkSemaphoreSubmitInfo ssi = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
        .semaphore = ds->dma_tl_sem,
        .value = sig_val,
        .stageMask = VK_PIPELINE_STAGE_2_COPY_BIT,
    };
    VkSubmitInfo2 si2 = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2,
        .commandBufferInfoCount = 1,
        .pCommandBufferInfos = &cbsi,
        .signalSemaphoreInfoCount = 1,
        .pSignalSemaphoreInfos = &ssi,
    };
    VkResult sr = ds->QueueSubmit2(ds->dma_queue, 1, &si2, VK_NULL_HANDLE);
    if (sr != VK_SUCCESS && g_debug)
        fprintf(stderr, "[egpu-shadow] v7 DMA submit failed: %d\n", sr);

    uint64_t subs = ++ds->total_dma_submits;
    ds->total_dma_bytes += batch_dma_bytes;
    ds->total_scanned_bytes += batch_scan_bytes;
    ds->total_dma_regions += copy_cnt;
    if (g_stats) {
        uint64_t now = now_ns();
        ds->st_dirty_submits++;
        ds->st_dma_submit_ns += now - tdma0;
        uint64_t fl = now - t_flush_start;
        if (fl > ds->st_max_flush_ns) ds->st_max_flush_ns = fl;
    }
    if (g_debug && (subs <= 5 || (subs % 1000) == 0)) {
        fprintf(stderr, "[egpu-shadow] v7 dma #%llu: diff=%lluKB/scan=%lluKB (%zu regs) total=%lluMB/%lluMB\n",
                (unsigned long long)subs,
                (unsigned long long)(batch_dma_bytes / 1024),
                (unsigned long long)(batch_scan_bytes / 1024),
                copy_cnt,
                (unsigned long long)(ds->total_dma_bytes / (1024 * 1024)),
                (unsigned long long)(ds->total_scanned_bytes / (1024 * 1024)));
    }
    return sig_val;
}

static void track_queue_locked(DeviceState *ds, VkQueue q) {
    if (!q) return;
    int qc = atomic_load_explicit(&ds->queue_count, memory_order_relaxed);
    for (int i = 0; i < qc; i++)
        if (ds->known_queues[i] == q) return;
    if (qc < MAX_QUEUES) {
        ds->known_queues[qc] = q;
        atomic_store_explicit(&ds->queue_count, qc + 1, memory_order_release);
    }
}

static VKAPI_ATTR void VKAPI_CALL wrap_GetDeviceQueue(VkDevice dev, uint32_t family, uint32_t idx, VkQueue *pQ) {
    DeviceState *ds = find_dev(dev);
    ds->GetDeviceQueue(dev, family, idx, pQ);
    pthread_mutex_lock(&ds->lock);
    track_queue_locked(ds, *pQ);
    pthread_mutex_unlock(&ds->lock);
}

static VKAPI_ATTR void VKAPI_CALL wrap_GetDeviceQueue2(VkDevice dev, const VkDeviceQueueInfo2 *info, VkQueue *pQ) {
    DeviceState *ds = find_dev(dev);
    ds->GetDeviceQueue2(dev, info, pQ);
    pthread_mutex_lock(&ds->lock);
    track_queue_locked(ds, *pQ);
    pthread_mutex_unlock(&ds->lock);
}

static bool has_disqualifying_pnext(const void *pNext) {
    for (const VkBaseInStructure *s = pNext; s; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO) {
            const VkMemoryDedicatedAllocateInfo *d = (const VkMemoryDedicatedAllocateInfo *)s;
            if (d->image != VK_NULL_HANDLE) return true;
        } else if (s->sType == VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO ||
                   s->sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR ||
                   s->sType == VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT) {
            return true;
        }
    }
    return false;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_AllocateMemory(
    VkDevice dev, const VkMemoryAllocateInfo *info,
    const VkAllocationCallbacks *alloc, VkDeviceMemory *pMem)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || !ds->uffd_ok || !ds->dma_ready || ds->vram_mtype < 0 || ds->sys_cached_mtype < 0 ||
        (int)info->memoryTypeIndex != ds->upload_mtype ||
        info->allocationSize < g_min_promote_size ||
        has_disqualifying_pnext(info->pNext)) {
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    VkMemoryAllocateInfo vram_info = *info;
    vram_info.memoryTypeIndex = (uint32_t)ds->vram_mtype;
    VkDeviceMemory real_mem = VK_NULL_HANDLE;
    if (ds->AllocateMemory(dev, &vram_info, alloc, &real_mem) != VK_SUCCESS)
        return ds->AllocateMemory(dev, info, alloc, pMem);

    VkBufferCreateInfo bci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = info->allocationSize,
        .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VkBuffer real_buf = VK_NULL_HANDLE;
    if (ds->CreateBuffer(dev, &bci, NULL, &real_buf) != VK_SUCCESS ||
        ds->BindBufferMemory(dev, real_buf, real_mem, 0) != VK_SUCCESS) {
        if (real_buf) ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    VkMemoryAllocateInfo stg_info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = info->allocationSize,
        .memoryTypeIndex = (uint32_t)ds->sys_cached_mtype,
    };
    VkDeviceMemory stg_mem = VK_NULL_HANDLE;
    VkBuffer stg_buf = VK_NULL_HANDLE;
    void *stg_ptr = NULL;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
    if (ds->AllocateMemory(dev, &stg_info, NULL, &stg_mem) != VK_SUCCESS ||
        ds->CreateBuffer(dev, &bci, NULL, &stg_buf) != VK_SUCCESS ||
        ds->BindBufferMemory(dev, stg_buf, stg_mem, 0) != VK_SUCCESS ||
        ds->MapMemory(dev, stg_mem, 0, info->allocationSize, 0, &stg_ptr) != VK_SUCCESS) {
        if (stg_buf) ds->DestroyBuffer(dev, stg_buf, NULL);
        if (stg_mem) ds->FreeMemory(dev, stg_mem, NULL);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    size_t map_size = (info->allocationSize + g_page_size - 1) & ~(g_page_size - 1);
    size_t num_pages = map_size / g_page_size;
    size_t bitmap_words = (num_pages + 63) / 64;
    if (bitmap_words == 0) bitmap_words = 1;
    uint64_t *page_inited = calloc(bitmap_words, sizeof(uint64_t));
    if (!page_inited) {
        ds->UnmapMemory(dev, stg_mem);
        ds->DestroyBuffer(dev, stg_buf, NULL);
        ds->FreeMemory(dev, stg_mem, NULL);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    /* Reserve a slot + contiguous arena range under ds->lock (thread-safe via `reserved`) */
    size_t arena_len = (map_size + ds->arena_gran - 1) & ~(ds->arena_gran - 1);
    size_t arena_off = 0;
    bool in_arena = false;
    int slot = -1;

    pthread_mutex_lock(&ds->lock);
    for (int i = 0; i < ds->shadow_count; i++) {
        if (!atomic_load_explicit(&ds->shadows[i].in_use, memory_order_relaxed) &&
            !ds->shadows[i].reserved) {
            slot = i;
            break;
        }
    }
    if (slot < 0 && ds->shadow_count < MAX_SHADOWS) slot = ds->shadow_count++;
    if (slot >= 0) {
        ds->shadows[slot].reserved = true;
        in_arena = arena_alloc_locked(ds, arena_len, &arena_off);
    }
    pthread_mutex_unlock(&ds->lock);

    if (slot < 0) {
        free(page_inited);
        ds->UnmapMemory(dev, stg_mem);
        ds->DestroyBuffer(dev, stg_buf, NULL);
        ds->FreeMemory(dev, stg_mem, NULL);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    /* Lazy anonymous mmap: zero physical data pages faulted and zero eager memset */
    void *shadow_ptr = NULL;
    if (in_arena) {
        void *target = (uint8_t *)ds->arena_base + arena_off;
        shadow_ptr = mmap(target, map_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    } else {
        shadow_ptr = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }

    if (shadow_ptr == MAP_FAILED) {
        pthread_mutex_lock(&ds->lock);
        if (in_arena) arena_free_locked(ds, arena_off, arena_len);
        ds->shadows[slot].reserved = false;
        pthread_mutex_unlock(&ds->lock);
        free(page_inited);
        ds->UnmapMemory(dev, stg_mem);
        ds->DestroyBuffer(dev, stg_buf, NULL);
        ds->FreeMemory(dev, stg_mem, NULL);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    struct uffdio_register reg = {
        .range = { .start = (uint64_t)(uintptr_t)shadow_ptr, .len = map_size },
        .mode = UFFDIO_REGISTER_MODE_WP,
    };
    struct uffdio_writeprotect wp = {
        .range = { .start = (uint64_t)(uintptr_t)shadow_ptr, .len = map_size },
        .mode = UFFDIO_WRITEPROTECT_MODE_WP,
    };
    if (ioctl(ds->uffd, UFFDIO_REGISTER, &reg) < 0 ||
        ioctl(ds->uffd, UFFDIO_WRITEPROTECT, &wp) < 0) {
        if (in_arena) {
            mmap(shadow_ptr, map_size, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
        } else {
            munmap(shadow_ptr, map_size);
        }
        pthread_mutex_lock(&ds->lock);
        if (in_arena) arena_free_locked(ds, arena_off, arena_len);
        ds->shadows[slot].reserved = false;
        pthread_mutex_unlock(&ds->lock);
        free(page_inited);
        ds->UnmapMemory(dev, stg_mem);
        ds->DestroyBuffer(dev, stg_buf, NULL);
        ds->FreeMemory(dev, stg_mem, NULL);
        ds->DestroyBuffer(dev, real_buf, NULL);
        ds->FreeMemory(dev, real_mem, alloc);
        return ds->AllocateMemory(dev, info, alloc, pMem);
    }

    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = &ds->shadows[slot];
    sa->real_mem = real_mem;
    sa->staging_mem = stg_mem;
    sa->real_buf = real_buf;
    sa->staging_buf = stg_buf;
    sa->staging_ptr = stg_ptr;
    sa->shadow_ptr = shadow_ptr;
    sa->page_inited = page_inited;
    sa->alloc_size = info->allocationSize;
    sa->map_size = map_size;
    sa->arena_off = arena_off;
    sa->arena_len = in_arena ? arena_len : 0;
    sa->in_arena = in_arena;
    sa->is_mapped = false;
    sa->ever_mapped = false;
    sa->needs_final_scan = false;
    sa->reserved = false;
    atomic_store_explicit(&sa->in_use, true, memory_order_release);
    if (in_arena) {
        size_t first_chunk = arena_off >> ARENA_GRAN_SHIFT;
        size_t num_chunks = arena_len >> ARENA_GRAN_SHIFT;
        for (size_t c = 0; c < num_chunks; c++)
            atomic_store_explicit(&ds->arena_slot[first_chunk + c], (int16_t)slot, memory_order_release);
    }
    ds->total_promoted_bytes += info->allocationSize;
    uint64_t tot_mb = ds->total_promoted_bytes / (1024 * 1024);
    pthread_mutex_unlock(&ds->lock);

    if (g_debug)
        fprintf(stderr, "[egpu-shadow] v7 promoted mtype %u -> VRAM %d: %llu KB (arena=%d total %llu MB)\n",
                info->memoryTypeIndex, ds->vram_mtype,
                (unsigned long long)(info->allocationSize / 1024),
                in_arena ? 1 : 0,
                (unsigned long long)tot_mb);

    *pMem = real_mem;
    return VK_SUCCESS;
}

static ShadowAlloc *find_shadow_locked(DeviceState *ds, VkDeviceMemory mem) {
    for (int i = 0; i < ds->shadow_count; i++) {
        if (atomic_load_explicit(&ds->shadows[i].in_use, memory_order_relaxed) &&
            ds->shadows[i].real_mem == mem)
            return &ds->shadows[i];
    }
    return NULL;
}

static VKAPI_ATTR void VKAPI_CALL wrap_FreeMemory(
    VkDevice dev, VkDeviceMemory mem, const VkAllocationCallbacks *alloc)
{
    DeviceState *ds = find_dev(dev);
    if (!ds || mem == VK_NULL_HANDLE) {
        if (ds) ds->FreeMemory(dev, mem, alloc);
        return;
    }

    /* Fast path: non-shadow allocations never contend on submit_lock */
    pthread_mutex_lock(&ds->lock);
    bool is_shadow = (find_shadow_locked(ds, mem) != NULL);
    pthread_mutex_unlock(&ds->lock);
    if (!is_shadow) {
        ds->FreeMemory(dev, mem, alloc);
        return;
    }

    ShadowAlloc copy = {0};
    bool found = false;
    uint64_t wait_tl = 0;

    pthread_mutex_lock(&ds->submit_lock);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, mem);
    if (sa) {
        copy = *sa;
        atomic_store_explicit(&sa->in_use, false, memory_order_release);
        if (copy.in_arena) {
            size_t first_chunk = copy.arena_off >> ARENA_GRAN_SHIFT;
            size_t num_chunks = copy.arena_len >> ARENA_GRAN_SHIFT;
            for (size_t c = 0; c < num_chunks; c++)
                atomic_store_explicit(&ds->arena_slot[first_chunk + c], (int16_t)-1, memory_order_release);
        }
        wait_tl = ds->dma_tl_val;
        found = true;
    }
    pthread_mutex_unlock(&ds->lock);
    pthread_mutex_unlock(&ds->submit_lock);

    if (found) {
        /* Unregister & unmap shadow VA outside submit_lock; return arena span only after PROT_NONE */
        struct uffdio_range unreg = { .start = (uint64_t)(uintptr_t)copy.shadow_ptr, .len = copy.map_size };
        ioctl(ds->uffd, UFFDIO_UNREGISTER, &unreg);
        if (copy.in_arena) {
            mmap(copy.shadow_ptr, copy.map_size, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
            pthread_mutex_lock(&ds->lock);
            arena_free_locked(ds, copy.arena_off, copy.arena_len);
            pthread_mutex_unlock(&ds->lock);
        } else {
            munmap(copy.shadow_ptr, copy.map_size);
        }

        /* Ensure any prior DMA referencing staging_buf/real_buf has finished before destroying them */
        if (ds->dma_ready && wait_tl > 0)
            wait_dma_tl(ds, wait_tl, false, false);

        free(copy.page_inited);
        ds->UnmapMemory(dev, copy.staging_mem);
        ds->DestroyBuffer(dev, copy.staging_buf, NULL);
        ds->FreeMemory(dev, copy.staging_mem, NULL);
        ds->DestroyBuffer(dev, copy.real_buf, NULL);
    }
    ds->FreeMemory(dev, mem, alloc);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_MapMemory(
    VkDevice dev, VkDeviceMemory mem, VkDeviceSize offset,
    VkDeviceSize size, VkMemoryMapFlags flags, void **ppData)
{
    DeviceState *ds = find_dev(dev);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, mem);
    if (sa) {
        sa->is_mapped = true;
        sa->ever_mapped = true;
        sa->needs_final_scan = false;
        *ppData = (uint8_t *)sa->shadow_ptr + offset;
        pthread_mutex_unlock(&ds->lock);
        return VK_SUCCESS;
    }
    pthread_mutex_unlock(&ds->lock);
    return ds->MapMemory(dev, mem, offset, size, flags, ppData);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_MapMemory2(
    VkDevice dev, const VkMemoryMapInfo *info, void **ppData)
{
    DeviceState *ds = find_dev(dev);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, info->memory);
    if (sa) {
        sa->is_mapped = true;
        sa->ever_mapped = true;
        sa->needs_final_scan = false;
        *ppData = (uint8_t *)sa->shadow_ptr + info->offset;
        pthread_mutex_unlock(&ds->lock);
        return VK_SUCCESS;
    }
    pthread_mutex_unlock(&ds->lock);
    return ds->MapMemory2(dev, info, ppData);
}

static VKAPI_ATTR void VKAPI_CALL wrap_UnmapMemory(VkDevice dev, VkDeviceMemory mem) {
    DeviceState *ds = find_dev(dev);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, mem);
    if (sa) {
        sa->is_mapped = false;
        sa->needs_final_scan = true;
        pthread_mutex_unlock(&ds->lock);
        return;
    }
    pthread_mutex_unlock(&ds->lock);
    ds->UnmapMemory(dev, mem);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_UnmapMemory2(VkDevice dev, const VkMemoryUnmapInfo *info) {
    DeviceState *ds = find_dev(dev);
    pthread_mutex_lock(&ds->lock);
    ShadowAlloc *sa = find_shadow_locked(ds, info->memory);
    if (sa) {
        sa->is_mapped = false;
        sa->needs_final_scan = true;
        pthread_mutex_unlock(&ds->lock);
        return VK_SUCCESS;
    }
    pthread_mutex_unlock(&ds->lock);
    return ds->UnmapMemory2(dev, info);
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_FlushMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    DeviceState *ds = find_dev(dev);
    VkMappedMemoryRange stack_pass[64];
    VkMappedMemoryRange *pass = (count <= 64) ? stack_pass : malloc(count * sizeof(VkMappedMemoryRange));
    if (!pass) return ds->FlushMappedMemoryRanges(dev, count, ranges);
    uint32_t pass_cnt = 0;
    pthread_mutex_lock(&ds->lock);
    for (uint32_t i = 0; i < count; i++) {
        if (!find_shadow_locked(ds, ranges[i].memory))
            pass[pass_cnt++] = ranges[i];
    }
    pthread_mutex_unlock(&ds->lock);
    VkResult r = (pass_cnt == 0) ? VK_SUCCESS : ds->FlushMappedMemoryRanges(dev, pass_cnt, pass);
    if (pass != stack_pass) free(pass);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_InvalidateMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    DeviceState *ds = find_dev(dev);
    VkMappedMemoryRange stack_pass[64];
    VkMappedMemoryRange *pass = (count <= 64) ? stack_pass : malloc(count * sizeof(VkMappedMemoryRange));
    if (!pass) return ds->InvalidateMappedMemoryRanges(dev, count, ranges);
    uint32_t pass_cnt = 0;
    pthread_mutex_lock(&ds->lock);
    for (uint32_t i = 0; i < count; i++) {
        if (!find_shadow_locked(ds, ranges[i].memory))
            pass[pass_cnt++] = ranges[i];
    }
    pthread_mutex_unlock(&ds->lock);
    VkResult r = (pass_cnt == 0) ? VK_SUCCESS : ds->InvalidateMappedMemoryRanges(dev, pass_cnt, pass);
    if (pass != stack_pass) free(pass);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_QueueSubmit(
    VkQueue queue, uint32_t submitCount, const VkSubmitInfo *pSubmits, VkFence fence)
{
    DeviceState *ds = find_dev_by_queue(queue);
    if (!ds || !ds->dma_ready || submitCount == 0)
        return ds->QueueSubmit(queue, submitCount, pSubmits, fence);

    bool has_cbs = false;
    for (uint32_t i = 0; i < submitCount; i++) {
        if (pSubmits[i].commandBufferCount > 0) { has_cbs = true; break; }
    }
    if (!has_cbs) return ds->QueueSubmit(queue, submitCount, pSubmits, fence);

    pthread_mutex_lock(&ds->submit_lock);
    uint64_t wait_val = flush_dirty_on_dma_queue_locked(ds);
    if (wait_val > 0)
        wait_dma_tl(ds, wait_val, false, true);

    uint64_t ta0 = g_stats ? now_ns() : 0;
    VkResult r = ds->QueueSubmit(queue, submitCount, pSubmits, fence);
    if (g_stats) {
        uint64_t now = now_ns();
        ds->st_submits++;
        ds->st_app_submit_ns += now - ta0;
        maybe_print_stats_locked(ds, now);
    }
    pthread_mutex_unlock(&ds->submit_lock);
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_QueueSubmit2(
    VkQueue queue, uint32_t submitCount, const VkSubmitInfo2 *pSubmits, VkFence fence)
{
    DeviceState *ds = find_dev_by_queue(queue);
    if (!ds || !ds->dma_ready || submitCount == 0)
        return ds->QueueSubmit2(queue, submitCount, pSubmits, fence);

    int target = -1;
    for (uint32_t i = 0; i < submitCount; i++) {
        if (pSubmits[i].commandBufferInfoCount > 0) { target = (int)i; break; }
    }
    if (target < 0) return ds->QueueSubmit2(queue, submitCount, pSubmits, fence);

    pthread_mutex_lock(&ds->submit_lock);
    uint64_t wait_val = flush_dirty_on_dma_queue_locked(ds);
    if (wait_val == 0) {
        uint64_t ta0 = g_stats ? now_ns() : 0;
        VkResult r = ds->QueueSubmit2(queue, submitCount, pSubmits, fence);
        if (g_stats) {
            uint64_t now = now_ns();
            ds->st_submits++;
            ds->st_app_submit_ns += now - ta0;
            maybe_print_stats_locked(ds, now);
        }
        pthread_mutex_unlock(&ds->submit_lock);
        return r;
    }

    VkSubmitInfo2 stack_subs[8];
    VkSubmitInfo2 *subs = (submitCount <= 8) ? stack_subs : malloc(submitCount * sizeof(VkSubmitInfo2));
    uint32_t nw = pSubmits[target].waitSemaphoreInfoCount + 1;
    VkSemaphoreSubmitInfo stack_waits[16];
    VkSemaphoreSubmitInfo *waits = (nw <= 16) ? stack_waits : malloc(nw * sizeof(VkSemaphoreSubmitInfo));
    if (!subs || !waits) {
        if (subs && subs != stack_subs) free(subs);
        if (waits && waits != stack_waits) free(waits);
        wait_dma_tl(ds, wait_val, false, true);
        uint64_t ta0 = g_stats ? now_ns() : 0;
        VkResult r = ds->QueueSubmit2(queue, submitCount, pSubmits, fence);
        if (g_stats) {
            uint64_t now = now_ns();
            ds->st_submits++;
            ds->st_app_submit_ns += now - ta0;
            maybe_print_stats_locked(ds, now);
        }
        pthread_mutex_unlock(&ds->submit_lock);
        return r;
    }

    memcpy(subs, pSubmits, submitCount * sizeof(VkSubmitInfo2));
    if (subs[target].waitSemaphoreInfoCount > 0)
        memcpy(waits, subs[target].pWaitSemaphoreInfos,
               subs[target].waitSemaphoreInfoCount * sizeof(VkSemaphoreSubmitInfo));
    waits[nw - 1] = (VkSemaphoreSubmitInfo){
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
        .semaphore = ds->dma_tl_sem,
        .value = wait_val,
        .stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
    };
    subs[target].waitSemaphoreInfoCount = nw;
    subs[target].pWaitSemaphoreInfos = waits;

    uint64_t ta0 = g_stats ? now_ns() : 0;
    VkResult r = ds->QueueSubmit2(queue, submitCount, subs, fence);
    if (g_stats) {
        uint64_t now = now_ns();
        ds->st_submits++;
        ds->st_app_submit_ns += now - ta0;
        maybe_print_stats_locked(ds, now);
    }
    pthread_mutex_unlock(&ds->submit_lock);

    if (waits != stack_waits) free(waits);
    if (subs != stack_subs) free(subs);
    return r;
}

static VKAPI_ATTR void VKAPI_CALL wrap_DestroyDevice(VkDevice dev, const VkAllocationCallbacks *alloc) {
    pthread_mutex_lock(&g_dev_lock);
    DeviceState **pp = &g_devs, *ds = NULL;
    while (*pp) {
        if ((*pp)->device == dev) {
            ds = *pp;
            *pp = ds->next;
            break;
        }
        pp = &(*pp)->next;
    }
    update_single_dev_locked();
    pthread_mutex_unlock(&g_dev_lock);

    if (ds) {
        ds->DeviceWaitIdle(dev);
        for (int i = 0; i < ds->shadow_count; i++) {
            if (atomic_load_explicit(&ds->shadows[i].in_use, memory_order_relaxed)) {
                free(ds->shadows[i].page_inited);
                if (!ds->shadows[i].in_arena && ds->shadows[i].shadow_ptr)
                    munmap(ds->shadows[i].shadow_ptr, ds->shadows[i].map_size);
            }
        }
        if (ds->dma_tl_sem) ds->DestroySemaphore(dev, ds->dma_tl_sem, NULL);
        if (ds->dma_pool) ds->DestroyCommandPool(dev, ds->dma_pool, NULL);
        if (ds->uffd >= 0) close(ds->uffd);
        if (ds->pagemap_fd >= 0) close(ds->pagemap_fd);
        destroy_arena(ds);
        free(ds->scratch_regions);
        free(ds->scratch_copies);
        free(ds->scratch_regs);
        pthread_mutex_destroy(&ds->submit_lock);
        pthread_mutex_destroy(&ds->lock);
        PFN_vkDestroyDevice real_destroy = ds->DestroyDevice;
        free(ds);
        real_destroy(dev, alloc);
    }
}

static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL wrap_GetDeviceProcAddr(VkDevice dev, const char *name) {
    DeviceState *ds = find_dev(dev);
    if (!ds || !name) return NULL;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)wrap_GetDeviceProcAddr;
    if (strcmp(name, "vkDestroyDevice") == 0) return (PFN_vkVoidFunction)wrap_DestroyDevice;
    if (strcmp(name, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)wrap_GetDeviceQueue;
    if (strcmp(name, "vkGetDeviceQueue2") == 0) return (PFN_vkVoidFunction)wrap_GetDeviceQueue2;
    if (strcmp(name, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)wrap_AllocateMemory;
    if (strcmp(name, "vkFreeMemory") == 0) return (PFN_vkVoidFunction)wrap_FreeMemory;
    if (strcmp(name, "vkMapMemory") == 0) return (PFN_vkVoidFunction)wrap_MapMemory;
    if (strcmp(name, "vkMapMemory2") == 0 || strcmp(name, "vkMapMemory2KHR") == 0)
        return ds->MapMemory2 ? (PFN_vkVoidFunction)wrap_MapMemory2 : NULL;
    if (strcmp(name, "vkUnmapMemory") == 0) return (PFN_vkVoidFunction)wrap_UnmapMemory;
    if (strcmp(name, "vkUnmapMemory2") == 0 || strcmp(name, "vkUnmapMemory2KHR") == 0)
        return ds->UnmapMemory2 ? (PFN_vkVoidFunction)wrap_UnmapMemory2 : NULL;
    if (strcmp(name, "vkFlushMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)wrap_FlushMappedMemoryRanges;
    if (strcmp(name, "vkInvalidateMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)wrap_InvalidateMappedMemoryRanges;
    if (strcmp(name, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)wrap_QueueSubmit;
    if (strcmp(name, "vkQueueSubmit2") == 0 || strcmp(name, "vkQueueSubmit2KHR") == 0)
        return ds->QueueSubmit2 ? (PFN_vkVoidFunction)wrap_QueueSubmit2 : NULL;
    return ds->gdpa(dev, name);
}

static VkInstance g_last_inst = VK_NULL_HANDLE;

static VKAPI_ATTR VkResult VKAPI_CALL wrap_CreateInstance(
    const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *alloc, VkInstance *pInst)
{
    PFN_vkCreateInstance real_ci = (PFN_vkCreateInstance)real_gipa(VK_NULL_HANDLE, "vkCreateInstance");
    VkResult r = real_ci(ci, alloc, pInst);
    if (r == VK_SUCCESS) g_last_inst = *pInst;
    return r;
}

static VKAPI_ATTR VkResult VKAPI_CALL wrap_CreateDevice(
    VkPhysicalDevice phys, const VkDeviceCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkDevice *pDev)
{
    PFN_vkCreateDevice real_cd = (PFN_vkCreateDevice)real_gipa(g_last_inst, "vkCreateDevice");
    PFN_vkGetPhysicalDeviceQueueFamilyProperties get_qfp =
        (PFN_vkGetPhysicalDeviceQueueFamilyProperties)real_gipa(g_last_inst, "vkGetPhysicalDeviceQueueFamilyProperties");

    uint32_t qfc = 16;
    VkQueueFamilyProperties qfp[16];
    get_qfp(phys, &qfc, qfp);

    int dma_qf = -1;
    uint32_t dma_qidx = 0;
    int existing_idx = -1;

    for (int pass = 0; pass < 2 && dma_qf < 0; pass++) {
        for (uint32_t f = 0; f < qfc; f++) {
            bool is_xfer_only = (qfp[f].queueFlags & VK_QUEUE_TRANSFER_BIT) &&
                                !(qfp[f].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT));
            bool is_gfx = (qfp[f].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0;
            if ((pass == 0 && !is_xfer_only) || (pass == 1 && !is_gfx)) continue;

            uint32_t req = 0;
            int found_i = -1;
            for (uint32_t i = 0; i < ci->queueCreateInfoCount; i++) {
                if (ci->pQueueCreateInfos[i].queueFamilyIndex == f) {
                    req = ci->pQueueCreateInfos[i].queueCount;
                    found_i = (int)i;
                    break;
                }
            }
            if (req < qfp[f].queueCount) {
                dma_qf = (int)f;
                dma_qidx = req;
                existing_idx = found_i;
                break;
            }
        }
    }

    VkDeviceCreateInfo mod_ci = *ci;
    VkDeviceQueueCreateInfo *mod_qci = NULL;
    float *mod_prios = NULL;
    float one_prio = 1.0f;

    if (dma_qf >= 0) {
        if (existing_idx >= 0) {
            mod_qci = malloc(ci->queueCreateInfoCount * sizeof(VkDeviceQueueCreateInfo));
            memcpy(mod_qci, ci->pQueueCreateInfos, ci->queueCreateInfoCount * sizeof(VkDeviceQueueCreateInfo));
            uint32_t old_cnt = mod_qci[existing_idx].queueCount;
            mod_prios = malloc((old_cnt + 1) * sizeof(float));
            memcpy(mod_prios, mod_qci[existing_idx].pQueuePriorities, old_cnt * sizeof(float));
            mod_prios[old_cnt] = 1.0f;
            mod_qci[existing_idx].queueCount = old_cnt + 1;
            mod_qci[existing_idx].pQueuePriorities = mod_prios;
            mod_ci.pQueueCreateInfos = mod_qci;
        } else {
            mod_qci = malloc((ci->queueCreateInfoCount + 1) * sizeof(VkDeviceQueueCreateInfo));
            memcpy(mod_qci, ci->pQueueCreateInfos, ci->queueCreateInfoCount * sizeof(VkDeviceQueueCreateInfo));
            mod_qci[ci->queueCreateInfoCount] = (VkDeviceQueueCreateInfo){
                .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                .queueFamilyIndex = (uint32_t)dma_qf,
                .queueCount = 1,
                .pQueuePriorities = &one_prio,
            };
            mod_ci.queueCreateInfoCount = ci->queueCreateInfoCount + 1;
            mod_ci.pQueueCreateInfos = mod_qci;
        }
    }

    VkResult r = real_cd(phys, &mod_ci, alloc, pDev);
    free(mod_prios);
    free(mod_qci);
    if (r != VK_SUCCESS && dma_qf >= 0) {
        dma_qf = -1;
        r = real_cd(phys, ci, alloc, pDev);
    }
    if (r != VK_SUCCESS) return r;

    DeviceState *ds = calloc(1, sizeof(*ds));
    ds->device = *pDev;
    ds->phys_dev = phys;
    atomic_init(&ds->dma_completed_tl, 0);
    atomic_init(&ds->queue_count, 0);
    pthread_mutex_init(&ds->lock, NULL);
    pthread_mutex_init(&ds->submit_lock, NULL);
    ds->gdpa = (PFN_vkGetDeviceProcAddr)real_gipa(g_last_inst, "vkGetDeviceProcAddr");

#define LOAD(fn) ds->fn = (PFN_vk##fn)ds->gdpa(*pDev, "vk" #fn)
    LOAD(DestroyDevice); LOAD(GetDeviceQueue); LOAD(GetDeviceQueue2);
    LOAD(AllocateMemory); LOAD(FreeMemory); LOAD(MapMemory); LOAD(UnmapMemory);
    LOAD(FlushMappedMemoryRanges); LOAD(InvalidateMappedMemoryRanges);
    LOAD(QueueSubmit);
    LOAD(CreateBuffer); LOAD(DestroyBuffer); LOAD(BindBufferMemory);
    LOAD(CreateCommandPool); LOAD(DestroyCommandPool); LOAD(AllocateCommandBuffers);
    LOAD(BeginCommandBuffer); LOAD(EndCommandBuffer); LOAD(ResetCommandBuffer);
    LOAD(CmdCopyBuffer); LOAD(CmdPipelineBarrier);
    LOAD(CreateSemaphore); LOAD(DestroySemaphore);
    LOAD(DeviceWaitIdle); LOAD(QueueWaitIdle);
#undef LOAD
    ds->WaitSemaphores = (PFN_vkWaitSemaphores)ds->gdpa(*pDev, "vkWaitSemaphores");
    if (!ds->WaitSemaphores) ds->WaitSemaphores = (PFN_vkWaitSemaphores)ds->gdpa(*pDev, "vkWaitSemaphoresKHR");
    ds->GetSemaphoreCounterValue = (PFN_vkGetSemaphoreCounterValue)ds->gdpa(*pDev, "vkGetSemaphoreCounterValue");
    if (!ds->GetSemaphoreCounterValue)
        ds->GetSemaphoreCounterValue = (PFN_vkGetSemaphoreCounterValue)ds->gdpa(*pDev, "vkGetSemaphoreCounterValueKHR");
    ds->MapMemory2 = (PFN_vkMapMemory2)ds->gdpa(*pDev, "vkMapMemory2");
    if (!ds->MapMemory2) ds->MapMemory2 = (PFN_vkMapMemory2)ds->gdpa(*pDev, "vkMapMemory2KHR");
    ds->UnmapMemory2 = (PFN_vkUnmapMemory2)ds->gdpa(*pDev, "vkUnmapMemory2");
    if (!ds->UnmapMemory2) ds->UnmapMemory2 = (PFN_vkUnmapMemory2)ds->gdpa(*pDev, "vkUnmapMemory2KHR");
    ds->QueueSubmit2 = (PFN_vkQueueSubmit2)ds->gdpa(*pDev, "vkQueueSubmit2");
    if (!ds->QueueSubmit2) ds->QueueSubmit2 = (PFN_vkQueueSubmit2)ds->gdpa(*pDev, "vkQueueSubmit2KHR");

    PFN_vkGetPhysicalDeviceMemoryProperties get_mp =
        (PFN_vkGetPhysicalDeviceMemoryProperties)real_gipa(g_last_inst, "vkGetPhysicalDeviceMemoryProperties");
    VkPhysicalDeviceMemoryProperties mp;
    get_mp(phys, &mp);

    ds->vram_mtype = -1;
    ds->upload_mtype = -1;
    ds->sys_cached_mtype = -1;
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++) {
        VkMemoryPropertyFlags f = mp.memoryTypes[i].propertyFlags;
        if (ds->vram_mtype < 0 &&
            (f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) &&
            !(f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT))
            ds->vram_mtype = (int)i;
        if (ds->upload_mtype < 0 &&
            (f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) &&
            !(f & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) &&
            !(f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
            ds->upload_mtype = (int)i;
        if (ds->sys_cached_mtype < 0 &&
            (f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) &&
            !(f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
            ds->sys_cached_mtype = (int)i;
    }

    init_uffd(ds);
    init_arena(ds);

    ds->scratch_regions = malloc(MAX_SCAN_REGIONS * sizeof(struct page_region));
    ds->scratch_copy_cap = 512;
    ds->scratch_copies = malloc(ds->scratch_copy_cap * sizeof(PendingCopy));
    ds->scratch_reg_cap = 512;
    ds->scratch_regs = malloc(ds->scratch_reg_cap * sizeof(VkBufferCopy));

    if (dma_qf >= 0 && ds->QueueSubmit2 && ds->WaitSemaphores && ds->scratch_regions &&
        ds->scratch_copies && ds->scratch_regs) {
        ds->dma_family = (uint32_t)dma_qf;
        ds->GetDeviceQueue(*pDev, ds->dma_family, dma_qidx, &ds->dma_queue);
        VkCommandPoolCreateInfo pci = {
            .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
            .queueFamilyIndex = ds->dma_family,
        };
        VkSemaphoreTypeCreateInfo stci = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO,
            .semaphoreType = VK_SEMAPHORE_TYPE_TIMELINE,
            .initialValue = 0,
        };
        VkSemaphoreCreateInfo sci = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
            .pNext = &stci,
        };
        if (ds->dma_queue &&
            ds->CreateCommandPool(*pDev, &pci, NULL, &ds->dma_pool) == VK_SUCCESS &&
            ds->CreateSemaphore(*pDev, &sci, NULL, &ds->dma_tl_sem) == VK_SUCCESS) {
            VkCommandBufferAllocateInfo cai = {
                .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                .commandPool = ds->dma_pool,
                .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
                .commandBufferCount = RING_SIZE,
            };
            if (ds->AllocateCommandBuffers(*pDev, &cai, ds->dma_cmds) == VK_SUCCESS)
                ds->dma_ready = true;
        }
    }

    if (g_debug || g_stats)
        fprintf(stderr, "[egpu-shadow] v7 device created: vram=%d upload=%d sys_cached=%d uffd=%d arena=%d dma_ready=%d (qf=%d idx=%u ring=%d tl_query=%d)\n",
                ds->vram_mtype, ds->upload_mtype, ds->sys_cached_mtype, ds->uffd_ok,
                ds->arena_base != NULL, ds->dma_ready, dma_qf, dma_qidx, RING_SIZE,
                ds->GetSemaphoreCounterValue != NULL);

    pthread_mutex_lock(&g_dev_lock);
    ds->next = g_devs;
    g_devs = ds;
    update_single_dev_locked();
    pthread_mutex_unlock(&g_dev_lock);
    return VK_SUCCESS;
}

__attribute__((visibility("default")))
VKAPI_ATTR VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pSupportedVersion) {
    pthread_once(&init_once, ensure_init);
    return real_negotiate ? real_negotiate(pSupportedVersion) : VK_SUCCESS;
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance inst, const char *name) {
    pthread_once(&init_once, ensure_init);
    if (!real_gipa || !name) return NULL;
    if (inst != VK_NULL_HANDLE) g_last_inst = inst;
    if (strcmp(name, "vkCreateInstance") == 0) return (PFN_vkVoidFunction)wrap_CreateInstance;
    if (strcmp(name, "vkCreateDevice") == 0) return (PFN_vkVoidFunction)wrap_CreateDevice;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)wrap_GetDeviceProcAddr;
    if (strcmp(name, "vkDestroyDevice") == 0) return (PFN_vkVoidFunction)wrap_DestroyDevice;
    if (strcmp(name, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)wrap_GetDeviceQueue;
    if (strcmp(name, "vkGetDeviceQueue2") == 0) return (PFN_vkVoidFunction)wrap_GetDeviceQueue2;
    if (strcmp(name, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)wrap_AllocateMemory;
    if (strcmp(name, "vkFreeMemory") == 0) return (PFN_vkVoidFunction)wrap_FreeMemory;
    if (strcmp(name, "vkMapMemory") == 0) return (PFN_vkVoidFunction)wrap_MapMemory;
    if (strcmp(name, "vkMapMemory2") == 0 || strcmp(name, "vkMapMemory2KHR") == 0)
        return real_gipa(inst, name) ? (PFN_vkVoidFunction)wrap_MapMemory2 : NULL;
    if (strcmp(name, "vkUnmapMemory") == 0) return (PFN_vkVoidFunction)wrap_UnmapMemory;
    if (strcmp(name, "vkUnmapMemory2") == 0 || strcmp(name, "vkUnmapMemory2KHR") == 0)
        return real_gipa(inst, name) ? (PFN_vkVoidFunction)wrap_UnmapMemory2 : NULL;
    if (strcmp(name, "vkFlushMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)wrap_FlushMappedMemoryRanges;
    if (strcmp(name, "vkInvalidateMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)wrap_InvalidateMappedMemoryRanges;
    if (strcmp(name, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)wrap_QueueSubmit;
    if (strcmp(name, "vkQueueSubmit2") == 0 || strcmp(name, "vkQueueSubmit2KHR") == 0)
        return real_gipa(inst, name) ? (PFN_vkVoidFunction)wrap_QueueSubmit2 : NULL;
    return real_gipa(inst, name);
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetPhysicalDeviceProcAddr(VkInstance inst, const char *name) {
    pthread_once(&init_once, ensure_init);
    return real_gpdpa ? real_gpdpa(inst, name) : NULL;
}
