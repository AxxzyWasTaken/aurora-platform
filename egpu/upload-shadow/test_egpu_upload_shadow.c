#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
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

#ifndef UFFD_USER_MODE_ONLY
#define UFFD_USER_MODE_ONLY 1
#endif
#ifndef UFFD_FEATURE_WP_ASYNC
#define UFFD_FEATURE_WP_ASYNC (1ULL << 15)
#endif

/* Shared state between the mock Vulkan ICD DSO and the test runner. */
#define MOCK_MAX_ALLOCS 512
#define MOCK_MAX_LAST_REGS 64

typedef struct {
    bool in_use;
    uint32_t mtype;
    size_t size;
    uint8_t *data;
    bool mmap_backed;
} MockAlloc;

typedef struct {
    pthread_mutex_t lock;
    bool poison_vram;
    uint32_t negotiate_calls;
    uint32_t alloc_calls_by_mtype[4];
    uint32_t free_calls;
    uint32_t flush_pass_calls;
    uint32_t invalidate_pass_calls;
    uint32_t dma_submits;
    uint32_t app_submits;
    uint32_t app_waits_injected;
    uint32_t wait_semaphores_calls;
    uint32_t get_counter_calls;
    uint64_t total_dma_regions;
    uint64_t total_dma_bytes;
    uint32_t last_submit_regions;
    uint64_t last_submit_bytes;
    VkBufferCopy last_regions[MOCK_MAX_LAST_REGS];
    bool timeline_wait_violated;
    MockAlloc allocs[MOCK_MAX_ALLOCS];
} MockIcdState;

#ifdef MOCK_ICD_BUILD

typedef struct {
    uint32_t magic;
    uint32_t family;
    uint32_t index;
} MockQueue;

typedef struct {
    uint32_t magic;
    int alloc_idx;
    size_t size;
    VkDeviceSize bind_offset;
} MockBuffer;

typedef struct {
    VkBuffer src;
    VkBuffer dst;
    VkBufferCopy region;
} MockCopyCmd;

typedef struct {
    uint32_t magic;
    MockCopyCmd *cmds;
    size_t count;
    size_t cap;
} MockCmdBuf;

typedef struct {
    uint32_t magic;
    _Atomic uint64_t counter;
} MockSemaphore;

static MockIcdState g_mock = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .poison_vram = true,
};

static int g_mock_instance_obj = 1;
static int g_mock_phys_obj = 2;
static int g_mock_dev_obj = 3;
static int g_mock_pool_obj = 4;
static MockQueue g_queues[2][2] = {
    { { 0x51554555, 0, 0 }, { 0x51554555, 0, 1 } },
    { { 0x51554555, 1, 0 }, { 0x51554555, 1, 1 } },
};

__attribute__((visibility("default")))
MockIcdState *mock_icd_get_state(void) {
    return &g_mock;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateInstance(
    const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *alloc, VkInstance *pInst)
{
    (void)ci;
    (void)alloc;
    *pInst = (VkInstance)(uintptr_t)&g_mock_instance_obj;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyInstance(
    VkInstance inst, const VkAllocationCallbacks *alloc)
{
    (void)inst;
    (void)alloc;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_EnumeratePhysicalDevices(
    VkInstance inst, uint32_t *pCount, VkPhysicalDevice *pDevs)
{
    (void)inst;
    if (!pDevs) {
        *pCount = 1;
        return VK_SUCCESS;
    }
    if (*pCount >= 1) {
        pDevs[0] = (VkPhysicalDevice)(uintptr_t)&g_mock_phys_obj;
        *pCount = 1;
        return VK_SUCCESS;
    }
    *pCount = 0;
    return VK_INCOMPLETE;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetPhysicalDeviceQueueFamilyProperties(
    VkPhysicalDevice phys, uint32_t *pCount, VkQueueFamilyProperties *pProps)
{
    (void)phys;
    static const VkQueueFamilyProperties props[2] = {
        {
            .queueFlags = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT,
            .queueCount = 2,
            .timestampValidBits = 64,
            .minImageTransferGranularity = { 1, 1, 1 },
        },
        {
            .queueFlags = VK_QUEUE_TRANSFER_BIT,
            .queueCount = 2,
            .timestampValidBits = 64,
            .minImageTransferGranularity = { 1, 1, 1 },
        },
    };
    if (!pProps) {
        *pCount = 2;
        return;
    }
    uint32_t n = (*pCount < 2) ? *pCount : 2;
    memcpy(pProps, props, n * sizeof(VkQueueFamilyProperties));
    *pCount = n;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetPhysicalDeviceMemoryProperties(
    VkPhysicalDevice phys, VkPhysicalDeviceMemoryProperties *pProps)
{
    (void)phys;
    memset(pProps, 0, sizeof(*pProps));
    pProps->memoryHeapCount = 2;
    pProps->memoryHeaps[0].size = 12ULL << 30;
    pProps->memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
    pProps->memoryHeaps[1].size = 16ULL << 30;
    pProps->memoryHeaps[1].flags = 0;

    pProps->memoryTypeCount = 4;
    /* mtype 0: DEVICE_LOCAL VRAM */
    pProps->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    pProps->memoryTypes[0].heapIndex = 0;
    /* mtype 1: HOST_VISIBLE | HOST_COHERENT upload heap */
    pProps->memoryTypes[1].propertyFlags =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    pProps->memoryTypes[1].heapIndex = 1;
    /* mtype 2: HOST_VISIBLE | HOST_COHERENT | HOST_CACHED system memory */
    pProps->memoryTypes[2].propertyFlags =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
        VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    pProps->memoryTypes[2].heapIndex = 1;
    /* mtype 3: DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT (BAR1/ReBAR) */
    pProps->memoryTypes[3].propertyFlags =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    pProps->memoryTypes[3].heapIndex = 0;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateDevice(
    VkPhysicalDevice phys, const VkDeviceCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkDevice *pDev)
{
    (void)phys;
    (void)ci;
    (void)alloc;
    *pDev = (VkDevice)(uintptr_t)&g_mock_dev_obj;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyDevice(
    VkDevice dev, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetDeviceQueue(
    VkDevice dev, uint32_t family, uint32_t index, VkQueue *pQ)
{
    (void)dev;
    if (family < 2 && index < 2)
        *pQ = (VkQueue)(uintptr_t)&g_queues[family][index];
    else
        *pQ = VK_NULL_HANDLE;
}

static VKAPI_ATTR void VKAPI_CALL mock_GetDeviceQueue2(
    VkDevice dev, const VkDeviceQueueInfo2 *info, VkQueue *pQ)
{
    mock_GetDeviceQueue(dev, info->queueFamilyIndex, info->queueIndex, pQ);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_AllocateMemory(
    VkDevice dev, const VkMemoryAllocateInfo *info,
    const VkAllocationCallbacks *alloc, VkDeviceMemory *pMem)
{
    (void)dev;
    (void)alloc;
    if (info->memoryTypeIndex >= 4) return VK_ERROR_OUT_OF_DEVICE_MEMORY;

    pthread_mutex_lock(&g_mock.lock);
    int idx = -1;
    for (int i = 0; i < MOCK_MAX_ALLOCS; i++) {
        if (!g_mock.allocs[i].in_use) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&g_mock.lock);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }

    size_t sz = (size_t)info->allocationSize;
    bool use_mmap = (sz >= (4 * 1024 * 1024));
    uint8_t *data = NULL;
    if (use_mmap) {
        void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            pthread_mutex_unlock(&g_mock.lock);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        data = (uint8_t *)p;
    } else {
        data = calloc(1, sz ? sz : 1);
        if (!data) {
            pthread_mutex_unlock(&g_mock.lock);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }

    if (info->memoryTypeIndex == 0 && g_mock.poison_vram && !use_mmap)
        memset(data, 0xA5, sz);

    g_mock.allocs[idx] = (MockAlloc){
        .in_use = true,
        .mtype = info->memoryTypeIndex,
        .size = sz,
        .data = data,
        .mmap_backed = use_mmap,
    };
    g_mock.alloc_calls_by_mtype[info->memoryTypeIndex]++;
    pthread_mutex_unlock(&g_mock.lock);

    *pMem = (VkDeviceMemory)(uintptr_t)(idx + 1);
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_FreeMemory(
    VkDevice dev, VkDeviceMemory mem, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
    if (mem == VK_NULL_HANDLE) return;
    int idx = (int)((uintptr_t)mem - 1);
    pthread_mutex_lock(&g_mock.lock);
    if (idx >= 0 && idx < MOCK_MAX_ALLOCS && g_mock.allocs[idx].in_use) {
        if (g_mock.allocs[idx].mmap_backed)
            munmap(g_mock.allocs[idx].data, g_mock.allocs[idx].size);
        else
            free(g_mock.allocs[idx].data);
        g_mock.allocs[idx].in_use = false;
        g_mock.allocs[idx].data = NULL;
        g_mock.free_calls++;
    }
    pthread_mutex_unlock(&g_mock.lock);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_MapMemory(
    VkDevice dev, VkDeviceMemory mem, VkDeviceSize offset,
    VkDeviceSize size, VkMemoryMapFlags flags, void **ppData)
{
    (void)dev;
    (void)size;
    (void)flags;
    int idx = (int)((uintptr_t)mem - 1);
    pthread_mutex_lock(&g_mock.lock);
    if (idx < 0 || idx >= MOCK_MAX_ALLOCS || !g_mock.allocs[idx].in_use) {
        pthread_mutex_unlock(&g_mock.lock);
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    *ppData = g_mock.allocs[idx].data + offset;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_MapMemory2(
    VkDevice dev, const VkMemoryMapInfo *info, void **ppData)
{
    return mock_MapMemory(dev, info->memory, info->offset, info->size, info->flags, ppData);
}

static VKAPI_ATTR void VKAPI_CALL mock_UnmapMemory(VkDevice dev, VkDeviceMemory mem) {
    (void)dev;
    (void)mem;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_UnmapMemory2(
    VkDevice dev, const VkMemoryUnmapInfo *info)
{
    (void)dev;
    (void)info;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_FlushMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    (void)dev;
    (void)ranges;
    pthread_mutex_lock(&g_mock.lock);
    g_mock.flush_pass_calls += count;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_InvalidateMappedMemoryRanges(
    VkDevice dev, uint32_t count, const VkMappedMemoryRange *ranges)
{
    (void)dev;
    (void)ranges;
    pthread_mutex_lock(&g_mock.lock);
    g_mock.invalidate_pass_calls += count;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateBuffer(
    VkDevice dev, const VkBufferCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkBuffer *pBuf)
{
    (void)dev;
    (void)alloc;
    MockBuffer *b = calloc(1, sizeof(*b));
    if (!b) return VK_ERROR_OUT_OF_HOST_MEMORY;
    b->magic = 0x42554646;
    b->alloc_idx = -1;
    b->size = (size_t)ci->size;
    *pBuf = (VkBuffer)(uintptr_t)b;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyBuffer(
    VkDevice dev, VkBuffer buf, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
    free((MockBuffer *)(uintptr_t)buf);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BindBufferMemory(
    VkDevice dev, VkBuffer buf, VkDeviceMemory mem, VkDeviceSize offset)
{
    (void)dev;
    MockBuffer *b = (MockBuffer *)(uintptr_t)buf;
    b->alloc_idx = (int)((uintptr_t)mem - 1);
    b->bind_offset = offset;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateCommandPool(
    VkDevice dev, const VkCommandPoolCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkCommandPool *pPool)
{
    (void)dev;
    (void)ci;
    (void)alloc;
    *pPool = (VkCommandPool)(uintptr_t)&g_mock_pool_obj;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroyCommandPool(
    VkDevice dev, VkCommandPool pool, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)pool;
    (void)alloc;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_AllocateCommandBuffers(
    VkDevice dev, const VkCommandBufferAllocateInfo *ai, VkCommandBuffer *pCbs)
{
    (void)dev;
    for (uint32_t i = 0; i < ai->commandBufferCount; i++) {
        MockCmdBuf *cb = calloc(1, sizeof(*cb));
        if (!cb) return VK_ERROR_OUT_OF_HOST_MEMORY;
        cb->magic = 0x434D4442;
        pCbs[i] = (VkCommandBuffer)(uintptr_t)cb;
    }
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_ResetCommandBuffer(
    VkCommandBuffer cmd, VkCommandBufferResetFlags flags)
{
    (void)flags;
    MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)cmd;
    cb->count = 0;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_BeginCommandBuffer(
    VkCommandBuffer cmd, const VkCommandBufferBeginInfo *bi)
{
    (void)bi;
    MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)cmd;
    cb->count = 0;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_EndCommandBuffer(VkCommandBuffer cmd) {
    (void)cmd;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdCopyBuffer(
    VkCommandBuffer cmd, VkBuffer src, VkBuffer dst,
    uint32_t regionCount, const VkBufferCopy *pRegions)
{
    MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)cmd;
    if (cb->count + regionCount > cb->cap) {
        size_t ncap = cb->cap ? cb->cap * 2 : 64;
        while (ncap < cb->count + regionCount) ncap *= 2;
        MockCopyCmd *nc = realloc(cb->cmds, ncap * sizeof(MockCopyCmd));
        if (!nc) return;
        cb->cmds = nc;
        cb->cap = ncap;
    }
    for (uint32_t i = 0; i < regionCount; i++) {
        cb->cmds[cb->count++] = (MockCopyCmd){
            .src = src,
            .dst = dst,
            .region = pRegions[i],
        };
    }
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdPipelineBarrier(
    VkCommandBuffer cmd, VkPipelineStageFlags srcStage, VkPipelineStageFlags dstStage,
    VkDependencyFlags dep, uint32_t mbCnt, const VkMemoryBarrier *mbs,
    uint32_t bmbCnt, const VkBufferMemoryBarrier *bmbs,
    uint32_t imbCnt, const VkImageMemoryBarrier *imbs)
{
    (void)cmd;
    (void)srcStage;
    (void)dstStage;
    (void)dep;
    (void)mbCnt;
    (void)mbs;
    (void)bmbCnt;
    (void)bmbs;
    (void)imbCnt;
    (void)imbs;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateSemaphore(
    VkDevice dev, const VkSemaphoreCreateInfo *ci,
    const VkAllocationCallbacks *alloc, VkSemaphore *pSem)
{
    (void)dev;
    (void)alloc;
    MockSemaphore *s = calloc(1, sizeof(*s));
    if (!s) return VK_ERROR_OUT_OF_HOST_MEMORY;
    s->magic = 0x53454D41;
    uint64_t init_val = 0;
    for (const VkBaseInStructure *n = ci->pNext; n; n = n->pNext) {
        if (n->sType == VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO) {
            const VkSemaphoreTypeCreateInfo *t = (const VkSemaphoreTypeCreateInfo *)n;
            init_val = t->initialValue;
        }
    }
    atomic_init(&s->counter, init_val);
    *pSem = (VkSemaphore)(uintptr_t)s;
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_DestroySemaphore(
    VkDevice dev, VkSemaphore sem, const VkAllocationCallbacks *alloc)
{
    (void)dev;
    (void)alloc;
    free((MockSemaphore *)(uintptr_t)sem);
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_WaitSemaphores(
    VkDevice dev, const VkSemaphoreWaitInfo *wi, uint64_t timeout)
{
    (void)dev;
    (void)wi;
    (void)timeout;
    pthread_mutex_lock(&g_mock.lock);
    g_mock.wait_semaphores_calls++;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_GetSemaphoreCounterValue(
    VkDevice dev, VkSemaphore sem, uint64_t *pVal)
{
    (void)dev;
    MockSemaphore *s = (MockSemaphore *)(uintptr_t)sem;
    *pVal = atomic_load_explicit(&s->counter, memory_order_acquire);
    pthread_mutex_lock(&g_mock.lock);
    g_mock.get_counter_calls++;
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static void execute_cmd_buf_locked(MockCmdBuf *cb) {
    if (!cb) return;
    for (size_t i = 0; i < cb->count; i++) {
        MockCopyCmd *c = &cb->cmds[i];
        MockBuffer *sb = (MockBuffer *)(uintptr_t)c->src;
        MockBuffer *db = (MockBuffer *)(uintptr_t)c->dst;
        if (!sb || !db || sb->alloc_idx < 0 || db->alloc_idx < 0) continue;
        MockAlloc *sa = &g_mock.allocs[sb->alloc_idx];
        MockAlloc *da = &g_mock.allocs[db->alloc_idx];
        if (!sa->in_use || !da->in_use) continue;
        size_t soff = (size_t)(sb->bind_offset + c->region.srcOffset);
        size_t doff = (size_t)(db->bind_offset + c->region.dstOffset);
        size_t sz = (size_t)c->region.size;
        if (soff + sz <= sa->size && doff + sz <= da->size)
            memcpy(da->data + doff, sa->data + soff, sz);
        if (g_mock.last_submit_regions < MOCK_MAX_LAST_REGS)
            g_mock.last_regions[g_mock.last_submit_regions] = c->region;
        g_mock.last_submit_regions++;
        g_mock.last_submit_bytes += sz;
        g_mock.total_dma_regions++;
        g_mock.total_dma_bytes += sz;
    }
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_QueueSubmit(
    VkQueue queue, uint32_t submitCount, const VkSubmitInfo *pSubmits, VkFence fence)
{
    (void)fence;
    MockQueue *q = (MockQueue *)(uintptr_t)queue;
    pthread_mutex_lock(&g_mock.lock);
    if (q->family == 1) {
        g_mock.dma_submits++;
        g_mock.last_submit_regions = 0;
        g_mock.last_submit_bytes = 0;
        for (uint32_t i = 0; i < submitCount; i++) {
            for (uint32_t j = 0; j < pSubmits[i].commandBufferCount; j++)
                execute_cmd_buf_locked((MockCmdBuf *)(uintptr_t)pSubmits[i].pCommandBuffers[j]);
        }
    } else {
        g_mock.app_submits++;
    }
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_QueueSubmit2(
    VkQueue queue, uint32_t submitCount, const VkSubmitInfo2 *pSubmits, VkFence fence)
{
    (void)fence;
    MockQueue *q = (MockQueue *)(uintptr_t)queue;
    pthread_mutex_lock(&g_mock.lock);
    if (q->family == 1) {
        g_mock.dma_submits++;
        g_mock.last_submit_regions = 0;
        g_mock.last_submit_bytes = 0;
        for (uint32_t i = 0; i < submitCount; i++) {
            for (uint32_t j = 0; j < pSubmits[i].commandBufferInfoCount; j++) {
                MockCmdBuf *cb = (MockCmdBuf *)(uintptr_t)pSubmits[i].pCommandBufferInfos[j].commandBuffer;
                execute_cmd_buf_locked(cb);
            }
            for (uint32_t j = 0; j < pSubmits[i].signalSemaphoreInfoCount; j++) {
                MockSemaphore *s = (MockSemaphore *)(uintptr_t)pSubmits[i].pSignalSemaphoreInfos[j].semaphore;
                if (s) atomic_store_explicit(&s->counter, pSubmits[i].pSignalSemaphoreInfos[j].value, memory_order_release);
            }
        }
    } else {
        g_mock.app_submits++;
        for (uint32_t i = 0; i < submitCount; i++) {
            if (pSubmits[i].waitSemaphoreInfoCount > 0) {
                g_mock.app_waits_injected++;
                for (uint32_t j = 0; j < pSubmits[i].waitSemaphoreInfoCount; j++) {
                    MockSemaphore *s = (MockSemaphore *)(uintptr_t)pSubmits[i].pWaitSemaphoreInfos[j].semaphore;
                    uint64_t want = pSubmits[i].pWaitSemaphoreInfos[j].value;
                    if (s && atomic_load_explicit(&s->counter, memory_order_acquire) < want)
                        g_mock.timeline_wait_violated = true;
                }
            }
        }
    }
    pthread_mutex_unlock(&g_mock.lock);
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_DeviceWaitIdle(VkDevice dev) {
    (void)dev;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_QueueWaitIdle(VkQueue queue) {
    (void)queue;
    return VK_SUCCESS;
}

static VKAPI_ATTR VkResult VKAPI_CALL mock_CreateCuModuleNVX(void) {
    return VK_SUCCESS;
}

static VKAPI_ATTR void VKAPI_CALL mock_CmdCuLaunchKernelNVX(void) {
}

static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL mock_GetDeviceProcAddr(VkDevice dev, const char *name) {
    (void)dev;
    if (!name) return NULL;
    if (strcmp(name, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)mock_GetDeviceProcAddr;
    if (strcmp(name, "vkDestroyDevice") == 0) return (PFN_vkVoidFunction)mock_DestroyDevice;
    if (strcmp(name, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)mock_GetDeviceQueue;
    if (strcmp(name, "vkGetDeviceQueue2") == 0) return (PFN_vkVoidFunction)mock_GetDeviceQueue2;
    if (strcmp(name, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)mock_AllocateMemory;
    if (strcmp(name, "vkFreeMemory") == 0) return (PFN_vkVoidFunction)mock_FreeMemory;
    if (strcmp(name, "vkMapMemory") == 0) return (PFN_vkVoidFunction)mock_MapMemory;
    if (strcmp(name, "vkMapMemory2") == 0 || strcmp(name, "vkMapMemory2KHR") == 0)
        return (PFN_vkVoidFunction)mock_MapMemory2;
    if (strcmp(name, "vkUnmapMemory") == 0) return (PFN_vkVoidFunction)mock_UnmapMemory;
    if (strcmp(name, "vkUnmapMemory2") == 0 || strcmp(name, "vkUnmapMemory2KHR") == 0)
        return (PFN_vkVoidFunction)mock_UnmapMemory2;
    if (strcmp(name, "vkFlushMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)mock_FlushMappedMemoryRanges;
    if (strcmp(name, "vkInvalidateMappedMemoryRanges") == 0) return (PFN_vkVoidFunction)mock_InvalidateMappedMemoryRanges;
    if (strcmp(name, "vkCreateBuffer") == 0) return (PFN_vkVoidFunction)mock_CreateBuffer;
    if (strcmp(name, "vkDestroyBuffer") == 0) return (PFN_vkVoidFunction)mock_DestroyBuffer;
    if (strcmp(name, "vkBindBufferMemory") == 0) return (PFN_vkVoidFunction)mock_BindBufferMemory;
    if (strcmp(name, "vkCreateCommandPool") == 0) return (PFN_vkVoidFunction)mock_CreateCommandPool;
    if (strcmp(name, "vkDestroyCommandPool") == 0) return (PFN_vkVoidFunction)mock_DestroyCommandPool;
    if (strcmp(name, "vkAllocateCommandBuffers") == 0) return (PFN_vkVoidFunction)mock_AllocateCommandBuffers;
    if (strcmp(name, "vkResetCommandBuffer") == 0) return (PFN_vkVoidFunction)mock_ResetCommandBuffer;
    if (strcmp(name, "vkBeginCommandBuffer") == 0) return (PFN_vkVoidFunction)mock_BeginCommandBuffer;
    if (strcmp(name, "vkEndCommandBuffer") == 0) return (PFN_vkVoidFunction)mock_EndCommandBuffer;
    if (strcmp(name, "vkCmdCopyBuffer") == 0) return (PFN_vkVoidFunction)mock_CmdCopyBuffer;
    if (strcmp(name, "vkCmdPipelineBarrier") == 0) return (PFN_vkVoidFunction)mock_CmdPipelineBarrier;
    if (strcmp(name, "vkCreateSemaphore") == 0) return (PFN_vkVoidFunction)mock_CreateSemaphore;
    if (strcmp(name, "vkDestroySemaphore") == 0) return (PFN_vkVoidFunction)mock_DestroySemaphore;
    if (strcmp(name, "vkWaitSemaphores") == 0 || strcmp(name, "vkWaitSemaphoresKHR") == 0)
        return (PFN_vkVoidFunction)mock_WaitSemaphores;
    if (strcmp(name, "vkGetSemaphoreCounterValue") == 0 || strcmp(name, "vkGetSemaphoreCounterValueKHR") == 0)
        return (PFN_vkVoidFunction)mock_GetSemaphoreCounterValue;
    if (strcmp(name, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)mock_QueueSubmit;
    if (strcmp(name, "vkQueueSubmit2") == 0 || strcmp(name, "vkQueueSubmit2KHR") == 0)
        return (PFN_vkVoidFunction)mock_QueueSubmit2;
    if (strcmp(name, "vkDeviceWaitIdle") == 0) return (PFN_vkVoidFunction)mock_DeviceWaitIdle;
    if (strcmp(name, "vkQueueWaitIdle") == 0) return (PFN_vkVoidFunction)mock_QueueWaitIdle;
    /* NGX / DLSS extension entry points */
    if (strcmp(name, "vkCreateCuModuleNVX") == 0) return (PFN_vkVoidFunction)mock_CreateCuModuleNVX;
    if (strcmp(name, "vkCmdCuLaunchKernelNVX") == 0) return (PFN_vkVoidFunction)mock_CmdCuLaunchKernelNVX;
    return NULL;
}

__attribute__((visibility("default")))
VKAPI_ATTR VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pVersion) {
    pthread_mutex_lock(&g_mock.lock);
    g_mock.negotiate_calls++;
    pthread_mutex_unlock(&g_mock.lock);
    if (pVersion && *pVersion > 6) *pVersion = 6;
    return VK_SUCCESS;
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkCreateInstance") == 0) return (PFN_vkVoidFunction)mock_CreateInstance;
    if (strcmp(name, "vkDestroyInstance") == 0) return (PFN_vkVoidFunction)mock_DestroyInstance;
    if (strcmp(name, "vkEnumeratePhysicalDevices") == 0) return (PFN_vkVoidFunction)mock_EnumeratePhysicalDevices;
    if (strcmp(name, "vkGetPhysicalDeviceQueueFamilyProperties") == 0)
        return (PFN_vkVoidFunction)mock_GetPhysicalDeviceQueueFamilyProperties;
    if (strcmp(name, "vkGetPhysicalDeviceMemoryProperties") == 0)
        return (PFN_vkVoidFunction)mock_GetPhysicalDeviceMemoryProperties;
    if (strcmp(name, "vkCreateDevice") == 0) return (PFN_vkVoidFunction)mock_CreateDevice;
    return mock_GetDeviceProcAddr(VK_NULL_HANDLE, name);
}

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetPhysicalDeviceProcAddr(VkInstance inst, const char *name) {
    (void)inst;
    if (!name) return NULL;
    if (strcmp(name, "vkGetPhysicalDeviceMemoryProperties") == 0)
        return (PFN_vkVoidFunction)mock_GetPhysicalDeviceMemoryProperties;
    return NULL;
}

#else /* Test runner executable */

#define CHECK(cond, fmt, ...)                                                   \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,      \
                    ##__VA_ARGS__);                                             \
            return 1;                                                           \
        }                                                                       \
    } while (0)

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static bool uffd_wp_async_available(int *out_errno) {
    int fd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    if (fd < 0) {
        if (out_errno) *out_errno = errno;
        return false;
    }
    struct uffdio_api api = { .api = UFFD_API, .features = UFFD_FEATURE_WP_ASYNC };
    if (ioctl(fd, UFFDIO_API, &api) < 0 || !(api.features & UFFD_FEATURE_WP_ASYNC)) {
        if (out_errno) *out_errno = errno ? errno : ENOTSUP;
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

static MockAlloc *get_mock_alloc(MockIcdState *ms, VkDeviceMemory mem) {
    int idx = (int)((uintptr_t)mem - 1);
    if (idx < 0 || idx >= MOCK_MAX_ALLOCS || !ms->allocs[idx].in_use) return NULL;
    return &ms->allocs[idx];
}

typedef struct {
    uint8_t *base;
    size_t page_size;
    int tid;
    int iterations;
    _Atomic bool *stop;
} WriterArg;

static void *writer_thread(void *arg) {
    WriterArg *wa = (WriterArg *)arg;
    for (int iter = 1; iter <= wa->iterations; iter++) {
        for (int p = 0; p < 8; p++) {
            size_t page_idx = (size_t)(wa->tid * 8 + p);
            uint8_t *page = wa->base + page_idx * wa->page_size;
            uint64_t val = ((uint64_t)wa->tid << 48) | ((uint64_t)p << 32) | (uint64_t)iter;
            memcpy(page + 64, &val, sizeof(val));
            memcpy(page + wa->page_size - 64, &val, sizeof(val));
        }
        /* Also write into a shared page at thread-private 128-byte stripes */
        uint8_t *shared = wa->base + 32 * wa->page_size;
        uint64_t sval = 0xAA00000000000000ULL | ((uint64_t)wa->tid << 32) | (uint64_t)iter;
        memcpy(shared + (size_t)wa->tid * 128, &sval, sizeof(sval));
        if ((iter & 7) == 0) sched_yield();
    }
    return NULL;
}

typedef struct {
    VkDevice dev;
    PFN_vkAllocateMemory alloc_mem;
    PFN_vkMapMemory map_mem;
    PFN_vkUnmapMemory unmap_mem;
    PFN_vkFreeMemory free_mem;
    _Atomic bool *stop;
    _Atomic int failures;
} ChurnArg;

static void *alloc_churn_thread(void *arg) {
    ChurnArg *ca = (ChurnArg *)arg;
    for (int i = 0; i < 40 && !atomic_load(ca->stop); i++) {
        VkMemoryAllocateInfo mai = {
            .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            .allocationSize = 128 * 1024,
            .memoryTypeIndex = 1,
        };
        VkDeviceMemory m = VK_NULL_HANDLE;
        if (ca->alloc_mem(ca->dev, &mai, NULL, &m) != VK_SUCCESS) {
            atomic_fetch_add(&ca->failures, 1);
            break;
        }
        void *p = NULL;
        if (ca->map_mem(ca->dev, m, 0, mai.allocationSize, 0, &p) != VK_SUCCESS || !p) {
            atomic_fetch_add(&ca->failures, 1);
            ca->free_mem(ca->dev, m, NULL);
            break;
        }
        memset(p, (i & 0x7f) + 1, 256);
        ca->unmap_mem(ca->dev, m);
        ca->free_mem(ca->dev, m, NULL);
    }
    return NULL;
}

static void submit_app_q2(PFN_vkQueueSubmit2 fn, VkQueue q, VkCommandBuffer dummy_cb) {
    VkCommandBufferSubmitInfo cbsi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO,
        .commandBuffer = dummy_cb,
    };
    VkSubmitInfo2 si2 = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2,
        .commandBufferInfoCount = 1,
        .pCommandBufferInfos = &cbsi,
    };
    fn(q, 1, &si2, VK_NULL_HANDLE);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <libvk_egpu_upload_shadow.so> <libmock_vk_icd.so>\n", argv[0]);
        return 2;
    }

    const char *shim_path = argv[1];
    const char *mock_path = argv[2];
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);

    setenv("EGPU_SHADOW_REAL_ICD", mock_path, 1);
    setenv("EGPU_SHADOW_MIN_SIZE", "65536", 1);
    setenv("EGPU_SHADOW_STATS", "1", 1);

    void *mock_h = dlopen(mock_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(mock_h != NULL, "dlopen mock failed: %s", dlerror());
    MockIcdState *(*get_state)(void) = NULL;
    *(void **)&get_state = dlsym(mock_h, "mock_icd_get_state");
    CHECK(get_state != NULL, "dlsym mock_icd_get_state failed");
    MockIcdState *ms = get_state();

    void *shim_h = dlopen(shim_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(shim_h != NULL, "dlopen shim failed: %s", dlerror());

    PFN_vk_icdNegotiateLoaderICDInterfaceVersion negotiate = NULL;
    PFN_vk_icdGetInstanceProcAddr gipa = NULL;
    PFN_vk_icdGetPhysicalDeviceProcAddr gpdpa = NULL;
    *(void **)&negotiate = dlsym(shim_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    *(void **)&gipa = dlsym(shim_h, "vk_icdGetInstanceProcAddr");
    *(void **)&gpdpa = dlsym(shim_h, "vk_icdGetPhysicalDeviceProcAddr");
    CHECK(negotiate != NULL, "missing vk_icdNegotiateLoaderICDInterfaceVersion");
    CHECK(gipa != NULL, "missing vk_icdGetInstanceProcAddr");
    CHECK(gpdpa != NULL, "missing vk_icdGetPhysicalDeviceProcAddr");

    /* 1. Negotiate ICD interface & create instance/device */
    uint32_t ver = 7;
    CHECK(negotiate(&ver) == VK_SUCCESS, "negotiate failed");
    CHECK(ver == 6 && ms->negotiate_calls == 1, "negotiate forwarding mismatch: ver=%u calls=%u",
          ver, ms->negotiate_calls);

    PFN_vkCreateInstance pCreateInstance = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(pCreateInstance != NULL, "missing vkCreateInstance");
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO };
    VkInstance inst = VK_NULL_HANDLE;
    CHECK(pCreateInstance(&ici, NULL, &inst) == VK_SUCCESS, "vkCreateInstance failed");

    CHECK(gpdpa(inst, "vkGetPhysicalDeviceMemoryProperties") != NULL,
          "vk_icdGetPhysicalDeviceProcAddr passthrough failed");

    PFN_vkEnumeratePhysicalDevices pEnumPhys =
        (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    uint32_t pcnt = 1;
    VkPhysicalDevice phys = VK_NULL_HANDLE;
    CHECK(pEnumPhys(inst, &pcnt, &phys) == VK_SUCCESS && pcnt == 1, "EnumeratePhysicalDevices failed");

    PFN_vkCreateDevice pCreateDevice = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = 0,
        .queueCount = 1,
        .pQueuePriorities = &prio,
    };
    VkDeviceCreateInfo dci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &qci,
    };
    VkDevice dev = VK_NULL_HANDLE;
    CHECK(pCreateDevice(phys, &dci, NULL, &dev) == VK_SUCCESS, "vkCreateDevice failed");

    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    CHECK(gdpa != NULL, "missing vkGetDeviceProcAddr");

    PFN_vkDestroyDevice pDestroyDevice = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue pGetQueue = (PFN_vkGetDeviceQueue)gdpa(dev, "vkGetDeviceQueue");
    PFN_vkAllocateMemory pAlloc = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
    PFN_vkFreeMemory pFree = (PFN_vkFreeMemory)gdpa(dev, "vkFreeMemory");
    PFN_vkMapMemory pMap = (PFN_vkMapMemory)gdpa(dev, "vkMapMemory");
    PFN_vkMapMemory2 pMap2 = (PFN_vkMapMemory2)gdpa(dev, "vkMapMemory2");
    PFN_vkUnmapMemory pUnmap = (PFN_vkUnmapMemory)gdpa(dev, "vkUnmapMemory");
    PFN_vkUnmapMemory2 pUnmap2 = (PFN_vkUnmapMemory2)gdpa(dev, "vkUnmapMemory2");
    PFN_vkFlushMappedMemoryRanges pFlush = (PFN_vkFlushMappedMemoryRanges)gdpa(dev, "vkFlushMappedMemoryRanges");
    PFN_vkInvalidateMappedMemoryRanges pInval =
        (PFN_vkInvalidateMappedMemoryRanges)gdpa(dev, "vkInvalidateMappedMemoryRanges");
    PFN_vkQueueSubmit pSubmit = (PFN_vkQueueSubmit)gdpa(dev, "vkQueueSubmit");
    PFN_vkQueueSubmit2 pSubmit2 = (PFN_vkQueueSubmit2)gdpa(dev, "vkQueueSubmit2");
    PFN_vkCreateCommandPool pCreatePool = (PFN_vkCreateCommandPool)gdpa(dev, "vkCreateCommandPool");
    PFN_vkAllocateCommandBuffers pAllocCbs = (PFN_vkAllocateCommandBuffers)gdpa(dev, "vkAllocateCommandBuffers");

    VkQueue app_q = VK_NULL_HANDLE;
    pGetQueue(dev, 0, 0, &app_q);
    CHECK(app_q != VK_NULL_HANDLE, "GetDeviceQueue failed");

    VkCommandPoolCreateInfo pci = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO };
    VkCommandPool app_pool = VK_NULL_HANDLE;
    CHECK(pCreatePool(dev, &pci, NULL, &app_pool) == VK_SUCCESS, "CreateCommandPool failed");
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = app_pool,
        .commandBufferCount = 1,
    };
    VkCommandBuffer dummy_cb = VK_NULL_HANDLE;
    CHECK(pAllocCbs(dev, &cbai, &dummy_cb) == VK_SUCCESS, "AllocateCommandBuffers failed");

    /* 2. NGX/DLSS passthrough + DEVICE_LOCAL isolation (always runs) */
    CHECK(gdpa(dev, "vkCreateCuModuleNVX") != NULL, "NGX vkCreateCuModuleNVX passthrough failed");
    CHECK(gdpa(dev, "vkCmdCuLaunchKernelNVX") != NULL, "NGX vkCmdCuLaunchKernelNVX passthrough failed");

    /* Pure DEVICE_LOCAL VRAM must never be promoted or modified by upload-shadow */
    VkMemoryAllocateInfo vram_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 0,
    };
    VkDeviceMemory vram_isolated = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &vram_mai, NULL, &vram_isolated) == VK_SUCCESS, "DEVICE_LOCAL alloc failed");
    MockAlloc *vram_a = get_mock_alloc(ms, vram_isolated);
    CHECK(vram_a != NULL && vram_a->mtype == 0, "DEVICE_LOCAL alloc mtype wrong");
    for (size_t i = 0; i < vram_a->size; i += 4096)
        CHECK(vram_a->data[i] == 0xA5, "DEVICE_LOCAL VRAM poison altered unexpectedly");

    /* DEVICE_LOCAL | HOST_VISIBLE (BAR1/mtype 3) must pass through untouched */
    VkMemoryAllocateInfo bar1_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 3,
    };
    VkDeviceMemory bar1_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &bar1_mai, NULL, &bar1_mem) == VK_SUCCESS, "BAR1 alloc failed");
    MockAlloc *bar1_a = get_mock_alloc(ms, bar1_mem);
    CHECK(bar1_a != NULL && bar1_a->mtype == 3, "BAR1 mtype must stay 3");
    void *bar1_ptr = NULL;
    CHECK(pMap(dev, bar1_mem, 0, bar1_mai.allocationSize, 0, &bar1_ptr) == VK_SUCCESS, "BAR1 map failed");
    CHECK(bar1_ptr == bar1_a->data, "BAR1 mapping must point directly to real ICD memory");
    VkMappedMemoryRange bar1_rng = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
        .memory = bar1_mem,
        .offset = 0,
        .size = VK_WHOLE_SIZE,
    };
    CHECK(pFlush(dev, 1, &bar1_rng) == VK_SUCCESS && ms->flush_pass_calls == 1,
          "non-shadow FlushMappedMemoryRanges must pass through");
    CHECK(pInval(dev, 1, &bar1_rng) == VK_SUCCESS && ms->invalidate_pass_calls == 1,
          "non-shadow InvalidateMappedMemoryRanges must pass through");
    pUnmap(dev, bar1_mem);
    pFree(dev, bar1_mem, NULL);

    /* Disqualifying pNext chains (NGX export, dedicated image, import fd/hostptr) & small alloc */
    VkMemoryAllocateInfo small_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = 16 * 1024,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory small_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &small_mai, NULL, &small_mem) == VK_SUCCESS, "small alloc failed");
    CHECK(get_mock_alloc(ms, small_mem)->mtype == 1, "small alloc (<64KB) must not be promoted");
    pFree(dev, small_mem, NULL);

    VkMemoryDedicatedAllocateInfo ded_img = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
        .image = (VkImage)(uintptr_t)0x1234,
    };
    VkMemoryAllocateInfo ded_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .pNext = &ded_img,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory ded_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &ded_mai, NULL, &ded_mem) == VK_SUCCESS, "dedicated image alloc failed");
    CHECK(get_mock_alloc(ms, ded_mem)->mtype == 1, "dedicated image alloc must not be promoted");
    pFree(dev, ded_mem, NULL);

    VkExportMemoryAllocateInfo exp_info = {
        .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
        .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT,
    };
    VkMemoryAllocateInfo exp_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .pNext = &exp_info,
        .allocationSize = 256 * 1024,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory exp_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &exp_mai, NULL, &exp_mem) == VK_SUCCESS, "export alloc failed");
    CHECK(get_mock_alloc(ms, exp_mem)->mtype == 1, "NGX/external export alloc must not be promoted");
    pFree(dev, exp_mem, NULL);

    printf("PASS: icd_negotiate_ngx_passthrough_and_device_local_isolation\n");

    int uffd_err = 0;
    if (!uffd_wp_async_available(&uffd_err)) {
        printf("SKIP: userfaultfd_subtests (errno=%d: %s)\n", uffd_err, strerror(uffd_err));
        pFree(dev, vram_isolated, NULL);
        pDestroyDevice(dev, NULL);
        dlclose(shim_h);
        dlclose(mock_h);
        return 0;
    }

    /* 3. First-touch full-page overwrite of 0xA5-poisoned VRAM */
    size_t buf_sz = (ps < 16384) ? (256 * 1024) : (16 * ps);
    VkMemoryAllocateInfo up_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = buf_sz,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory up_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &up_mai, NULL, &up_mem) == VK_SUCCESS, "upload alloc failed");
    MockAlloc *up_vram = get_mock_alloc(ms, up_mem);
    CHECK(up_vram != NULL && up_vram->mtype == 0,
          "eligible upload alloc must be promoted to VRAM mtype 0 (got %u)",
          up_vram ? up_vram->mtype : 99);
    CHECK(up_vram->data[0] == 0xA5 && up_vram->data[ps * 3 + 7] == 0xA5,
          "mock VRAM must start poisoned with 0xA5");

    uint8_t *up_ptr = NULL;
    CHECK(pMap(dev, up_mem, 0, buf_sz, 0, (void **)&up_ptr) == VK_SUCCESS && up_ptr != NULL,
          "upload map failed");
    CHECK(up_ptr != up_vram->data, "shadow pointer must be separate from VRAM");

    /* Shadow Flush/Invalidate should be swallowed without hitting real ICD */
    VkMappedMemoryRange sh_rng = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
        .memory = up_mem,
        .offset = 0,
        .size = VK_WHOLE_SIZE,
    };
    uint32_t fl_before = ms->flush_pass_calls;
    uint32_t iv_before = ms->invalidate_pass_calls;
    CHECK(pFlush(dev, 1, &sh_rng) == VK_SUCCESS && ms->flush_pass_calls == fl_before,
          "shadow FlushMappedMemoryRanges should not forward");
    CHECK(pInval(dev, 1, &sh_rng) == VK_SUCCESS && ms->invalidate_pass_calls == iv_before,
          "shadow InvalidateMappedMemoryRanges should not forward");

    uint64_t m1 = 0x1122334455667788ULL;
    uint64_t m2 = 0xDEADBEEFCAFEBABEULL;
    memcpy(up_ptr + 16, &m1, sizeof(m1));
    memcpy(up_ptr + ps * 3 + 128, &m2, sizeof(m2));

    submit_app_q2(pSubmit2, app_q, dummy_cb);

    CHECK(ms->dma_submits == 1, "expected 1 DMA submit, got %u", ms->dma_submits);
    CHECK(ms->last_submit_bytes == 2 * ps,
          "first-touch must upload exactly 2 full pages (%zu B), got %llu B",
          2 * ps, (unsigned long long)ms->last_submit_bytes);
    CHECK(ms->app_waits_injected == 1, "expected timeline semaphore wait injected into QueueSubmit2");
    CHECK(!ms->timeline_wait_violated, "timeline semaphore ordering violated");

    /* Verify every single byte of touched pages 0 and 3 has ZERO 0xA5 poison left */
    for (size_t i = 0; i < ps; i++) {
        uint8_t expect = (i >= 16 && i < 24) ? ((const uint8_t *)&m1)[i - 16] : 0x00;
        CHECK(up_vram->data[i] == expect,
              "page 0 byte %zu mismatch: got 0x%02x expected 0x%02x", i, up_vram->data[i], expect);
    }
    for (size_t i = 0; i < ps; i++) {
        uint8_t expect = (i >= 128 && i < 136) ? ((const uint8_t *)&m2)[i - 128] : 0x00;
        CHECK(up_vram->data[ps * 3 + i] == expect,
              "page 3 byte %zu mismatch: got 0x%02x expected 0x%02x",
              i, up_vram->data[ps * 3 + i], expect);
    }
    /* Untouched page 1 remains untouched */
    CHECK(up_vram->data[ps + 42] == 0xA5, "untouched page 1 should not have been copied");
    /* Isolated DEVICE_LOCAL VRAM remains untouched */
    CHECK(vram_a->data[0] == 0xA5 && vram_a->data[ps] == 0xA5, "DEVICE_LOCAL alloc was corrupted");

    printf("PASS: first_touch_full_page_overwrite_of_0xA5_vram\n");

    /* 4. Sparse sub-page diff + coalescing (COPY_COALESCE_GAP=512) */
    uint64_t m3 = 0xFEEDFACE12345678ULL;
    memcpy(up_ptr + 256, &m3, sizeof(m3));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->dma_submits == 2, "expected 2 DMA submits, got %u", ms->dma_submits);
    CHECK(ms->last_submit_regions == 1 && ms->last_submit_bytes == 8,
          "sparse 8B diff expected 1 region / 8B, got %u regions / %llu B",
          ms->last_submit_regions, (unsigned long long)ms->last_submit_bytes);
    CHECK(memcmp(up_vram->data + 256, &m3, sizeof(m3)) == 0, "sparse 8B update not in VRAM");

    /* Coalesce two writes separated by 248 bytes (<= 512B gap) into 1 copy */
    uint64_t c1 = 0xCAFEBABE00000001ULL;
    uint64_t c2 = 0xCAFEBABE00000002ULL;
    memcpy(up_ptr + 1024, &c1, sizeof(c1));
    memcpy(up_ptr + 1024 + 256, &c2, sizeof(c2));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->last_submit_regions == 1,
          "writes 248B apart should coalesce into 1 region, got %u", ms->last_submit_regions);
    CHECK(ms->last_regions[0].srcOffset == 1024 && ms->last_regions[0].size == 264,
          "coalesced region expected off=1024 size=264, got off=%llu size=%llu",
          (unsigned long long)ms->last_regions[0].srcOffset,
          (unsigned long long)ms->last_regions[0].size);
    CHECK(memcmp(up_vram->data + 1024, &c1, sizeof(c1)) == 0 &&
          memcmp(up_vram->data + 1024 + 256, &c2, sizeof(c2)) == 0,
          "coalesced writes missing in VRAM");

    /* Two writes separated by > 512B gap stay separate sparse regions */
    uint64_t s1 = 0x0102030405060708ULL;
    uint64_t s2 = 0x1112131415161718ULL;
    memcpy(up_ptr + 64, &s1, sizeof(s1));
    memcpy(up_ptr + 2048, &s2, sizeof(s2));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->last_submit_regions == 2 && ms->last_submit_bytes == 16,
          "disjoint sparse writes expected 2 regions / 16B, got %u / %llu B",
          ms->last_submit_regions, (unsigned long long)ms->last_submit_bytes);
    CHECK(memcmp(up_vram->data + 64, &s1, sizeof(s1)) == 0 &&
          memcmp(up_vram->data + 2048, &s2, sizeof(s2)) == 0,
          "disjoint sparse writes missing in VRAM");

    /* Clean submit: zero DMA work */
    uint32_t subs_before = ms->dma_submits;
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->dma_submits == subs_before, "clean submit should trigger 0 DMA submits");

    /* Unmap final scan + MapMemory2/UnmapMemory2 + legacy QueueSubmit */
    uint64_t u1 = 0x9988776655443322ULL;
    memcpy(up_ptr + 512, &u1, sizeof(u1));
    pUnmap(dev, up_mem);
    VkSubmitInfo leg_si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &dummy_cb,
    };
    CHECK(pSubmit(app_q, 1, &leg_si, VK_NULL_HANDLE) == VK_SUCCESS, "legacy QueueSubmit failed");
    CHECK(memcmp(up_vram->data + 512, &u1, sizeof(u1)) == 0,
          "unmap final scan + legacy QueueSubmit missed update");

    VkMemoryMapInfo mmi = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_MAP_INFO,
        .memory = up_mem,
        .offset = 0,
        .size = buf_sz,
    };
    void *up_ptr2 = NULL;
    CHECK(pMap2(dev, &mmi, &up_ptr2) == VK_SUCCESS && up_ptr2 == up_ptr, "MapMemory2 failed");
    uint64_t u2 = 0x5566778899AABBCCULL;
    memcpy((uint8_t *)up_ptr2 + 520, &u2, sizeof(u2));
    VkMemoryUnmapInfo mui = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_UNMAP_INFO,
        .memory = up_mem,
    };
    CHECK(pUnmap2(dev, &mui) == VK_SUCCESS, "UnmapMemory2 failed");
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(memcmp(up_vram->data + 520, &u2, sizeof(u2)) == 0, "MapMemory2/UnmapMemory2 missed update");

    printf("PASS: sparse_subpage_diff_and_coalescing\n");

    /* 5. RING_SIZE=256 wraparound with ring_waits=0 and wp_ioctls=0 */
    CHECK(pMap(dev, up_mem, 0, buf_sz, 0, (void **)&up_ptr) == VK_SUCCESS, "remap failed");
    for (uint32_t i = 0; i < 320; i++) {
        uint64_t v = 0x4200000000000000ULL | (uint64_t)i;
        memcpy(up_ptr + 384, &v, sizeof(v));
        submit_app_q2(pSubmit2, app_q, dummy_cb);
    }
    CHECK(ms->wait_semaphores_calls == 0,
          "expected ring_waits=0 (0 vkWaitSemaphores calls), got %u", ms->wait_semaphores_calls);
    CHECK(ms->get_counter_calls > 0, "expected vkGetSemaphoreCounterValue fast path to run");
    uint64_t last_ring_v = 0;
    memcpy(&last_ring_v, up_vram->data + 384, sizeof(last_ring_v));
    CHECK(last_ring_v == (0x4200000000000000ULL | 319ULL), "ring wraparound final data mismatch");
    pUnmap(dev, up_mem);
    pFree(dev, up_mem, NULL);

    printf("PASS: ring_wraparound_ring_waits_0\n");

    /* 6. Concurrent writer stress + concurrent alloc/free churn */
    size_t stress_sz = 40 * ps;
    if (stress_sz < 512 * 1024) stress_sz = 512 * 1024;
    VkMemoryAllocateInfo st_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = stress_sz,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory st_mem = VK_NULL_HANDLE;
    CHECK(pAlloc(dev, &st_mai, NULL, &st_mem) == VK_SUCCESS, "stress alloc failed");
    MockAlloc *st_vram = get_mock_alloc(ms, st_mem);
    CHECK(st_vram != NULL && st_vram->mtype == 0, "stress alloc not promoted");
    uint8_t *st_ptr = NULL;
    CHECK(pMap(dev, st_mem, 0, stress_sz, 0, (void **)&st_ptr) == VK_SUCCESS, "stress map failed");

    _Atomic bool stop_flag = false;
    pthread_t writers[4];
    WriterArg wargs[4];
    for (int t = 0; t < 4; t++) {
        wargs[t] = (WriterArg){
            .base = st_ptr,
            .page_size = ps,
            .tid = t,
            .iterations = 400,
            .stop = &stop_flag,
        };
        CHECK(pthread_create(&writers[t], NULL, writer_thread, &wargs[t]) == 0,
              "pthread_create writer %d failed", t);
    }

    pthread_t churn_thr;
    ChurnArg carg = {
        .dev = dev,
        .alloc_mem = pAlloc,
        .map_mem = pMap,
        .unmap_mem = pUnmap,
        .free_mem = pFree,
        .stop = &stop_flag,
        .failures = 0,
    };
    CHECK(pthread_create(&churn_thr, NULL, alloc_churn_thread, &carg) == 0,
          "pthread_create churn failed");

    for (int s = 0; s < 200; s++) {
        submit_app_q2(pSubmit2, app_q, dummy_cb);
        usleep(100);
    }
    for (int t = 0; t < 4; t++) pthread_join(writers[t], NULL);
    atomic_store(&stop_flag, true);
    pthread_join(churn_thr, NULL);
    CHECK(atomic_load(&carg.failures) == 0, "concurrent alloc/free churn had failures");

    /* Final drain submit after writers quiesce must capture 100% of final state */
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    for (int t = 0; t < 4; t++) {
        for (int p = 0; p < 8; p++) {
            size_t page_idx = (size_t)(t * 8 + p);
            uint64_t expect = ((uint64_t)t << 48) | ((uint64_t)p << 32) | 400ULL;
            uint64_t got_a = 0, got_b = 0;
            memcpy(&got_a, st_vram->data + page_idx * ps + 64, sizeof(got_a));
            memcpy(&got_b, st_vram->data + page_idx * ps + ps - 64, sizeof(got_b));
            CHECK(got_a == expect && got_b == expect,
                  "concurrent stress lost write on t=%d p=%d: got %llx/%llx want %llx",
                  t, p, (unsigned long long)got_a, (unsigned long long)got_b,
                  (unsigned long long)expect);
        }
        uint64_t sexpect = 0xAA00000000000000ULL | ((uint64_t)t << 32) | 400ULL;
        uint64_t sgot = 0;
        memcpy(&sgot, st_vram->data + 32 * ps + (size_t)t * 128, sizeof(sgot));
        CHECK(sgot == sexpect, "concurrent shared-page stripe t=%d mismatch: got %llx want %llx",
              t, (unsigned long long)sgot, (unsigned long long)sexpect);
    }
    pUnmap(dev, st_mem);
    pFree(dev, st_mem, NULL);

    printf("PASS: concurrent_writer_stress\n");

    /* 7. 64 MiB lazy allocation latency < 5 ms */
    ms->poison_vram = false;
    const size_t BIG_SZ = 64 * 1024 * 1024;
    VkMemoryAllocateInfo big_mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = BIG_SZ,
        .memoryTypeIndex = 1,
    };
    VkDeviceMemory big_mem = VK_NULL_HANDLE;
    uint8_t *big_ptr = NULL;

    double t0 = now_ms();
    CHECK(pAlloc(dev, &big_mai, NULL, &big_mem) == VK_SUCCESS, "64MiB alloc failed");
    CHECK(pMap(dev, big_mem, 0, BIG_SZ, 0, (void **)&big_ptr) == VK_SUCCESS && big_ptr != NULL,
          "64MiB map failed");
    double alloc_ms = now_ms() - t0;

    MockAlloc *big_vram = get_mock_alloc(ms, big_mem);
    CHECK(big_vram != NULL && big_vram->mtype == 0, "64MiB alloc not promoted");
    CHECK(alloc_ms < 5.0, "64MiB lazy alloc+map took %.3f ms (limit < 5.0 ms)", alloc_ms);

    /* Touch 1 single page in the middle of 64 MiB; only 1 page should be copied */
    size_t mid_off = 32 * 1024 * 1024;
    uint64_t big_magic = 0x13579BDF2468ACE0ULL;
    memcpy(big_ptr + mid_off + 32, &big_magic, sizeof(big_magic));
    submit_app_q2(pSubmit2, app_q, dummy_cb);
    CHECK(ms->last_submit_bytes == ps,
          "64MiB single-page touch copied %llu B, expected %zu B",
          (unsigned long long)ms->last_submit_bytes, ps);
    CHECK(memcmp(big_vram->data + mid_off + 32, &big_magic, sizeof(big_magic)) == 0,
          "64MiB single-page data mismatch in VRAM");

    /* Emit a live [egpu-shadow-v7 stats] line if >2s hasn't elapsed yet, to verify wp_ioctls=0 & ring_waits=0 */
    if (getenv("EGPU_SHADOW_TEST_WAIT_STATS")) {
        struct timespec ts = { .tv_sec = 2, .tv_nsec = 50000000L };
        nanosleep(&ts, NULL);
        big_magic ^= 1ULL;
        memcpy(big_ptr + mid_off + 32, &big_magic, sizeof(big_magic));
        submit_app_q2(pSubmit2, app_q, dummy_cb);
    }

    pUnmap(dev, big_mem);
    pFree(dev, big_mem, NULL);
    ms->poison_vram = true;

    printf("PASS: lazy_64mib_alloc_latency (%.3f ms < 5.0 ms)\n", alloc_ms);

    /* Final DEVICE_LOCAL isolation check */
    CHECK(vram_a->data[0] == 0xA5 && vram_a->data[vram_a->size - 1] == 0xA5,
          "DEVICE_LOCAL VRAM isolation broken at end of suite");
    pFree(dev, vram_isolated, NULL);
    pDestroyDevice(dev, NULL);
    dlclose(shim_h);
    dlclose(mock_h);

    printf("ALL_TESTS_PASSED\n");
    return 0;
}
#endif
