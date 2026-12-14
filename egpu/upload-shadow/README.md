# Aurora eGPU Vulkan Upload-Shadow Shim

Vulkan ICD shim (`libvk_egpu_upload_shadow.so`) for discrete NVIDIA eGPUs
attached over Thunderbolt / USB4.

## Why

On Thunderbolt / USB4 eGPUs, uncached CPU writes to `HOST_VISIBLE` upload
buffers and repeated GPU reads of host-resident upload heaps across the PCIe
tunnel add substantial latency and throttle GPU utilization.

This shim transparently promotes eligible `HOST_VISIBLE | HOST_COHERENT`
(non-cached, non-`DEVICE_LOCAL`) allocations of at least `EGPU_SHADOW_MIN_SIZE`
bytes into `DEVICE_LOCAL` VRAM paired with:

- A lazy anonymous CPU shadow mapping inside a 4 GiB contiguous virtual arena
  (`PROT_NONE` reserve, zero eager physical page faults).
- `userfaultfd` (`UFFD_FEATURE_WP_ASYNC`) write-protection combined with atomic
  `PAGEMAP_SCAN(PM_SCAN_WP_MATCHING)` across the active arena range — scanning
  only dirtied pages and re-arming write-protection in kernel space with zero
  per-submit `UFFDIO_WRITEPROTECT` ioctls.
- First-touch full-page staging so uninitialized VRAM is overwritten cleanly on
  first use, followed on subsequent updates by 64-byte sub-page diffing (ARM64
  NEON on `aarch64`, 64-bit word scan on `x86_64`) with copy coalescing
  (512-byte gap) into a cached host staging buffer.
- A dedicated private DMA queue (`RING_SIZE=256` command buffer ring) ordered
  with a timeline semaphore (`vkQueueSubmit2` wait injection, or
  `vkWaitSemaphores` fallback on legacy `vkQueueSubmit`) so DMA submissions
  never deadlock against application wait semaphores.

Dedicated image allocations, external/import/export memory allocations, and
`DEVICE_LOCAL` allocations (including NGX/DLSS buffers) pass straight through
to the underlying NVIDIA ICD untouched.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `EGPU_SHADOW_REAL_ICD` | Auto-detected `libGLX_nvidia.so.0` | Path to the real NVIDIA Vulkan ICD library to wrap. Checks `/opt/nvidia-620/lib/libGLX_nvidia.so.0`, `/usr/lib/libGLX_nvidia.so.0`, `/usr/lib64/libGLX_nvidia.so.0`, then `libGLX_nvidia.so.0`. |
| `EGPU_SHADOW_MIN_SIZE` | `65536` (64 KiB) | Minimum allocation size in bytes eligible for upload-shadow promotion (accepts decimal or `0x` hex). |
| `EGPU_SHADOW_DEBUG` | `0` | Set to `1` to log ICD load, device setup, promotions, and periodic DMA summaries to `stderr`. |
| `EGPU_SHADOW_STATS` | `0` | Set to `1` to print 2-second latency and throughput statistics (`sub/s`, `ioctls/sub`, `wp_ioctls`, `scan`/`diff`/`dma`/`app` timings, `ring_waits`, `tl_q`) to `stderr`. |

## Build and Install

Requires a C compiler, Vulkan headers (`vulkan-headers` / `libvulkan-dev`), and
at runtime Linux >= 6.7 (`PAGEMAP_SCAN` and `UFFD_FEATURE_WP_ASYNC`) plus the
NVIDIA Vulkan ICD.

```sh
make -C egpu/upload-shadow
```

Cross-compilation example:

```sh
make -C egpu/upload-shadow CC=aarch64-linux-gnu-gcc
```

Install from the repository root (opt-in target, intentionally separate from
default `make install` and pure-script `make install-egpu` so `arch=any`
packages such as `aurora-nvidia-egpu` remain architecture-independent):

```sh
make install-egpu-upload-shadow DESTDIR=/path/to/stage PREFIX=/usr LIBDIR=/usr/lib
```

This installs:

- `$(LIBDIR)/libvk_egpu_upload_shadow.so` (`0755`)
- `$(PREFIX)/share/vulkan/icd.d/nvidia_egpu_shadow_icd.json` (`0644`)
- `$(PREFIX)/share/doc/aurora-egpu-upload-shadow/README.md` (`0644`)

## Usage

Point the Vulkan loader at the generated ICD manifest via `VK_DRIVER_FILES`:

```sh
VK_DRIVER_FILES=/usr/share/vulkan/icd.d/nvidia_egpu_shadow_icd.json <application>
```

To inspect live upload-shadow statistics:

```sh
EGPU_SHADOW_STATS=1 \
VK_DRIVER_FILES=/usr/share/vulkan/icd.d/nvidia_egpu_shadow_icd.json <application>
```
