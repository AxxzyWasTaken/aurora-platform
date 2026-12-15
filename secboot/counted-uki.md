# Boot counting with two verified system images

A UKI can pass signature verification and still fail to mount its system partition.
On an ARM64 guest, a signed systemd-boot loader gave the candidate three attempts,
then selected the previous signed UKI automatically. A separate successful update
remained selected across a cold start.

This is a recovery experiment for [the secure boot release tracker](https://github.com/aurora-silicon/aurora-platform/issues/57).
The current secure path puts the UKI directly at `EFI/BOOT/BOOTAA64.EFI`. It has no
intermediate loader to count attempts. The experiment uses disposable VM media only.
It changes neither the installed loader nor the update hooks.

## Test layout

The guest ran Linux [07adaadd88ab](https://github.com/aurora-silicon/linux/commit/07adaadd88abfb8a267ce1dbe38487df10395319)
with its matching signed modules, QEMU 11.0.1 and Fedora's ARM64 EDK II
`edk2-20260812-6.fc43` firmware with the QEMU variable service. It had no network or TPM.
The kernel reported Secure Boot enabled, the EFI SecureBoot value was 1, lockdown
was in integrity mode and module signature enforcement was on at every start.

Use two virtual disks. The first needs a writable FAT EFI system partition (ESP).
The loader renames the candidate there before entering Linux. The second disk stays
read-only and has two GPT pairs, one EROFS image and one dm-verity tree per release.

| ESP path | Contents at the start of each independent trial |
| --- | --- |
| `EFI/BOOT/BOOTAA64.EFI` | Signed systemd-boot for ARM64 |
| `EFI/Linux/aurora-1.efi` | Signed UKI A, version 1, last good |
| `EFI/Linux/aurora-2+3.efi` | Signed UKI B, version 2, three tries |
| `loader/loader.conf` | Timeout zero, editor off, no explicit default or saved selection |

Give both UKIs the same image ID and distinct image versions. Sign all three EFI
executables with the disposable guest db key and verify each with `sbverify`.
Use a fresh guest variable store with the test PK, KEK and db enrolled for each
independent trial. Preserve both the ESP and the variable store for follow-up boots.

## When a boot counts as good

1. Embed each slot's `usrhash=` in its signed UKI. Split the 32-byte root hash in half
   and use the halves as the GPT data and hash partition UUIDs. Resolve both from the
   booted hash. Record `LoaderEntrySelected`, `LoaderBootCountPath` and the ESP names.
2. Open dm-verity with `--restart-on-corruption`, mount the mapping read-only at
   `/usr` and read every block. The test used 257 blocks of 4 KiB per slot. Require
   verity status `verified` and check the release marker and content digest in the log.
3. The test initramfs runs `systemd-bless-boot --path=/efi good` only for a counted
   boot after the full read. Inspect the ESP again and check that the successful UKI
   lost its counter suffix. A distribution needs a later health decision, including
   successful startup of required services, before marking the release good.

## Observed transitions

The interrupted update contained all of B's data and just the 4 KiB header of its
20 KiB hash partition. One continuous VM process produced all four starts below.
The host never changed the selected image between starts.

| Start | Selected UKI | B filename after selection | Result |
| --- | --- | --- | --- |
| 1 | B | `aurora-2+2-1.efi` | Verity metadata block 1 failed, kernel restarted |
| 2 | B | `aurora-2+1-2.efi` | Same failure and restart |
| 3 | B | `aurora-2+0-3.efi` | Same failure and restart |
| 4 | A | `aurora-2+0-3.efi` | All blocks verified, no blessing of B |

Three controls distinguish recovery from accidental selection of A.

- **Complete B from the start.** B verified, the success service renamed it to
  `aurora-2.efi` and the next cold start used B without a counter.
- **Interrupted guest.** The host stopped the VM after B's first attempt was
  charged and before the success step. The next start used `aurora-2+1-2.efi`.
  B verified and the service marked attempt two good.
- **Repaired data after exhaustion.** Replacing the incomplete disk with the
  complete disk while retaining the exhausted ESP and variable store still selected
  A. Repair alone does not grant B more attempts. A future updater must verify the
  new pair and publish a fresh counted entry explicitly.

The loader, both UKIs and the configuration kept the same SHA-256 digests throughout.
The changing filenames are availability state. They do not authenticate a minimum
release version. This experiment covers an initramfs with verified `/usr`. It leaves
physical power loss during FAT writes, an installed distribution, failure after a
successful boot, rollback protection and the Mac firmware path untested.
