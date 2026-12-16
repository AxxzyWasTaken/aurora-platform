"""aurora-initrd-root without a usable EFI system partition handoff from Stage 1.

A boot path that skips the handoff (an older Stage 1 configuration, a proxy or
one-shot kboot) once made the unit exit before the converter's own fallback
ran, so sysroot.mount (Requires= the unit) hung in the emergency target with no
message. These tests source the real script with the real converter library,
fake the missing /chosen property and the disk tools, and run its main.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'libexec/aurora-initrd-root'
LIBRARY = ROOT / 'vendor/omarchy-mac-encrypt'
ROOT_UUID = '0f6e4d3c-2b1a-4098-8776-655443322110'
BOOT_UUID = '1a2b3c4d-5e6f-4a0b-9c1d-2e3f4a5b6c7d'
ESP_PARTUUID = '4cec36fc-adb8-4878-a378-849037bef36e'

# One stub for every disk tool the script may run. Calls are logged; the
# answers come from FIXTURE_* variables.
TOOL = r'''#!/bin/bash
tool=${0##*/}
printf '%s %s\n' "$tool" "$*" >> "$FIXTURE_LOG"
case $tool in
  udevadm)
    [[ $1 == wait ]] && exit "${FIXTURE_WAIT_STATUS:-0}"
    exit 0 ;;
  blkid)
    case "$*" in
      *"-t UUID=$FIXTURE_BOOT_UUID"*) [[ ${FIXTURE_BOOT_PRESENT:-0} == 1 ]] && echo /dev/fixture-boot ;;
      *"-s UUID -o value /dev/disk/by-partuuid/"*) printf '%s\n' "${FIXTURE_ESP_UUID:-}" ;;
    esac
    exit 0 ;;
  mount) exit 32 ;;
  plymouth|cryptsetup|findmnt|lsblk|umount) exit 1 ;;
esac
exit 0
'''


class InitrdHandoffTests(unittest.TestCase):
    def run_root(self, property_text=None, fstype='btrfs', fresh=False, root_found=True,
                 boot_present=True, wait_status=0, esp_uuid='4F4D-5801', layout=None,
                 run_main=True):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            tools = temporary / 'bin'
            tools.mkdir()
            for name in ('udevadm', 'blkid', 'mount', 'umount', 'findmnt', 'lsblk',
                         'cryptsetup', 'plymouth'):
                (tools / name).write_text(TOOL)
                (tools / name).chmod(0o755)
            (temporary / 'layout').write_text(layout if layout is not None else
                                              f'format=1\nroot_uuid={ROOT_UUID}\n'
                                              f'boot_uuid={BOOT_UUID}\nroot_subvolume=root\n')
            prop = temporary / 'aurora,efi-system-partition'
            if property_text is not None:
                prop.write_text(property_text + '\0')
            console = temporary / 'console'
            console.write_text('')
            log = temporary / 'log'
            log.write_text('')
            main = 'omarchy_mac_encrypt_main' if run_main else 'printf "%s|%s\\n" "$ESP_DEVICE" "$ESP_UUID"'
            body = textwrap.dedent(f'''
                source "$FIXTURE_SCRIPT"
                omarchy_mac_encrypt_resolve_root() {{ [[ $FIXTURE_ROOT_FOUND == 1 ]] || return 1; ROOT_DEV=/dev/fixture-root; }}
                omarchy_mac_encrypt_fstype() {{ printf '%s\\n' "$FIXTURE_FSTYPE"; }}
                omarchy_mac_encrypt_fresh_image() {{ [[ $FIXTURE_FRESH == 1 ]]; }}
                {main}
                ''')
            env = dict(os.environ,
                       PATH=f'{tools}:{os.environ["PATH"]}',
                       FIXTURE_SCRIPT=str(SCRIPT), FIXTURE_LOG=str(log),
                       FIXTURE_BOOT_UUID=BOOT_UUID,
                       FIXTURE_BOOT_PRESENT='1' if boot_present else '0',
                       FIXTURE_WAIT_STATUS=str(wait_status), FIXTURE_ESP_UUID=esp_uuid,
                       FIXTURE_ROOT_FOUND='1' if root_found else '0',
                       FIXTURE_FSTYPE=fstype, FIXTURE_FRESH='1' if fresh else '0',
                       AURORA_ENCRYPT_LIBRARY=str(LIBRARY),
                       AURORA_IMAGE_LAYOUT=str(temporary / 'layout'),
                       AURORA_ESP_PROPERTY=str(prop),
                       OMARCHY_MAC_ENCRYPT_CONSOLE=str(console),
                       OMARCHY_MAC_ENCRYPT_FAILED_FILE=str(temporary / 'failed'),
                       OMARCHY_MAC_ENCRYPT_PROGRESS_FILE=str(temporary / 'progress'),
                       OMARCHY_MAC_ENCRYPT_CMDLINE=str(temporary / 'cmdline'))
            result = subprocess.run(['bash', '-c', body], env=env, text=True,
                                    capture_output=True, timeout=30)
            return result, console.read_text(), log.read_text()

    def test_installed_root_boots_when_the_handoff_is_missing(self):
        result, console, _ = self.run_root(property_text=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('not a fresh image; leaving the root alone', result.stdout)
        self.assertIn('Stage 1 did not hand over the EFI system partition', console)
        self.assertIn('aurora,efi-system-partition is missing', console)

    def test_unresolvable_root_still_boots_when_the_handoff_is_missing(self):
        result, _, _ = self.run_root(property_text=None, root_found=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('leaving the root alone', result.stdout)

    def test_fresh_image_without_the_handoff_stops_with_a_message(self):
        result, console, _ = self.run_root(property_text=None, fresh=True)
        self.assertEqual(result.returncode, 1)
        # The failure overwrites the fixture console file (a real console
        # keeps both lines); the handoff line is also in the journal.
        self.assertIn('Stage 1 did not hand over the EFI system partition', result.stderr)
        self.assertIn('unusable on a fresh image', console)

    def test_image_luks_root_without_the_handoff_stops_with_a_message(self):
        result, console, _ = self.run_root(property_text=None, fstype='crypto_LUKS')
        self.assertEqual(result.returncode, 1)
        self.assertIn('the encryption journal and key are unreachable', console)

    def test_luks_root_without_image_partitions_is_left_to_sd_encrypt(self):
        # With no ESP volume ID known, only Boot decides whether this is an
        # image install; an empty ID must not match /dev/disk/by-uuid/ itself.
        result, _, _ = self.run_root(property_text=None, fstype='crypto_LUKS',
                                     boot_present=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('leaving unlock to sd-encrypt', result.stdout)

    def test_malformed_handoff_is_treated_as_missing(self):
        result, console, log = self.run_root(property_text='not-a-uuid')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('handoff is not a partition UUID', console)
        self.assertNotIn('udevadm wait', log)

    def test_handoff_device_that_never_appears_is_treated_as_missing(self):
        result, console, _ = self.run_root(property_text=ESP_PARTUUID, wait_status=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'{ESP_PARTUUID} did not appear', console)
        self.assertIn('leaving the root alone', result.stdout)

    def test_handoff_without_a_fat_volume_id_is_treated_as_missing(self):
        result, console, _ = self.run_root(property_text=ESP_PARTUUID, esp_uuid='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('has no FAT volume ID', console)

    def test_valid_handoff_names_the_esp_as_before(self):
        result, console, log = self.run_root(property_text=ESP_PARTUUID, run_main=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f'/dev/disk/by-partuuid/{ESP_PARTUUID}|4F4D-5801\n')
        self.assertEqual(console, '')
        self.assertIn(f'udevadm wait --timeout=60 /dev/disk/by-partuuid/{ESP_PARTUUID}', log)

    def test_unreadable_layout_says_so_on_the_console(self):
        result, console, _ = self.run_root(property_text=ESP_PARTUUID, layout='format=2\n')
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not read this Mac's Aurora image layout (status 1)", console)

    def test_sysroot_still_requires_the_unit(self):
        # Failing open would mount a fresh image's root unencrypted; the unit
        # itself now lets installed roots through and stops only with a message.
        conf = (ROOT / 'systemd/aurora-root-sysroot.conf').read_text()
        self.assertIn('Requires=aurora-initrd-root.service', conf)


if __name__ == '__main__':
    unittest.main()
