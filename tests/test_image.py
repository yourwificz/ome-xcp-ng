# SPDX-License-Identifier: Apache-2.0
"""Small, synthetic inputs only. No Dell binaries, VM access or root privileges."""

import contextlib
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

from ome_xcp import CAPACITY, FILES, agent, image

K1 = "6.4.0-150600.23.130-default"
K2 = "6.4.0-150600.23.81-default"
ROOT = "/dev/OMCAppVG/LVRoot"
SCRIPT = b"""#!/bin/bash
hard_disk_allocated() {
    active_disk=$(grep "^/dev/sd" /proc/mounts | awk '{print $1}')
    lsblk -lb -nd -o SIZE "${active_disk}"
}
if [ "$1" = -hda ]; then hard_disk_allocated; fi
"""


def qcow(size, backing=0, flags=0):
    data = bytearray(size)
    struct.pack_into(">4sIQI", data, 0, b"QFI\xfb", 3, backing, 0)
    struct.pack_into(">Q", data, 72, flags)
    return bytes(data)


class Guest:
    def __init__(self):
        self.data = {
            "/etc/os-release": b'ID="sles"\nVERSION_ID="15.6"\n',
            "/etc/selinux/config": b"SELINUX=enforcing\n",
            image.RESOURCE_SCRIPT: SCRIPT,
        }
        for k in (K1, K2):
            self.data["/boot/initrd-" + k] = b"old"
        self.links = {"/boot/vmlinuz": "/boot/vmlinuz-" + K1, "/boot/initrd": "/boot/initrd-" + K1}
        self.modules = ["kernel/drivers/block/xen-blkfront.ko.zst", "kernel/drivers/net/xen-netfront.ko.zst"]
        self.mounts = []
        self.generated = []
        self.bad_initrd = None
        self.bad_abi = False

    def inspect_os(self):
        return [ROOT]

    def inspect_get_arch(self, root):
        return "x86_64"

    def inspect_get_mountpoints(self, root):
        return {"/": root, "/boot/efi": "/dev/sda2"}

    def umount_all(self):
        pass

    def mount_ro(self, dev, path):
        self.mounts.append(("ro", path))

    def mount(self, dev, path):
        self.mounts.append(("rw", path))

    def is_dir(self, path):
        return True

    def is_file(self, path, followsymlinks=False):
        return path in self.data

    def is_symlink(self, path):
        return path in self.links

    def realpath(self, path):
        return self.links[path]

    readlink = realpath
    exists = is_file

    def filesize(self, path):
        return len(self.data[path])

    def read_file(self, path):
        return self.data[path]

    def find(self, path):
        if path == "/boot/efi/EFI":
            return ["/boot/bootx64.efi"]
        return self.modules

    def ls(self, path):
        if path == "/boot":
            return [f"{f}-{k}" for f in ("initrd", "vmlinuz") for k in (K1, K2)]
        if path == "/lib/modules":
            return [K1, K2]
        raise AssertionError(path)

    def command_out(self, argv, dest):
        self.check_call(argv)
        path = argv[-1]
        k = path.removeprefix("/boot/initrd-").removesuffix(".ome48-new")
        lines = ["lvm"]
        if self.data[path] == b"new" and k != self.bad_initrd:
            lines += [f"file usr/lib/modules/{k}/{m}" for m in self.modules]
        Path(dest).write_text("\n".join(lines))

    def check_call(self, argv):
        assert argv[:2] == ["/bin/sh", "-c"] and argv[3] == "ome-helper"

    def command(self, argv):
        self.check_call(argv)
        cmd = argv[4:]
        if cmd[0] == "modinfo":
            return "wrong" if self.bad_abi else cmd[-1].split("/")[3] + " SMP"
        if cmd[0] == "modprobe":
            return f"insmod /usr/lib/modules/{cmd[2]}/{cmd[-1]}.ko.zst"
        if cmd[0] == "dracut":
            assert "--no-hostonly" in cmd and "--force-drivers" in cmd and "--kver" in cmd
            assert "xen-blkfront xen-netfront" in cmd
            self.generated.append(cmd[-2])
            self.data[cmd[-1]] = b"new"
        elif cmd[0] == "bash":
            subprocess.run(["/bin/bash", "-n"], check=True, input=self.data[cmd[-1]])
        elif cmd[0] != "depmod":
            raise AssertionError(cmd)
        return ""

    def write(self, path, data):
        self.data[path] = data

    def statns(self, path):
        return {"st_mode": 0o100755, "st_uid": 0, "st_gid": 0}

    def mv(self, src, dest):
        self.data[dest] = self.data.pop(src)

    def chmod(self, path, mode):
        pass

    def chown(self, uid, gid, path):
        assert uid == gid == 0

    def touch(self, path):
        self.data[path] = b""

    def ln_s(self, target, link):
        self.links[link] = target

    def checksum(self, kind, path):
        return hashlib.new(kind, self.data[path]).hexdigest()

    def upload(self, src, dest):
        self.data[dest] = Path(src).read_bytes()

    def sync(self):
        pass


class Images(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.zip = self.root / "source.zip"
        self.out = self.root / "result"
        with zipfile.ZipFile(self.zip, "w") as archive:
            archive.writestr("../data.qcow2-1", qcow(256))
            archive.writestr("../system.qcow2", qcow(4096))
        self.source = self.zip.read_bytes()
        self.guest = Guest()
        self.compare_errors = False

    def tearDown(self):
        self.assertEqual(self.zip.read_bytes(), self.source)
        self.assertFalse(list(self.root.glob(".ome-work-*")))

    def qemu(self, args):
        command = args[1]
        if command == "info":
            return json.dumps({"format": args[4], "virtual-size": CAPACITY})
        if command == "convert":
            self.assertIn("subformat=dynamic,force_size=on", args)
            args[-1].write_bytes(args[-2].read_bytes())
        elif command == "compare":
            if self.compare_errors and args[-1].name == FILES[1]:
                raise RuntimeError("comparison failed")
            self.assertEqual(args[-1].read_bytes(), args[-2].read_bytes())
        elif command != "check":
            raise AssertionError(command)

    def simulate(self, inspect=False):
        @contextlib.contextmanager
        def appliance(path, rw, note):
            self.assertEqual(path.name, "disk-0.qcow2")
            self.assertEqual(rw, not inspect)
            yield self.guest
        with patch.object(image, "ZIP_HASH", hashlib.sha256(self.source).hexdigest()), \
                patch.object(image, "appliance", appliance), patch.object(image, "run", self.qemu):
            image.process(self.zip, None if inspect else self.out, note=lambda msg: None)

    def test_hash_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            image.process(self.zip, self.out, note=lambda msg: None)
        self.assertFalse(self.out.exists())

    def test_no_overwrite(self):
        self.out.mkdir()
        with self.assertRaisesRegex(RuntimeError, "new output"):
            self.simulate()

    def test_header(self):
        f = self.root / "input"
        for bad in (b"bad", qcow(128, backing=2), qcow(128, flags=4)):
            f.write_bytes(bad)
            with self.assertRaises(RuntimeError):
                image.check_header(f)

    def test_inspect(self):
        old = self.guest.data.copy()
        self.simulate(inspect=True)
        self.assertEqual(old, self.guest.data)
        self.assertEqual(self.guest.mounts, [("ro", "/"), ("ro", "/boot/efi")])
        self.assertFalse(self.out.exists())

    def test_build(self):
        self.simulate()
        self.assertEqual(set(self.guest.generated), {K1, K2})
        self.assertEqual(self.guest.mounts, [("rw", "/"), ("ro", "/boot/efi")])
        self.assertFalse((self.root / "data.qcow2-1").exists())
        self.assertEqual((self.out / FILES[0]).read_bytes(), qcow(4096))
        self.assertEqual((self.out / FILES[1]).read_bytes(), qcow(256))
        manifest = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual([x["name"] for x in manifest["disks"]], list(FILES))
        self.assertIsNone(manifest["agent"])
        self.assertIn(image.ASSIGNMENT.encode(), self.guest.data[image.RESOURCE_SCRIPT])

    def test_no_partial_output(self):
        self.compare_errors = True
        with self.assertRaisesRegex(RuntimeError, "comparison"):
            self.simulate()
        self.assertFalse(self.out.exists())

    def test_keep_complete_kernel(self):
        self.guest.data["/boot/initrd-" + K1] = b"new"
        self.simulate()
        self.assertEqual(self.guest.generated, [K2])

    def test_missing_driver(self):
        self.guest.modules.pop()
        with self.assertRaisesRegex(RuntimeError, "missing"):
            self.simulate()

    def test_wrong_abi(self):
        self.guest.bad_abi = True
        with self.assertRaisesRegex(RuntimeError, "ABI mismatch"):
            self.simulate()

    def test_bad_second_initrd(self):
        self.guest.bad_initrd = K2
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            self.simulate()
        self.assertEqual(self.guest.data["/boot/initrd-" + K1], b"old")
        self.assertEqual(self.guest.data[image.RESOURCE_SCRIPT], SCRIPT)

    def test_links_disagree(self):
        self.guest.links["/boot/initrd"] = "/boot/initrd-" + K2
        with self.assertRaisesRegex(RuntimeError, "different kernel"):
            self.simulate()

    def test_unknown_script(self):
        for body in (SCRIPT + SCRIPT, SCRIPT.replace(b"lsblk", b"df"), SCRIPT.replace(b"/dev/sd", b"/dev/vd")):
            with self.assertRaises(RuntimeError):
                image.patch_text(body)

    def test_disk_selection(self):
        for mount, want in (("xvda2 /boot/efi", "/dev/xvda"), ("sda12 /boot/efi", "/dev/sda"),
                            ("xvda2 /boot/efi.bak", ""), ("xvdb1 /data", "")):
            mounts = "/dev/mapper/root / ext4 rw 0 0\n/dev/" + mount + " vfat rw 0 0\n"
            out = subprocess.check_output(["/usr/bin/sed", "-nE", image.SELECTOR], input=mounts.encode())
            self.assertEqual(out.decode().strip(), want)

    def test_software_mode(self):
        from unittest.mock import MagicMock
        g = MagicMock()
        mod = types.SimpleNamespace(GuestFS=lambda **kwargs: g)
        with patch.dict("sys.modules", guestfs=mod), patch.object(image.os, "access", return_value=False):
            with image.appliance(self.zip, False, lambda msg: None):
                pass
        g.set_network.assert_called_once_with(False)
        g.set_backend_settings.assert_called_once_with(["force_tcg"])
        g.add_drive_opts.assert_called_once_with(str(self.zip), format="qcow2", readonly=True)
        g.shutdown.assert_called_once()
        g.close.assert_called_once()

    def test_agent_service(self):
        agent.install(self.guest, {agent.UNIT: (agent.SERVICE, 0o644)}, self.root)
        self.assertEqual(self.guest.links[agent.WANT], agent.UNIT)
        self.assertIn("/.autorelabel", self.guest.data)
        with self.assertRaisesRegex(RuntimeError, "overwrite"):
            agent.install(self.guest, {agent.UNIT: (agent.SERVICE, 0o644)}, self.root)
