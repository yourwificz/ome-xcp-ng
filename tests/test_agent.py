# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual archive reader with synthetic ISO, RPM and cpio data."""

import ctypes as c
import gzip
import hashlib
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ome_xcp import agent


def archive(files, fmt):
    lib = c.CDLL("libarchive.so.13")
    ptr, integer, string, size = c.c_void_p, c.c_int, c.c_char_p, c.c_size_t

    def api(name, result, *args):
        f = getattr(lib, "archive_" + name)
        f.argtypes = args
        f.restype = result
        return f

    def ensure(ok):
        if not ok:
            raise RuntimeError(f"Unable to create {fmt} fixture")

    obj = api("write_new", ptr)()
    ensure(obj)
    try:
        ensure(api("write_set_format_" + fmt, integer, ptr)(obj) == 0)
        data = c.create_string_buffer(2 * 1024**2)
        used = size()
        ensure(api("write_open_memory", integer, ptr, ptr, size, ptr)(
            obj, data, len(data), c.byref(used)) == 0)
        for name, value in files.items():
            entry = api("entry_new", ptr)()
            try:
                api("entry_set_pathname", None, ptr, string)(entry, name.encode())
                api("entry_set_size", None, ptr, c.c_int64)(entry, len(value))
                api("entry_set_filetype", None, ptr, integer)(entry, stat.S_IFREG)
                api("entry_set_perm", None, ptr, integer)(entry, 0o755)
                ensure(api("write_header", integer, ptr, ptr)(obj, entry) == 0)
                ensure(api("write_data", c.c_ssize_t, ptr, string, size)(obj, value, len(value)) == len(value))
            finally:
                api("entry_free", None, ptr)(entry)
        ensure(api("write_close", integer, ptr)(obj) == 0)
        return data.raw[:used.value]
    finally:
        api("write_free", integer, ptr)(obj)


def package(arch=62):
    # Synthetic RPM lead and two empty headers, with a compressed newc payload.
    binary = b"\x7fELF\x02\x01" + bytes(12) + arch.to_bytes(2, "little") + bytes(range(256)) * 300
    cpio = archive({
        "./usr/sbin/xe-daemon": binary,
        "./usr/sbin/xe-linux-distribution": b"#!/bin/sh\necho os_distro=test\n",
        "./usr/share/doc/xe-guest-utilities-7.3/LICENSE": b"sample",
        "./etc/unrelated": b"excluded",
    }, "cpio_newc")
    lead = b"\xed\xab\xee\xdb\x03\x00" + bytes(72) + b"\x00\x05" + bytes(16)
    return lead + (b"\x8e\xad\xe8\x01" + bytes(12)) * 2 + gzip.compress(cpio, mtime=0)


class GuestTools(unittest.TestCase):
    current = "Linux/xe-guest-utilities-7.30.0-21.x86_64.rpm"
    legacy = current.replace(".x86_64", ".legacy.x86_64")
    old = current.replace("-21.", "-12.")
    manifest = b'XE_GUEST_UTILITIES_PKG_FILE_x86_64="xe-guest-utilities-7.30.0-21.x86_64.rpm"\n'

    def test_selected_payload(self):
        rpm = package()
        iso = archive({self.current: rpm, self.legacy: b"wrong", self.old: b"other",
                       "Linux/versions.rpm": self.manifest}, "iso9660")
        with patch.object(agent, "log"):
            files, info = agent.payload(iso)
        self.assertEqual(info, dict(rpm=self.current, rpm_sha256=hashlib.sha256(rpm).hexdigest(),
                                    iso_sha256=hashlib.sha256(iso).hexdigest()))
        self.assertEqual(files[agent.AGENT][1], 0o755)
        self.assertIn(b"os_distro", files[agent.DETECT][0])
        self.assertEqual(files[agent.UNIT], (agent.SERVICE, 0o644))
        self.assertEqual(files["/usr/share/doc/xe-guest-utilities-OME-LICENSE"][0], b"sample")
        self.assertEqual(len(files), 4)

    def test_legacy_excluded(self):
        iso = archive({self.current: b"current", self.legacy: b"legacy"}, "iso9660")
        self.assertEqual(agent.systemd_rpm(iso), (self.current, b"current"))

    def test_ambiguous_or_missing(self):
        for choices in ({self.legacy: b"old"}, {self.current: b"1", self.old: b"2"},
                        {self.old: b"old", "Linux/versions.rpm": self.manifest},
                        {self.current: b"1", "Linux/versions.rpm": self.manifest * 2}):
            with self.subTest(files=list(choices)), self.assertRaises(RuntimeError):
                agent.systemd_rpm(archive(choices, "iso9660"))

    def test_invalid_images(self):
        with patch.object(agent, "log"):
            for bad in (bytes(65536), archive({self.current: b"bad"}, "iso9660"),
                        archive({self.current: package(arch=183)}, "iso9660")):
                with self.assertRaises(RuntimeError):
                    agent.payload(bad)

    @unittest.skipUnless(Path("/usr/bin/systemd-analyze").is_file(), "requires systemd-analyze")
    def test_service(self):
        with tempfile.TemporaryDirectory() as work:
            for name in (agent.AGENT, agent.DETECT):
                path = Path(work) / name[1:]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
            unit = Path(work) / agent.UNIT[1:]
            unit.parent.mkdir(parents=True)
            unit.write_bytes(agent.SERVICE)
            for name in ("sysinit", "multi-user", "shutdown", "basic", "network", "local-fs"):
                (unit.parent / (name + ".target")).write_bytes(
                    b"[Unit]\nDescription=Test\nDefaultDependencies=no\n")
            subprocess.run(["/usr/bin/systemd-analyze", "verify", "--man=no", "--root", work,
                            unit.name], check=True)
