# SPDX-License-Identifier: Apache-2.0
"""Read only selected files from an XCP-ng guest tools ISO. Never run its installer."""

import ctypes as c
import hashlib
from pathlib import PurePosixPath
import re
import stat
import struct
import subprocess

from . import MIB, log, require

AGENT = "/usr/sbin/xe-daemon"
DETECT = "/usr/sbin/xe-linux-distribution"
UNIT = "/etc/systemd/system/xe-linux-distribution.service"
WANT = "/etc/systemd/system/multi-user.target.wants/xe-linux-distribution.service"
MAX_ISO = 128 * MIB
SERVICE = b"""[Unit]
Description=XCP-ng Linux guest agent
ConditionVirtualization=xen
After=local-fs.target network.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStartPre=/usr/sbin/xe-linux-distribution /var/cache/xe-linux-distribution
ExecStart=/usr/sbin/xe-daemon
Restart=always
RestartSec=30s
TimeoutStartSec=45s

[Install]
WantedBy=multi-user.target
"""


def selected(data, pattern, limit, fmt):
    """Use libarchive with no filesystem extraction and a bounded allowlist."""
    lib = c.CDLL("libarchive.so.13")
    ptr, integer, string, size_t = c.c_void_p, c.c_int, c.c_char_p, c.c_size_t

    def api(name, result, *args):
        f = getattr(lib, "archive_" + name)
        f.argtypes = args
        f.restype = result
        return f

    archive = api("read_new", ptr)()
    require(archive, "Could not initialize libarchive.")
    release = api("read_free", integer, ptr)
    error = api("error_string", string, ptr)

    def check(rc):
        if rc < 0:
            reason = (error(archive) or b"unknown error").decode(errors="replace")
            raise RuntimeError(f"libarchive {fmt}: {reason}")

    try:
        # The Linux RPM payload is a compressed cpio archive.
        check(api("read_support_filter_all", integer, ptr)(archive))
        check(api("read_support_format_" + fmt, integer, ptr)(archive))
        check(api("read_open_memory", integer, ptr, string, size_t)(archive, data, len(data)))
        advance = api("read_next_header", integer, ptr, c.POINTER(ptr))
        pathname = api("entry_pathname", string, ptr)
        size = api("entry_size", c.c_int64, ptr)
        filetype = api("entry_filetype", c.c_uint, ptr)
        read = api("read_data", c.c_ssize_t, ptr, ptr, size_t)
        entry = ptr()
        out = {}
        for _ in range(4096):
            status = advance(archive, c.byref(entry))
            if status == 1:  # ARCHIVE_EOF
                return out
            check(status)
            require(status == 0, "Invalid archive entry.")
            path = (pathname(entry) or b"").decode(errors="replace").removeprefix("./").lstrip("/")
            if filetype(entry) != stat.S_IFREG or not re.fullmatch(pattern, path, re.I | re.ASCII):
                continue
            n = size(entry)
            require(0 < n <= limit and len(out) < 12 and path not in out,
                    "Unexpected size or duplicate archive entry: " + path)
            buf = c.create_string_buffer(n)
            got = 0
            while got < n:
                part = read(archive, c.byref(buf, got), n - got)
                check(part)
                require(part > 0, "Truncated archive member: " + path)
                got += part
            out[path] = buf.raw
        raise RuntimeError(f"Too many entries in {fmt}.")
    finally:
        release(archive)


def systemd_rpm(iso):
    pattern = r"Linux/(?:versions\.rpm|(?:x86_64/)?xe-guest-utilities-[0-9][a-z0-9._+~-]*\.x86_64\.rpm)"
    entries = selected(iso, pattern, 64 * MIB, "iso9660")
    regular = [k for k in entries if k.lower().endswith(".x86_64.rpm")
               and not k.lower().endswith(".legacy.x86_64.rpm")]
    manifest = next((v for k, v in entries.items() if k.lower() == "linux/versions.rpm"), b"")
    rows = re.findall(rb"(?m)^XE_GUEST_UTILITIES_PKG_FILE_x86_64[ \t]*=[ \t]*(.*)$", manifest)
    if rows:
        require(len(rows) == 1, "Conflicting versions.rpm declarations.")
        names = rows[0].strip().strip(b"'\"").split()
        regular = [k for k in regular if PurePosixPath(k).name.encode("ascii") in names]
    require(len(regular) == 1, "Expected exactly one non-legacy x86_64 guest utilities RPM.")
    return regular[0], entries[regular[0]]


def payload(iso):
    require(65536 <= len(iso) <= MAX_ISO and iso[32769:32774] == b"CD001",
            "Expected an XCP-ng guest tools ISO.")
    name, rpm = systemd_rpm(iso)
    require(rpm.startswith(b"\xed\xab\xee\xdb"), "Invalid RPM header.")
    info = dict(iso_sha256=hashlib.sha256(iso).hexdigest(),
                rpm=name, rpm_sha256=hashlib.sha256(rpm).hexdigest())
    log(f"Guest agent: {name}, SHA-256 {info['rpm_sha256']}")
    members = selected(rpm, r"usr/sbin/(?:xe-daemon|xe-linux-distribution)|"
                       r"usr/share/(?:doc|licenses)/[a-z0-9.\-_/]+/LICENSE(?:\.txt)?",
                       32 * MIB, "cpio")
    binary = members.get(AGENT[1:], b"")
    script = members.get(DETECT[1:], b"")
    require(len(binary) > 65536 and binary.startswith(b"\x7fELF\x02\x01")
            and struct.unpack_from("<H", binary, 18)[0] == 62, "Missing x86-64 xe-daemon.")
    require(script.startswith(b"#!") and b"\x00" not in script and b"os_" in script,
            "Unrecognized OS detection script.")
    subprocess.run(["/bin/bash", "--noprofile", "--norc", "-n"], input=script,
                   check=True, env={"LC_ALL": "C"}, timeout=10)
    files = {AGENT: (binary, 0o755), DETECT: (script, 0o755), UNIT: (SERVICE, 0o644)}
    for path, data in members.items():
        if path.startswith("usr/share/"):
            files["/usr/share/doc/xe-guest-utilities-OME-LICENSE"] = (data, 0o644)
            break
    return files, info


def install(g, files, work):
    for path in (*files, WANT, "/usr/lib/systemd/system/xe-linux-distribution.service",
                 "/etc/init.d/xe-linux-distribution", "/usr/sbin/xen-guest-agent",
                 "/usr/bin/xen-guest-agent"):
        require(not g.exists(path) and not g.is_symlink(path), "Refusing to overwrite " + path)
    require(g.is_dir(str(PurePosixPath(WANT).parent)), "Missing multi-user.target.wants.")
    for i, (path, (data, mode)) in enumerate(files.items()):
        require(g.is_dir(str(PurePosixPath(path).parent)), "Missing parent for " + path)
        blob = work / f"payload-{i}"
        blob.write_bytes(data)
        g.upload(str(blob), path)
        g.chown(0, 0, path)
        g.chmod(mode, path)
        require(g.checksum("sha256", path) == hashlib.sha256(data).hexdigest(),
                "Guest file checksum mismatch: " + path)
    g.ln_s(UNIT, WANT)
    require(g.readlink(WANT) == UNIT, "Could not enable guest agent.")
    if g.is_file("/etc/selinux/config") and not g.exists("/.autorelabel"):
        if not re.search(rb"(?mi)^\s*SELINUX\s*=\s*disabled\s*$", g.read_file("/etc/selinux/config")):
            require(not g.is_symlink("/.autorelabel"), "Unexpected relabel marker.")
            g.touch("/.autorelabel")
