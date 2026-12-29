# SPDX-License-Identifier: Apache-2.0
"""SSH transport and deployment of a locally built VHD pair."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import struct
import subprocess
import sys

from . import CAPACITY, FILES, MIB, RELEASE, ZIP_HASH, digest, image, log, require
from .agent import MAX_ISO

HOST_SCRIPT = Path(__file__).with_name("host.sh")
UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")


def ssh(host, *args, verbose=False):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", host),
            "Use an IPv4 address, DNS name or SSH alias without a username.")
    body = HOST_SCRIPT.read_text(encoding="utf-8")
    remote = shlex.join(["/bin/bash", "--noprofile", "--norc", "-c", body, "ome-xcp-ng", *args])
    debug = ["-v"] if verbose else []
    return ["/usr/bin/ssh", *debug, "-T", "-a", "-x", "-o", "ClearAllForwardings=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=6", "--", "root@" + host, remote]


def query(host, *args, verbose=False):
    result = subprocess.run(ssh(host, *args, verbose=verbose), stdin=subprocess.DEVNULL)
    require(result.returncode == 0, f"Remote {args[0]} failed (exit {result.returncode}).")


@contextlib.contextmanager
def session(command):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            yield proc
            proc.stdin.close()
            require(proc.stdout.read(1) == b"", "Unexpected output from the remote shell.")
            code = proc.wait(timeout=45)
            require(code == 0, f"Remote command failed (exit {code}).")
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            raise


def reply(proc, stage):
    """Report the exit status on EOF without echoing remote shell output."""
    line = proc.stdout.readline(128)
    if line:
        return line
    try:
        code = proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"SSH output closed before {stage}.") from None
    hint = " Check SSH diagnostics and the host logs." if code == 255 else " Check the host output above."
    raise RuntimeError(f"SSH closed before {stage} (exit {code})." + hint)


def read_tools(proc):
    match = re.fullmatch(rb"ISO ([0-9]{1,9}) ([a-f0-9]{64})\n", reply(proc, "the tools ISO header"))
    require(match and 65536 <= int(match[1]) <= MAX_ISO,
            "Invalid ISO response. Check SSH and the host tools package.")
    iso = proc.stdout.read(int(match[1]))
    require(len(iso) == int(match[1]) and hashlib.sha256(iso).hexdigest().encode() == match[2],
            "Incomplete or damaged guest tools ISO transfer.")
    return iso


def validate_vhd(stream, record, name):
    """Check independent dynamic VHD footer fields before connecting to a host."""
    st = os.fstat(stream.fileno())
    require(stat.S_ISREG(st.st_mode) and 2048 <= st.st_size <= CAPACITY + 2**30
            and st.st_size == record.get("bytes") and st.st_size % 512 == 0,
            f"Unexpected length: {name}")
    stream.seek(-512, os.SEEK_END)
    footer = stream.read(512)
    checksum = struct.unpack_from(">I", footer, 64)[0]
    require(footer[:8] == b"conectix" and struct.unpack_from(">Q", footer, 48)[0] == CAPACITY
            and struct.unpack_from(">I", footer, 60)[0] == 3
            and checksum == (~sum(footer[:64] + footer[68:]) & 0xFFFFFFFF),
            f"Invalid dynamic VHD footer: {name}")
    stream.seek(0)
    require(digest(stream) == record.get("sha256"), f"SHA-256 mismatch: {name}")
    stream.seek(0)


def verified_files(directory, stack):
    path = directory / "manifest.json"
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 65536,
            "Expected manifest.json in the build directory.")
    info = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(info, dict) and info.get("schema") == 1
            and info.get("source_sha256") == ZIP_HASH and info.get("release") == RELEASE
            and info.get("virtual_bytes") == CAPACITY, "Unexpected build manifest or release.")
    records = info.get("disks")
    require(isinstance(records, list) and len(records) == 2, "Expected exactly two disk records.")
    streams = []
    fields = []
    for name, row in zip(FILES, records, strict=True):
        src = directory / name
        require(isinstance(row, dict) and row.get("name") == name and src.is_file()
                and not src.is_symlink(), f"Missing or misplaced file: {name}")
        stream = stack.enter_context(src.open("rb"))
        log(f"Checking {name}")
        validate_vhd(stream, row, name)
        streams.append(stream)
        fields.extend([str(row["bytes"]), row["sha256"]])
    return streams, fields


def expect(proc, message):
    line = reply(proc, message.decode())
    require(line == message + b"\n", f"Missing remote confirmation: {message.decode()}.")


def send(proc, data):
    require(proc.stdin.write(data) == len(data), "Short SSH write.")


def transfer(proc, streams, fields, yes):
    if not yes:
        require(sys.stdin.isatty(), "Use a terminal to confirm, or explicitly pass --yes.")
        if input("Type CREATE to import both disks and create a halted VM: ").strip() != "CREATE":
            send(proc, b"CANCEL\n")
            proc.stdin.flush()
            return False
    send(proc, b"SEND\n")
    proc.stdin.flush()
    for i, stream in enumerate(streams):
        expect(proc, f"SEND {i}".encode())
        left = int(fields[i * 2])
        checksum = hashlib.sha256()
        log(f"Sending {FILES[i]} ({left:,} bytes)")
        while left:
            buf = stream.read(min(left, 4 * MIB))
            require(buf, "Local disk truncated during transfer.")
            send(proc, buf)
            checksum.update(buf)
            left -= len(buf)
        proc.stdin.flush()
        require(checksum.hexdigest() == fields[i * 2 + 1] and not stream.read(1),
                "Local file changed during transfer.")
    expect(proc, b"VERIFIED")
    return True


def commit(proc):
    log("Both SHA-256 checks passed on the host. Creating XAPI objects.")
    send(proc, b"COMMIT\n")
    proc.stdin.flush()
    line = reply(proc, "DONE").decode("ascii").rstrip("\n")
    require(line.startswith("DONE ") and UUID.fullmatch(line[5:]), "Missing final VM UUID.")
    return line[5:]


def deploy(host, directory, target, yes=False, *, agent_source=None, verbose=False):
    """Optionally fetch the agent and run the local build inside one SSH session."""
    phase = "before upload"
    vm = None
    try:
        with contextlib.ExitStack() as stack:
            if agent_source is not None:
                proc = stack.enter_context(session(ssh(host, "create", *target, verbose=verbose)))
                iso = read_tools(proc)
                log("Keeping this SSH session open for deployment.")
                image.process(agent_source, directory, iso)
                del iso
            streams, fields = verified_files(directory, stack)
            if agent_source is None:
                # A standalone deploy always verifies the local files before connecting.
                proc = stack.enter_context(session(ssh(host, "deploy", *target, *fields, verbose=verbose)))
            else:
                send(proc, ("DISKS " + " ".join(fields) + "\n").encode("ascii"))
                proc.stdin.flush()
            expect(proc, b"READY")
            phase = "upload"
            if transfer(proc, streams, fields, yes):
                # Any interruption from here onward may have left real host objects.
                phase = "commit"
                vm = commit(proc)
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt, EOFError):
        if phase == "before upload":
            log("No VHD upload started. This run requested no XAPI changes.")
        elif phase == "upload":
            log("Stopped before COMMIT. No XAPI changes requested. Check staging after a disconnect.")
        else:
            log("Deployment unconfirmed after COMMIT. Inspect the host and Xen Orchestra before any retry.")
        raise
    if vm is None:
        log("Cancelled before transfer.")
    else:
        log(f"Created halted VM {vm}. Verify the network and factory IP before first boot.")
        cli = shlex.quote(str(Path(__file__).resolve().parents[1] / "ome.py"))
        log(f"Status: /usr/bin/python3 -I {cli} "
            f"status --host {host} --vm {vm}")
    return vm
