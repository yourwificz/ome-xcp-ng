# SPDX-License-Identifier: Apache-2.0
"""Validate the Dell ZIP, modify a private QCOW2 copy and export a VHD pair."""

import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import NamedTuple
import zipfile

from . import agent
from . import CAPACITY, FILES, GIB, MIB, RELEASE, VERSION, ZIP_HASH, digest, log, require

QEMU = "/usr/bin/qemu-img"
DRIVERS = ("xen-blkfront", "xen-netfront")
CONFIG = {"xen-blkfront": "XEN_BLKDEV_FRONTEND", "xen-netfront": "XEN_NETDEV_FRONTEND"}
KREL = re.compile(r"[0-9][A-Za-z0-9_.+-]{1,120}")


class Kernel(NamedTuple):
    release: str
    drivers: dict
    initrd: tuple | None


def run(args):
    p = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True, errors="replace")
    if p.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exited {p.returncode}: "
                           + (p.stderr or p.stdout)[-900:].strip())
    return p.stdout


def unpack(archive, work, note):
    with archive.open("rb") as stream:
        note("Checking the original Dell 4.8.0 KVM ZIP (44WN8)")
        value = digest(stream)
        note("SHA256 " + value)
        require(value == ZIP_HASH, "ZIP does not match the Dell 4.8.0 KVM release. "
                "Check the download and version. Do not edit the expected hash.")
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:
            members = []
            for item in z.infolist():
                if item.is_dir() or item.file_size < 72:
                    continue
                with z.open(item) as src:
                    if src.read(4) == b"QFI\xfb":
                        members.append(item)
            require(len(members) == 2, "Expected exactly two QCOW2 disks in the Dell ZIP.")
            # Dell specifies the physically larger member as the boot image.
            members.sort(key=lambda i: i.file_size, reverse=True)
            require(members[0].file_size > members[1].file_size,
                    "Ambiguous system/data image sizes.")
            require(shutil.disk_usage(work).free > sum(m.file_size for m in members),
                    "Insufficient space to unpack the original images.")
            disks = []
            for slot, member in enumerate(members):
                note(f"Disk {slot}  {member.filename}  {member.file_size:,} bytes in QCOW2")
                dst = work / f"disk-{slot}.qcow2"
                # Never use paths supplied by the ZIP for extraction.
                with z.open(member) as src, dst.open("xb") as out:
                    shutil.copyfileobj(src, out, length=4 * MIB)
                dst.chmod(0o400)
                disks.append(dst)
            return tuple(disks)


def check_header(path):
    with path.open("rb") as src:
        head = src.read(104)
    require(len(head) >= 72 and head[:4] == b"QFI\xfb", "Invalid QCOW2 header.")
    version, backing, length = struct.unpack_from(">IQI", head, 4)
    require(version in (2, 3) and backing == length == 0, "Not a standalone QCOW2.")
    require(struct.unpack_from(">I", head, 32)[0] == 0, "Encrypted QCOW2 not supported.")
    if version == 3:
        require(len(head) == 104 and not (struct.unpack_from(">Q", head, 72)[0] & 4),
                "External data files not supported.")


def disk_size(path, fmt):
    info = json.loads(run([QEMU, "info", "--output=json", "-f", fmt, path]))
    require(info["format"] == fmt and not info.get("backing-filename"),
            "Unexpected container or backing chain.")
    return int(info["virtual-size"])


def check_disks(disks, note):
    sizes = []
    for path in disks:
        check_header(path)
        size = disk_size(path, "qcow2")
        require(size == CAPACITY,
                "Expected two 415 GiB disks.")
        run([QEMU, "check", "-f", "qcow2", path])
        note(f"{path.name}  virtual size {size:,} bytes ({size/GIB:.2f} GiB)  check OK")
        sizes.append(size)
    require(sizes[0] == sizes[1], "Different virtual capacities. Review the Dell disk pair.")
    return sizes[0]


@contextlib.contextmanager
def appliance(system, rw, note):
    try:
        import guestfs
    except ImportError as exc:
        raise RuntimeError("Install python3-guestfs and run /usr/bin/python3.") from exc
    g = guestfs.GuestFS(python_return_dict=True)
    try:
        g.set_backend("direct")
        g.set_network(False)
        g.set_memsize(2048)
        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            g.set_backend_settings(["force_tcg"])
            note("No usable /dev/kvm. Using QEMU software emulation. This can take several minutes.")
        g.add_drive_opts(str(system), format="qcow2", readonly=not rw)
        note("Launching isolated libguestfs appliance without networking")
        g.launch()
        yield g
        g.umount_all()
        g.shutdown()
    finally:
        g.close()


def read(g, filename):
    if not g.is_file(filename, followsymlinks=True):
        return ""
    require(g.filesize(filename) < 2 * MIB, f"Unexpectedly large file {filename}")
    return g.read_file(filename).decode("utf-8", "replace")


def guest_argv(args):
    return ["/bin/sh", "-c",
        'export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin; '
        'if [ ! -w /tmp ] && [ -w /dev/shm ]; then export TMPDIR=/dev/shm; fi; exec "$@"',
        "ome-helper", *args]


def guest_run(g, args):
    return g.command(guest_argv(args))


def mount_system(g, rw, note):
    root = "/dev/OMCAppVG/LVRoot"
    require(g.inspect_os() == [root], "Unexpected system volume or OS count.")
    require(g.inspect_get_arch(root) == "x86_64", "Expected an x86-64 guest.")
    mounts = g.inspect_get_mountpoints(root)
    esp = mounts.get("/boot/efi")
    require(esp and esp.startswith("/dev/") and esp != root, "Missing EFI partition.")
    g.umount_all()
    if rw:
        g.mount(root, "/")
    else:
        g.mount_ro(root, "/")
    g.mount_ro(esp, "/boot/efi")
    release = read(g, "/etc/os-release")
    require('ID="sles"' in release and 'VERSION_ID="15.6"' in release and g.is_dir("/opt/dell"),
            "Expected the SLES 15 SP6 appliance.")
    require(g.is_dir("/boot/efi/EFI") and any(
        p.lower().endswith("/bootx64.efi") for p in g.find("/boot/efi/EFI")
    ), "UEFI fallback loader missing.")
    note("SLES 15 SP6, x86-64, EFI boot, LVM root")


def module_name(value):
    name = value.split("/")[-1]
    m = re.fullmatch(r"([\w.-]+)\.ko(?:\.(?:xz|zst|gz))?", name)
    return m.group(1).replace("_", "-") if m else None


def parse_initrd(lines, k):
    """Only count kernel objects from the target release, not lsinitrd's arguments."""
    drivers = set()
    has_lvm = False
    for line in lines:
        if line.strip() == "lvm":
            has_lvm = True
        if ".ko" not in line:
            continue
        member = line.split()[-1].removeprefix("./").lstrip("/")
        if member.startswith((f"lib/modules/{k}/", f"usr/lib/modules/{k}/")):
            name = module_name(member)
            if name in DRIVERS:
                drivers.add(name)
    return sorted(drivers), has_lvm


def initrd_info(g, path, k):
    # Generic initrds can produce more than the guestfs command() message limit.
    with tempfile.TemporaryDirectory(prefix="ome48-lsinitrd-") as tmp:
        listing = Path(tmp) / "contents"
        g.command_out(guest_argv(["lsinitrd", path]), str(listing))
        with listing.open("r", encoding="utf-8", errors="replace") as stream:
            return parse_initrd(stream, k)


def module_inventory(g, k):
    base = "/lib/modules/" + k
    found = {name: [] for name in DRIVERS}
    for path in g.find(base):
        name = module_name(path)
        if name in found:
            found[name].append(base + "/" + path.lstrip("/"))
    cfg = read(g, f"/boot/config-{k}")
    builtin = {module_name(s) for s in read(g, base + "/modules.builtin").splitlines()}
    result = {}
    for name in DRIVERS:
        opt = "CONFIG_" + CONFIG[name]
        if name in builtin or re.search(rf"^{opt}=y$", cfg, re.M):
            result[name] = "builtin"
        elif f"# {opt} is not set" in cfg:
            result[name] = "disabled"
        elif len(found[name]) > 1:
            result[name] = "ambiguous"
        else:
            result[name] = found[name][0] if found[name] else "missing"
    return result


def detect_kernels(g, note):
    """Enumerate versioned files. Never infer the GRUB default from sort order."""
    boot = g.ls("/boot")
    note("Boot files  " + " ".join(x for x in boot if x.startswith(("vmlinuz", "initrd", "config-"))))
    kdirs = {k for k in g.ls("/lib/modules") if KREL.fullmatch(k)}
    note("Module trees  " + " ".join(sorted(kdirs)))
    images = {x.removeprefix("vmlinuz-") for x in boot if x.startswith("vmlinuz-")}
    pairs, issues = [], []
    for k in sorted(k for k in images if KREL.fullmatch(k)):
        if k not in kdirs or "initrd-" + k not in boot:
            issues.append(f"{k} lacks an initrd or module tree")
        else:
            pairs.append(k)
    if not pairs:
        issues.append("No complete vmlinuz/initrd/modules set on the system disk")
    aliases = {}
    for prefix in ("vmlinuz", "initrd"):
        alias = "/boot/" + prefix
        if g.is_symlink(alias):
            try:
                dest = g.realpath(alias)
            except RuntimeError:
                issues.append(f"Unresolved link {alias}")
                continue
            note(f"Boot link  {alias} -> {dest}")
            if dest not in {alias + "-" + k for k in pairs}:
                issues.append(f"Unexpected target of {alias} ({dest})")
            else:
                aliases[prefix] = dest[len(alias) + 1:]
        elif g.is_file(alias):
            note(f"Unversioned regular file  {alias}")
            if prefix == "initrd":
                issues.append(f"Check regular file {alias} before replacing versioned images")
    if len(set(aliases.values())) > 1:
        issues.append("Boot links point to different kernel releases")
    note(f"Complete kernel sets  {len(pairs)}")
    return pairs, issues


def needs_initrd(item):
    loadable = {d for d in DRIVERS if item.drivers[d] != "builtin"}
    return item.initrd is None or not item.initrd[1] or not loadable.issubset(item.initrd[0])


def validate_vermagic(value, k, name):
    require(value.split()[:1] == [k], f"Kernel ABI mismatch for {name} ({value.strip()}).")


def stage_initrd(g, item, note):
    k, inventory, _ = item
    note("Checking modules for " + k)
    needs = [d for d in DRIVERS if inventory[d] != "builtin"]
    for driver in needs:
        location = inventory[driver]
        require(location.startswith(f"/lib/modules/{k}/"), f"Unresolved driver {driver}")
        validate_vermagic(guest_run(g, ["modinfo", "-F", "vermagic", location]), k, driver)
        note("Kernel release verified for " + driver)
    if not needs_initrd(item):
        note("Keeping the original initrd for " + k)
        return None

    initrd = "/boot/initrd-" + k
    new = initrd + ".ome48-new"
    require(not g.exists(new) and not g.is_symlink(new) and g.is_file(initrd)
            and not g.is_symlink(initrd), f"Unexpected layout for {initrd}.")
    guest_run(g, ["depmod", "-a", k])
    for driver in needs:
        dep = guest_run(g, ["modprobe", "--set-version", k, "--show-depends", driver])
        require(any(f"/lib/modules/{k}/" in word and module_name(word) == driver
                    for word in dep.split()),
                f"No matching {k} module in dependency chain for {driver}.")
    note("Running the appliance's dracut for " + k)
    guest_run(g, ["dracut", "--no-hostonly", "--no-hostonly-cmdline", "--add", "lvm",
                  "--force-drivers", " ".join(needs), "--kver", k, new])
    present, lvm = initrd_info(g, new, k)
    require(set(needs).issubset(present) and lvm,
            f"New initrd incomplete for {k}. Xen {present}, LVM {lvm}.")
    g.chmod(g.statns(initrd)["st_mode"] & 0o777, new)
    note(f"Verified staged initrd for {k} with LVM and " + ", ".join(needs))
    return new, initrd


RESOURCE_SCRIPT = "/opt/dell/mcsi/appliance/scripts/appliance_resources.sh"
# Identify the whole disk containing the ESP. Leave Dell's lsblk measurement intact.
SELECTOR = r"s#^(/dev/(xvd|sd)[a-z]+)[0-9]+ /boot/efi .*#\1#p"
ASSIGNMENT = f"active_disk=$(sed -nE '{SELECTOR}' /proc/mounts)"


def patch_text(body):
    """Match the known allocation function only. No global device substitutions."""
    require(b"\x00" not in body and b"\r" not in body, "Unexpected script encoding.")
    text = body.decode("utf-8")
    lines = text.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.lstrip().startswith("active_disk=")]
    require(len(matches) == 1, "Expected one active_disk assignment.")
    i = matches[0]
    line = lines[i]
    require(0 < i < len(lines)-1 and re.search(
        r"\bhard_disk_allocated\s*\(\s*\)", "".join(lines[max(i-8, 0):i])
    ) and "-hda" in text and
        " ".join(line.split()).startswith('active_disk=$(grep "^/dev/sd" /proc/mounts | awk ') and
        " ".join(lines[i+1].split()) == 'lsblk -lb -nd -o SIZE "${active_disk}"',
        "Unknown disk measurement code. Refusing to edit it.")
    lines[i] = line[:len(line) - len(line.lstrip())] + ASSIGNMENT + "\n"
    return "".join(lines).encode()


def inspect_guest(g, note):
    releases, issues = detect_kernels(g, note)
    require(not issues, " | ".join(issues))
    plan = []
    for k in releases:
        drivers = module_inventory(g, k)
        for driver, path in drivers.items():
            require(path == "builtin" or path.startswith(f"/lib/modules/{k}/"),
                    f"{k}: {driver} is {path}. No replacement kernel will be installed.")
        original = initrd_info(g, "/boot/initrd-" + k, k)
        item = Kernel(k, drivers, original)
        plan.append(item)
        note(f"{k}: {'rebuild' if needs_initrd(item) else 'keep'} initrd")
    require(g.is_file(RESOURCE_SCRIPT) and not g.is_symlink(RESOURCE_SCRIPT),
            "Expected a regular resource script.")
    old = g.read_file(RESOURCE_SCRIPT)
    return plan, old, patch_text(old)


def update_guest(g, plan, old, new, note):
    # Stage all kernels before replacing the first initrd.
    staged = [stage_initrd(g, item, note) for item in plan]
    for pair in staged:
        if pair:
            g.mv(*pair)
            note("Installed " + pair[1])
    path = RESOURCE_SCRIPT
    require(g.read_file(path) == old, "Resource script changed during the build.")
    before = g.statns(path)
    guest_run(g, ["bash", "-n", path])
    g.write(path, new)
    after = g.statns(path)
    require(g.read_file(path) == new and all(
        before[key] == after[key] for key in ("st_mode", "st_uid", "st_gid")
    ), "Resource script verification failed.")
    guest_run(g, ["bash", "-n", path])
    note("Updated the disk selector for /boot/efi. Resource thresholds are unchanged.")


def export(disks, dest, kernels, agent_info, note):
    records = []
    for src, name in zip(disks, FILES, strict=True):
        target = dest / name
        note(f"Converting {name} and comparing virtual sectors")
        run([QEMU, "convert", "-f", "qcow2", "-O", "vpc", "-o",
             "subformat=dynamic,force_size=on", src, target])
        require(disk_size(target, "vpc") == CAPACITY, f"Virtual size changed for {name}.")
        run([QEMU, "compare", "-f", "qcow2", "-F", "vpc", src, target])
        with target.open("rb") as stream:
            checksum = digest(stream)
        records.append(dict(name=name, bytes=target.stat().st_size, sha256=checksum))
        note(f"{name} SHA-256 {checksum}")
    manifest = dict(schema=1, builder=VERSION, release=RELEASE, source_sha256=ZIP_HASH,
                    virtual_bytes=CAPACITY, kernels=kernels, agent=agent_info, disks=records)
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def process(archive, output=None, iso=None, note=log):
    """No output path means read-only inspection. Publish the entire pair together."""
    require(archive.is_file(), f"Missing Dell KVM ZIP: {archive}")
    build = output is not None
    parent = output.parent if build else None
    if build:
        require(parent.is_dir() and not os.path.lexists(output),
                "Specify a new output directory under an existing parent.")
    with tempfile.TemporaryDirectory(prefix=".ome-work-", dir=parent) as tmp:
        work = Path(tmp)
        disks = unpack(archive, work, note)
        check_disks(disks, note)
        if build:
            disks[0].chmod(0o600)
        payload, agent_info = agent.payload(iso) if iso is not None else ({}, None)
        with appliance(disks[0], build, note) as g:
            mount_system(g, build, note)
            plan, old, new = inspect_guest(g, note)
            if build:
                update_guest(g, plan, old, new, note)
                if payload:
                    agent.install(g, payload, work)
                    note("Verified guest utilities and systemd service")
                g.sync()
        if not build:
            note("Inspection complete. No output disks written.")
            return
        run([QEMU, "check", "-f", "qcow2", disks[0]])
        dest = work / "verified"
        dest.mkdir(mode=0o700)
        export(disks, dest, [item.release for item in plan], agent_info, note)
        require(not os.path.lexists(output), "Output appeared during build.")
        dest.rename(output)
        note(f"Build complete: {output}")
