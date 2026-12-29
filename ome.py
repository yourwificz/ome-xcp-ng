#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Create an independent XCP-ng VM from the original Dell OME 4.8.0 KVM ZIP."""

import argparse
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import zipfile

# Support Python isolated mode without installing a package on the helper.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from ome_xcp import VERSION, agent, deploy, image, require


def uuid(value):
    if not deploy.UUID.fullmatch(value):
        raise argparse.ArgumentTypeError("Expected a complete UUID.")
    return value.lower()


def network(value):
    return value if value in ("auto", "none") else uuid(value)


def parse(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    commands = cli.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("inventory", "list SRs, networks and the pool's Automatic networks"),
        ("plan", "check host and target settings without writing"),
        ("inspect", "check the Dell ZIP, guest layout and kernel plan offline"),
        ("build", "create two verified VHDs locally"),
        ("create", "build and deploy, retaining the VHDs for retries"),
        ("deploy", "deploy an existing build without modifying it"),
        ("status", "show VM, network and guest agent data"),
    ):
        p = commands.add_parser(name, help=help_text, description=help_text[0].upper() + help_text[1:])
        if name not in ("inspect", "build"):
            p.add_argument("--host", required=True, help="XCP-ng address or SSH alias (root)")
            p.add_argument("--ssh-verbose", action="store_true",
                           help="show OpenSSH diagnostics on stderr (may include private metadata)")
        if name == "status":
            p.add_argument("--vm", type=uuid, required=True, help="VM UUID")
        if name in ("plan", "create", "deploy"):
            p.add_argument("--sr", required=True, type=uuid, help="target disk SR UUID")
            p.add_argument("--name", default="OME-4.8.0", help="unique VM label")
            p.add_argument("--network", type=network, default="auto", metavar="auto|none|UUID",
                           help="default: the pool's single Automatic network. XAPI generates the MAC")
            p.add_argument("--stage-dir", default="", help="existing host path on a non-system filesystem")
            p.add_argument("--no-snapshot", action="store_true", help="omit the preboot snapshot")
        if name in ("inspect", "build", "create"):
            p.add_argument("--zip", type=Path, required=True, help="original Dell 44WN8 KVM ZIP")
        if name in ("build", "create"):
            p.add_argument("--output", type=Path, required=True, help="new directory for verified images")
            tools = p.add_mutually_exclusive_group()
            tools.add_argument("--tools-iso", type=Path, help="trusted local XCP-ng guest tools ISO")
            if name == "create":
                tools.add_argument("--with-agent", action="store_true",
                                   help="use the host's RPM-verified guest tools ISO")
        if name == "deploy":
            p.add_argument("--from", type=Path, required=True, dest="output", help="existing build directory")
        if name in ("create", "deploy"):
            p.add_argument("--yes", action="store_true", help="skip the interactive CREATE confirmation")
    args = cli.parse_args(argv)
    if hasattr(args, "host") and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", args.host):
        cli.error("--host must be a DNS name, IPv4 address or SSH alias")
    if hasattr(args, "name"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,62}", args.name) or args.name.endswith(" "):
            cli.error("--name must start with an alphanumeric character and use 1-63 letters, digits, spaces, ._-")
        if args.stage_dir and (not args.stage_dir.startswith("/") or
                               any(ord(c) < 32 for c in args.stage_dir)):
            cli.error("--stage-dir must be an absolute path on the host")
    return args


def main(args):
    os.umask(0o077)
    require(not Path("/etc/xensource-inventory").exists(), "Run this on a Linux helper outside dom0.")
    action = args.action
    agent_source = None
    if action == "inventory":
        return deploy.query(args.host, "inventory", verbose=args.ssh_verbose)
    if action == "status":
        return deploy.query(args.host, "status", args.vm, verbose=args.ssh_verbose)
    if action in ("plan", "create", "deploy"):
        target = [args.sr, args.network, args.name, args.stage_dir, "no" if args.no_snapshot else "yes"]
        if action == "plan":
            return deploy.query(args.host, "plan", *target, verbose=args.ssh_verbose)
    if action in ("inspect", "build", "create"):
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "Use an x86-64 Linux helper.")
        if action == "inspect":
            return image.process(args.zip.absolute())
        require(args.zip.is_file(), f"Missing Dell KVM ZIP: {args.zip}")
        require(not os.path.lexists(args.output), f"Output already exists: {args.output}")
        iso = None
        if args.tools_iso:
            path = args.tools_iso
            require(path.is_file() and 65536 <= path.stat().st_size <= agent.MAX_ISO,
                    "Expected a trusted guest tools ISO up to 128 MiB.")
            iso = path.read_bytes()
        if getattr(args, "with_agent", False):
            # The host provides its ISO and waits on the same connection during the build.
            agent_source = args.zip.absolute()
        else:
            image.process(args.zip.absolute(), args.output.absolute(), iso)
    if action in ("create", "deploy"):
        try:
            vm = deploy.deploy(args.host, args.output.absolute(), target, args.yes,
                               agent_source=agent_source, verbose=args.ssh_verbose)
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt, EOFError):
            if (args.output / "manifest.json").is_file():
                print("Local build retained at " + str(args.output.absolute()) +
                      ". Reuse it with deploy --from after checking the failure stage.", file=sys.stderr)
            raise
        if vm is None:
            print("Local build retained. Use deploy --from " + shlex.quote(str(args.output.absolute())))


if __name__ == "__main__":
    try:
        main(parse())
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError,
            zipfile.BadZipFile, EOFError, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) or "Interrupted.", file=sys.stderr)
        sys.exit(1)
