#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Optional integration check with real qemu-img and disposable small disks."""

import contextlib
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ome_xcp import MIB, deploy, image, require


def main():
    require(Path(image.QEMU).is_file(), "Install qemu-utils first.")
    capacity = 33 * MIB
    with tempfile.TemporaryDirectory() as work, patch.object(image, "CAPACITY", capacity), \
            patch.object(deploy, "CAPACITY", capacity):
        root = Path(work)
        disks = []
        for i in range(2):
            raw = root / f"test-{i}.raw"
            qcow = raw.with_suffix(".qcow2")
            with raw.open("xb") as f:
                f.truncate(capacity)
                if i == 0:
                    f.write(b"synthetic system disk")
                    f.seek(capacity - 512)
                    f.write(b"last sector")
            subprocess.run([image.QEMU, "convert", "-f", "raw", "-O", "qcow2", raw, qcow], check=True)
            disks.append(qcow)
        image.check_disks(disks, print)
        image.export(disks, root, ["fixture"], None, print)
        with contextlib.ExitStack() as stack:
            streams, _ = deploy.verified_files(root, stack)
            require(len(streams) == 2, "Expected two readable VHDs.")
    print("Both synthetic disks passed conversion, sector comparison and manifest verification.")


if __name__ == "__main__":
    main()
