# SPDX-License-Identifier: Apache-2.0
"""Community conversion of Dell OpenManage Enterprise KVM for XCP-ng."""

import hashlib

VERSION = "0.1.2"
RELEASE = "4.8.0"
ZIP_HASH = "0d4fd270d1ae459bd7a327b3351e65019fc8ccb14fe2655a73182a98d806d8bd"
MIB = 1024**2
GIB = 1024**3
CAPACITY = 415 * GIB
FILES = ("0-system.vhd", "1-data.vhd")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(4 * MIB), b""):
        h.update(block)
    return h.hexdigest()


def log(message):
    print(message, flush=True)
