# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
"""Does the job image hold the controller-side programs and libraries, and no build tools?

Checked here: the libraries of the network connections and of the expect module, Ansible's
network_cli, netconf and libssh connection plugins, that the files of ansible.netcommon the image
changes say so and have their licence beside them, rsync and unzip, and that no compiler or
development package is installed. It connects to nothing. It uses nothing beyond the image, so it
runs from standard input in any build of it:

    docker run --rm -i --read-only --tmpfs /tmp --network none --entrypoint python IMAGE - \\
        < runner-images/ansible/tests/smoke_controller_tools.py

It exits non-zero and names the first thing that is missing or should not be there. `make
test-ansible-job-image-tools` runs it here, and the image's Release for each platform.
"""

import hashlib
import importlib
import re
import subprocess
import sys
from pathlib import Path

# `pylibsshext` is the module ansible-pylibssh installs.
MODULES = ("pylibsshext", "paramiko", "ncclient", "pexpect")

# Each connection plugin, with the flags its module sets when its libraries imported.
PLUGINS = {
    "ansible.netcommon.libssh": ("HAS_PYLIBSSH",),
    "ansible.netcommon.network_cli": ("HAS_PYLIBSSH", "HAS_PARAMIKO"),
    "ansible.netcommon.netconf": ("HAS_NCCLIENT",),
}

# The connection plugins patch_netcommon.py corrects when the image is built.
CHANGED_PLUGINS = ("network_cli", "libssh")
CHANGE_NOTICE = re.compile(r"# Modified by VH & Co BV on \d{4}-\d{2}-\d{2} ")

# The whole text of the GPL, version 3, as LICENCE_SHA256 in patch_netcommon.py.
LICENCE_SHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"

PROGRAMS = (("rsync", "--version"), ("unzip", "-v"))

# Debian names of compilers, linkers and headers. gcc-14-base and libgcc-s1 are the runtime's own.
BUILD_PACKAGE = re.compile(
    r"(gcc|g\+\+|cpp|clang|llvm|tcc|rustc|cargo|golang)(-[\d.]+)?(-[a-z\d]+-linux-gnu[a-z]*)?"
    r"|binutils(-.+)?|make|cmake|build-essential|cython3?|.+-dev"
)


def check_modules():
    for name in MODULES:
        try:
            importlib.import_module(name)
        except Exception as err:  # a missing shared library is not always an ImportError
            sys.exit(f"the module {name} does not load: {type(err).__name__}: {err}")


def check_plugins():
    from ansible.playbook.play_context import PlayContext
    from ansible.plugins.loader import connection_loader, init_plugin_loader

    init_plugin_loader()
    for name, flags in PLUGINS.items():
        # The class only: network_cli and netconf want a device's network_os to make an instance.
        connection = connection_loader.get(name, PlayContext(), class_only=True)
        if connection is None:
            sys.exit(f"Ansible's {name} connection plugin does not load")
        module = sys.modules[connection.__module__]
        for flag in flags:
            if getattr(module, flag, None) is not True:
                sys.exit(f"Ansible's {name} connection plugin reports {flag} = {getattr(module, flag, None)!r}, want True")


def check_changed_files():
    """The licence of ansible.netcommon wants a dated notice in a modified file and its own text."""
    for name in CHANGED_PLUGINS:
        module = importlib.import_module(f"ansible_collections.ansible.netcommon.plugins.connection.{name}")
        path = Path(module.__file__)
        if not CHANGE_NOTICE.match(path.read_text(encoding="utf-8")):
            sys.exit(f"{path} does not start with the dated notice of the image's change")
    licence = path.parents[2] / "LICENSES" / "GPL-3.0-or-later.txt"
    if not licence.is_file() or hashlib.sha256(licence.read_bytes()).hexdigest() != LICENCE_SHA256:
        sys.exit(f"{licence} does not hold the whole published text of the GPL")


def check_programs():
    for command in PROGRAMS:
        try:
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        except (OSError, subprocess.CalledProcessError) as err:
            sys.exit(f"{' '.join(command)} does not run: {err}")


def check_no_build_packages():
    listing = subprocess.run(
        ("dpkg-query", "--show", "--showformat", "${Package}\n"), check=True, capture_output=True, text=True
    ).stdout.split()
    if not listing:
        sys.exit("dpkg lists no package at all")
    found = [name for name in listing if BUILD_PACKAGE.fullmatch(name)]
    if found:
        sys.exit(f"build packages are in the image: {', '.join(found)}")


check_modules()
check_plugins()
check_changed_files()
check_programs()
check_no_build_packages()
print("the controller-side tools load and run:", ", ".join((*MODULES, *PLUGINS, *(p[0] for p in PROGRAMS))))
