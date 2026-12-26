# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
"""Corrects how the bundled ansible.netcommon collection applies host key checking.

Both Dockerfiles of the job image run it on the collection they installed:

    python patch_netcommon.py .../ansible_collections/ansible/netcommon

network_cli hands its options to its persistent connection with the defaults of its paramiko class
laid over them, so the two host key settings of the job do not arrive. The libssh connection leaves
libssh to look for known hosts in the home directory of the password database, which in this image
is not the job's home. After this step the settings arrive, and libssh reads the known hosts file
the other connections read, .ssh/known_hosts in the job's home.

It was written against ansible.netcommon 8.6.0 (https://github.com/ansible-collections/ansible.netcommon)
and matches the changed statements with the code around them and the method they are in. When upstream
changes any of it, the image build fails here: look whether upstream corrected it, then drop or renew the patch. `make
test-ansible-job-image-tools` proves the result.

The collection is GPL-3.0-or-later. Its licence asks for a dated notice in a modified file, which
each patch adds at the top, and for the whole licence text, which has to be in the collection.
"""

import hashlib
import re
import sys
from pathlib import Path
from typing import NamedTuple

NOTICE = """\
# Modified by VH & Co BV on 2026-12-26 for the Stackweaver Ansible job image. This is not the original
# file of the ansible.netcommon collection. Changed: {change}
# The change is under the licence of this file, GPL-3.0-or-later.
#
"""

LICENCE = "LICENSES/GPL-3.0-or-later.txt"
# The text as the Free Software Foundation publishes it, https://www.gnu.org/licenses/gpl-3.0.txt.
LICENCE_SHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"


class Patch(NamedTuple):
    change: str  # what the notice says
    method: str  # the method the code is in
    original: str
    corrected: str
    caller: str = ""  # code elsewhere in the file through which the method is reached


PATCHES = {
    "plugins/connection/network_cli.py": Patch(
        "get_options of the paramiko connection returns the host key settings that were set.",
        "get_options",
        '''\
    def get_options(self, hostvars=None):
        """Get all options as a dictionary."""
        # Start with defaults
        options = dict(self._PARAMIKO_DEFAULTS)
        # Override with our stored options
        options.update(self._paramiko_options)
        return options

    def _cache_key(self):
''',
        '''\
    def get_options(self, hostvars=None):
        """Get all options as a dictionary."""
        # Start with defaults
        options = dict(self._PARAMIKO_DEFAULTS)
        for name in ("host_key_checking", "host_key_auto_add"):
            options[name] = self.get_option(name)
        # Override with our stored options
        options.update(self._paramiko_options)
        return options

    def _cache_key(self):
''',
    ),
    "plugins/connection/libssh.py": Patch(
        "libssh reads the known hosts file in the home directory the process runs with.",
        "_connect_uncached",
        '''\
            self.ssh.set_missing_host_key_policy(MyAddPolicy(self))

            self.ssh.connect(
                host=remote_addr.lower(),
                user=remote_user,
                look_for_keys=self.get_option("look_for_keys"),
                host_key_checking=self.get_option("host_key_checking"),
''',
        '''\
            self.ssh.set_missing_host_key_policy(MyAddPolicy(self))

            self.ssh.connect(
                host=remote_addr.lower(),
                user=remote_user,
                look_for_keys=self.get_option("look_for_keys"),
                knownhosts=os.path.expanduser("~/.ssh/known_hosts"),
                host_key_checking=self.get_option("host_key_checking"),
''',
        '''\
    def _connect(self):
        cache_key = self._cache_key()
        if cache_key in SSH_CONNECTION_CACHE:
            self.ssh = SSH_CONNECTION_CACHE[cache_key]
        else:
            self.ssh = SSH_CONNECTION_CACHE[cache_key] = self._connect_uncached()
        return self
''',
    ),
}


def patched(source, patch):
    """The source of one file with its notice and its correction."""
    found = source.count(patch.original)
    if found != 1:
        raise ValueError(f"the code to correct is there {found} times, want exactly once")
    first_line_end = source.index("\n", source.index(patch.original))
    method = re.findall(r"^(?:    )?def (\w+)\(", source[:first_line_end], re.MULTILINE)[-1:]
    if method != [patch.method]:
        raise ValueError(f"the code to correct is in {method}, want it in {patch.method}")
    if patch.caller not in source:
        raise ValueError(f"the code that calls {patch.method} has changed")
    return NOTICE.format(change=patch.change) + source.replace(patch.original, patch.corrected)


def patch(collection):
    if hashlib.sha256((collection / LICENCE).read_bytes()).hexdigest() != LICENCE_SHA256:
        raise ValueError(f"{LICENCE} is not the published text of the licence")
    # All or nothing: a file is written only when every one of them matched.
    results = {}
    for name, change in PATCHES.items():
        try:
            results[name] = patched((collection / name).read_text(encoding="utf-8"), change)
        except ValueError as err:
            raise ValueError(f"{name}: {err}") from err
    for name, source in results.items():
        (collection / name).write_text(source, encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: patch_netcommon.py <the ansible.netcommon collection's directory>")
    try:
        patch(Path(sys.argv[1]))
    except (OSError, ValueError) as err:
        sys.exit(f"patching ansible.netcommon: {err}")
