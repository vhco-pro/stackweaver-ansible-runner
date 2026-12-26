# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
"""Does everything a play needs to reach Windows load in the job image?

This is a check that code loads: the Python libraries of the WinRM and PSRP connections with NTLM,
Kerberos and CredSSP, and Ansible's two connection plugins. It connects to nothing and proves no
logon. It uses nothing beyond the image, so it runs from standard input in any build of it:

    docker run --rm -i --read-only --tmpfs /tmp --network none --entrypoint python IMAGE - \\
        < runner-images/ansible/tests/smoke_windows_transports.py

It exits non-zero and names the first module or plugin that does not load. `make
test-ansible-job-image-windows` runs it here, and the image's Release for each platform.
"""

import importlib
import sys

# `kerberos` is the module pykerberos installs. gssapi and krb5 are what PSRP's Kerberos uses.
MODULES = ("winrm", "requests_ntlm", "requests_credssp", "spnego", "pypsrp", "kerberos", "gssapi", "krb5")

# Each connection plugin, with the flags its module sets when its libraries imported.
PLUGINS = {"winrm": ("HAS_WINRM", "HAVE_KERBEROS"), "psrp": ("HAS_PYPSRP",)}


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
        connection = connection_loader.get(name, PlayContext())
        if connection is None:
            sys.exit(f"Ansible's {name} connection plugin does not load")
        module = sys.modules[type(connection).__module__]
        for flag in flags:
            if getattr(module, flag, None) is not True:
                sys.exit(f"Ansible's {name} connection plugin reports {flag} = {getattr(module, flag, None)!r}, want True")


check_modules()
check_plugins()
print("the Windows connection libraries and plugins load:", ", ".join((*MODULES, *PLUGINS)))
