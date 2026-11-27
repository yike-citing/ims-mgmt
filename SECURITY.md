# Private configuration

The host application owns modem configuration, subscriber identities and registration state. Store configuration in a private file (0600) and use a trusted directory for AT locks. Share one lock across processes accessing the same modem.

Use synthetic responses in tests and issue reports. Keep identifiers, authentication material, raw protocol messages and packet captures private. Prefer model names, firmware versions, redacted state transitions and stable error reasons when reporting a problem.

Before distribution, scan the source tree, Git history and unpacked release artifacts with a redacting credential scanner. Run `python tools/check_release.py FILE [FILE ...]` to verify archive contents against the source tree.
