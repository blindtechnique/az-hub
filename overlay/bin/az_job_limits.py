"""Fixed systemd profiles for privileged protocol jobs and expired cards."""

# Names relative to CAP_. No request data is interpolated into a property.
_FILES = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID")
_NETWORK = (*_FILES, "NET_ADMIN", "NET_RAW", "SETUID", "SETGID", "KILL")
_PROFILES = {
    # doall updates routes and sets, and can restart installed services.
    "refresh": _NETWORK,
    "awg": _NETWORK,
    "dco": _FILES,
    # The stock OpenVPN patch builds and installs packages via apt/dpkg.
    "patch": (*_FILES, "SETUID", "SETGID", "SETFCAP", "SETPCAP", "KILL",
              "SYS_CHROOT", "MKNOD", "AUDIT_WRITE", "SYS_RESOURCE"),
    # VLESS operations may enter the Xray network namespace.
    "vless": (*_NETWORK, "SYS_ADMIN", "NET_BIND_SERVICE"),
    "prune": (*_NETWORK, "SYS_ADMIN"),
}


def properties(operation: str) -> list[str]:
    if operation not in _PROFILES:
        raise ValueError("Unknown privileged operation")
    caps = _PROFILES[operation]
    settings = [
        "UMask=0077", "NoNewPrivileges=yes", "PrivateTmp=yes", "LimitCORE=0",
        "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectClock=yes",
        "LockPersonality=yes", "InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws",
        "CapabilityBoundingSet=" + " ".join("CAP_" + c for c in caps),
        "RestrictNamespaces=" + ("mnt net" if "SYS_ADMIN" in caps else "yes"),
    ]
    if operation in ("dco", "refresh", "awg"):
        settings.extend(("RestrictSUIDSGID=yes", "ProtectControlGroups=yes"))
    if operation == "dco":
        settings.extend(("ProtectSystem=strict", "ReadWritePaths=/etc/openvpn/server",
                         "LogsDirectory=az-hub-dco", "LogsDirectoryMode=0700",
                         "ProtectKernelTunables=yes"))
    return ["--property=" + p for p in settings]
