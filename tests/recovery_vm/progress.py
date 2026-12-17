"""Report disposable guest progress without forwarding private installer logs."""
from pathlib import Path
import subprocess
import sys
import time

LOGS = {
    "prepare": ("apt",),
    "base": ("base", "wizard-base", "wizard-driver"),
    "services": ("lab-certbot", "lab-nginx"),
    "issue": ("awg", "https", "vless", "tools", "ovpn", "wg"),
    "backup": ("bundle",),
    "recover": ("wizard-resume", "wizard-driver"),
}
TOOLS = {"apt", "apt-get", "dpkg", "curl", "git", "wget", "make", "dkms",
         "go", "openssl", "certbot", "update-initramf"}


def activity(step, root=Path("/root"), proc=Path("/proc")):
    # Only emit fixed labels and counters. Command lines and log lines can contain keys.
    files = []
    for name in LOGS.get(step, ()):
        try:
            info = (root / f"{name}.log").stat()
        except OSError:
            continue
        files.append((info.st_mtime, name, info.st_size))
    running = set()
    for path in proc.glob("[0-9]*/comm"):
        try:
            tool = path.read_text(errors="replace").strip()
        except OSError:
            continue
        if tool in TOOLS:
            running.add(tool)
    fields = []
    if files:
        stamp, name, size = max(files)
        fields.append(f"{name}.log {size} bytes, last write {max(0, int(time.time()-stamp))}s ago")
    if running:
        fields.append("guest processes: " + ", ".join(sorted(running)))
    return " | ".join(fields) or "waiting for guest step"


def monitor(node, step, command, interval=60):
    start = time.monotonic()

    def report(message):
        elapsed = int(time.monotonic() - start)
        print(f"{node}: {step} [{elapsed}s] {message}", flush=True)

    report("started")
    with subprocess.Popen(command) as child:
        while True:
            try:
                status = child.wait(timeout=interval)
                break
            except subprocess.TimeoutExpired:
                report(activity(step))
    report("done" if status == 0 else f"failed (exit {status})")
    return status if status >= 0 else 128 - status


if __name__ == "__main__":
    node, step = sys.argv[1:]
    sys.exit(monitor(node, step, ["bash", str(Path(__file__).with_name("guest.sh")), step]))
