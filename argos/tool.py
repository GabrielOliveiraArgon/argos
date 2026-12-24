"""Running system tools."""
import subprocess


def cmd(*args, check=True):
    """Run a tool; a failure carries the tool's own message."""
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=30)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}: {(r.stderr or r.stdout).strip()}")
    return r.stdout
