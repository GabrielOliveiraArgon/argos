#!/usr/bin/env python3
"""Isolated ARGOS test lab: Debian 12 VMs in QEMU, no root and no host networking.

VM segments are QEMU multicast sockets bound to 127.0.0.1, so nothing here can
reach the host's LAN. Each VM also has mgmt0 (QEMU user network) for SSH only.

  lab.py base                      build the base image once (needs internet)
  lab.py up   NAME fw1 [fw2 client isp]
  lab.py ssh  NAME fw1 [command...]
  lab.py push NAME fw1 SRC DST     copy a file or directory into the VM
  lab.py kill NAME fw1             power loss (SIGKILL), for failover tests
  lab.py link NAME fw1 wan0 off|on unplug or plug a virtual cable
  lab.py down NAME                 stop this lab's VMs and delete its disks
  lab.py ls

ARGOS_LAB_DIR (required) holds the images; keep it outside the repository.
"""
import hashlib, json, os, pathlib, shutil, signal, socket, subprocess, sys, time

LAB = pathlib.Path(os.environ.get("ARGOS_LAB_DIR") or sys.exit("set ARGOS_LAB_DIR"))
CLOUD = LAB / "debian-12-genericcloud-amd64.qcow2"
BASE = LAB / "argos-base.qcow2"
KEY = LAB / "id_lab"
PACKAGES = ("nftables unbound dns-root-data keepalived conntrackd conntrack dnsmasq-base "
            "python3-fastapi python3-uvicorn python3-pydantic python3-httpx python3-pytest "
            "iproute2 iputils-ping iputils-arping curl ca-certificates openssl git tcpdump "
            "dnsutils netcat-openbsd iperf3 ulogd2 rsync").split()
# segment -> addresses per VM
NET = {
    "fw1": {"lan0": "192.168.50.2/24", "wan0": "10.10.1.2/24", "wan1": "10.10.2.2/24", "sync0": "172.31.0.1/30"},
    "fw2": {"lan0": "192.168.50.3/24", "wan0": "10.10.1.3/24", "wan1": "10.10.2.3/24", "sync0": "172.31.0.2/30"},
    "client": {"lan0": "192.168.50.100/24"},
    "isp": {"wan0": "10.10.1.1/24", "wan1": "10.10.2.1/24"},
}
SEGS = ["lan0", "wan0", "wan1", "sync0"]
VMS = list(NET)


def run(*a, **k):
    return subprocess.run([str(x) for x in a], check=k.pop("check", True), **k)


def lab_index(name):
    """Stable slot 0..99 per lab name; it picks the ports."""
    reg = LAB / "labs.json"
    d = json.loads(reg.read_text()) if reg.exists() else {}
    if name not in d:
        d[name] = next(i for i in range(100) if i not in d.values())
        reg.write_text(json.dumps(d))
    return d[name]


def port(name, vm):
    return 22000 + lab_index(name) * 10 + VMS.index(vm)


def web_port(name, vm):
    return 28000 + lab_index(name) * 10 + VMS.index(vm)


def mac(name, vm, i):
    h = hashlib.sha256(f"{name}/{vm}/{i}".encode()).hexdigest()
    return f"52:54:00:{h[:2]}:{h[2:4]}:{h[4:6]}"


def ssh_args(p):
    return ["-i", str(KEY), "-p", str(p), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes"]


def wait_ssh(p, limit=150):
    end = time.time() + limit
    while time.time() < end:
        r = subprocess.run(["ssh", *ssh_args(p), "root@127.0.0.1", "test -e /run/argos-lab-ready || cloud-init status --wait >/dev/null; true"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            return
        time.sleep(1)
    sys.exit(f"ssh on port {p} did not answer")


def seed(d, host, netcfg, runcmd=""):
    d.mkdir(parents=True, exist_ok=True)
    pub = KEY.with_suffix(".pub").read_text().strip()
    (d / "meta-data").write_text(f"instance-id: {host}-{time.time_ns()}\nlocal-hostname: {host}\n")
    (d / "user-data").write_text(
        "#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n"
        f"    ssh_authorized_keys: ['{pub}']\n" + runcmd)
    (d / "network-config").write_text(json.dumps(netcfg))


def qemu(disk, seeddir, nics, pidfile, mon, log, mem=512, smp=1):
    run("qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", mem, "-smp", smp, "-display", "none",
        "-daemonize", "-pidfile", pidfile, "-serial", f"file:{log}", "-monitor", f"unix:{mon},server,nowait",
        "-drive", f"file={disk},if=virtio,format=qcow2,discard=unmap",
        "-drive", f"if=virtio,format=raw,readonly=on,file.driver=vvfat,file.dir={seeddir},file.label=cidata",
        *nics)


def base():
    if BASE.exists():
        return print("base already built")
    if not KEY.exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", KEY)
    d = LAB / "_base"
    shutil.rmtree(d, ignore_errors=True)
    m = "52:54:00:00:00:01"
    seed(d / "seed", "argos-base", {"version": 2, "ethernets": {"mgmt0": {"match": {"macaddress": m}, "dhcp4": True}}})
    tmp = d / "disk.qcow2"
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", CLOUD, tmp, "8G")
    qemu(tmp, d / "seed", ["-netdev", "user,id=m,hostfwd=tcp:127.0.0.1:21999-:22", "-device", f"virtio-net-pci,netdev=m,mac={m}"],
         d / "pid", d / "mon", d / "serial.log", mem=1024, smp=4)
    wait_ssh(21999)
    script = ("export DEBIAN_FRONTEND=noninteractive; set -e; apt-get update -q; "
              f"apt-get install -yq --no-install-recommends {' '.join(PACKAGES)}; "
              "systemctl disable --now unbound keepalived conntrackd ulogd2 2>/dev/null || true; "
              "systemctl mask apt-daily.timer apt-daily-upgrade.timer; apt-get clean; "
              "cloud-init clean --logs; rm -f /etc/ssh/ssh_host_*; truncate -s0 /etc/machine-id; fstrim -a; sync; "
              "systemd-run --on-active=1 systemctl poweroff")
    run("ssh", *ssh_args(21999), "root@127.0.0.1", script)
    pid = int((d / "pid").read_text()) if (d / "pid").exists() else 0
    for _ in range(60):
        if not pid or not pathlib.Path(f"/proc/{pid}").exists():
            break
        time.sleep(1)
    else:
        sys.exit("base VM did not power off")
    run("qemu-img", "convert", "-O", "qcow2", tmp, BASE)
    shutil.rmtree(d)
    print("base ready", BASE)


def up(name, *vms):
    for vm in vms:
        d = LAB / name / vm
        if (d / "pid").exists() and pathlib.Path("/proc", (d / "pid").read_text().strip()).exists():
            print(vm, "already up")
            continue
        d.mkdir(parents=True, exist_ok=True)
        eth = {"mgmt0": {"match": {"macaddress": mac(name, vm, "m")}, "set-name": "mgmt0", "addresses": ["10.0.2.15/24"]}}
        nics = ["-netdev", f"user,id=m,hostfwd=tcp:127.0.0.1:{port(name, vm)}-:22,hostfwd=tcp:127.0.0.1:{web_port(name, vm)}-:8443",
                "-device", f"virtio-net-pci,netdev=m,mac={mac(name, vm, 'm')}"]
        for seg in SEGS:
            if seg not in NET[vm]:
                continue
            m = mac(name, vm, seg)
            e = {"match": {"macaddress": m}, "set-name": seg, "addresses": [NET[vm][seg]], "link-local": []}
            if vm == "client":
                e["routes"] = [{"to": "0.0.0.0/0", "via": "192.168.50.1"}]
            eth[seg] = e
            grp = 23000 + lab_index(name) * 10 + SEGS.index(seg)
            nics += ["-netdev", f"socket,id={seg},mcast=230.77.0.1:{grp},localaddr=127.0.0.1",
                     "-device", f"virtio-net-pci,netdev={seg},mac={m},id=dev-{seg}"]
        if not (d / "disk.qcow2").exists():
            seed(d / "seed", f"{vm}", {"version": 2, "ethernets": eth})
            run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", BASE, d / "disk.qcow2")
        qemu(d / "disk.qcow2", d / "seed", nics, d / "pid", d / "mon", d / "serial.log")
    for vm in vms:
        wait_ssh(port(name, vm))
        print(f"{vm}: ssh 127.0.0.1:{port(name, vm)}  web https://127.0.0.1:{web_port(name, vm)}")


def monitor(name, vm, cmd):
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(LAB / name / vm / "mon"))
    time.sleep(0.1)
    s.sendall((cmd + "\n").encode())
    time.sleep(0.2)
    s.close()


def kill(name, vm):
    p = LAB / name / vm / "pid"
    pid = p.read_text().strip()
    cmd = pathlib.Path("/proc", pid, "cmdline")
    if cmd.exists() and str(LAB / name / vm).encode() in cmd.read_bytes():
        os.kill(int(pid), signal.SIGKILL)
    p.unlink(missing_ok=True)


def main(a):
    if not a:
        sys.exit(__doc__)
    c, rest = a[0], a[1:]
    if c == "base":
        base()
    elif c == "up":
        up(*rest)
    elif c == "ssh":
        sys.exit(run("ssh", *ssh_args(port(rest[0], rest[1])), "root@127.0.0.1", *rest[2:], check=False).returncode)
    elif c == "push":
        e = "ssh " + " ".join(ssh_args(port(rest[0], rest[1])))
        run("rsync", "-a", "--delete", "--exclude", "__pycache__", "--exclude", ".git", "-e", e, rest[2], f"root@127.0.0.1:{rest[3]}")
    elif c == "kill":
        kill(*rest)
    elif c == "link":
        monitor(rest[0], rest[1], f"set_link dev-{rest[2]} {rest[3]}")
    elif c == "down":
        for vm in VMS:
            if (LAB / rest[0] / vm / "pid").exists():
                kill(rest[0], vm)
        if (LAB / rest[0]).exists():
            shutil.rmtree(LAB / rest[0])
    elif c == "ls":
        for p in LAB.glob("*/*/pid"):
            alive = pathlib.Path("/proc", p.read_text().strip()).exists()
            print(p.parent.relative_to(LAB), "up" if alive else "dead")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
