#!/usr/bin/env python3
"""Isolated ARGOS test lab: headless Debian 13 VMs in VirtualBox.

Every VM is named argoslab-<lab>-<vm> and lives under ARGOS_LAB_DIR. Segments are
VirtualBox internal networks named the same way, so nothing here can reach the host's
LAN or another VM. mgmt0 (VirtualBox NAT) is for SSH only. Needs pycdlib (pip).

  lab.py base                      build the base image once (needs internet)
  lab.py turn NAME COMMAND...      wait for the lab queue, run COMMAND, always take the lab down
  lab.py up   NAME fw1 [fw2 client isp]
  lab.py ssh  NAME fw1 [command...]
  lab.py push NAME fw1 SRC DST     copy a file or directory into the VM
  lab.py kill NAME fw1             power loss (hard power off), for failover tests
  lab.py link NAME fw1 wan0 off|on unplug or plug a virtual cable
  lab.py cable NAME fw1 lan0 wan0  plug the cable of one card into the switch of another
  lab.py down NAME                 stop this lab's VMs and delete its disks
  lab.py ls

ARGOS_LAB_MEM sets the memory of new VMs (default 512 MB), ARGOS_LAB_MEM_FW that of the firewalls alone.
ARGOS_LAB_CPUS sets their processors (default 1).
ARGOS_LAB_DIR (required) holds the images; keep it outside the repository.
"""
import fcntl, hashlib, json, os, pathlib, shutil, signal, subprocess, sys, time

LAB = pathlib.Path(os.environ.get("ARGOS_LAB_DIR") or sys.exit("set ARGOS_LAB_DIR"))
CLOUD = LAB / "debian-13-genericcloud-amd64.qcow2"
BASE = LAB / "argos-base-v4.vdi"
KEY = LAB / "id_lab"
VM_MB = int(os.environ.get("ARGOS_LAB_MEM", 512))
FW_MB = int(os.environ.get("ARGOS_LAB_MEM_FW", VM_MB))
VM_CPUS = int(os.environ.get("ARGOS_LAB_CPUS", 1))
PACKAGES = ("linux-image-amd64 ppp pppoe nftables unbound python3-unbound python3-re2 dns-root-data keepalived conntrackd conntrack dnsmasq-base "
            "python3-fastapi python3-uvicorn python3-pydantic python3-httpx python3-pytest "
            "iproute2 iputils-ping iputils-arping curl ca-certificates openssl git tcpdump "
            "bind9-dnsutils python3-cryptography python3-ldap3 netcat-openbsd iperf3 ulogd2 ulogd2-json rsync ethtool traceroute isc-dhcp-client openssh-server").split()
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


def vbox(*a, **k):
    return run("VBoxManage", *a, stdout=subprocess.DEVNULL, **k)


def vmname(name, vm):
    return f"argoslab-{name}-{vm}"


def listed(kind, n):
    return f'"{n}"' in subprocess.run(["VBoxManage", "list", kind], capture_output=True, text=True).stdout


def running(n):
    return listed("runningvms", n)


def seed(path, host, netcfg):
    """cloud-init NoCloud ISO."""
    import io
    import pycdlib
    pub = KEY.with_suffix(".pub").read_text().strip()
    files = {
        "meta-data": f"instance-id: {host}-{time.time_ns()}\nlocal-hostname: {host}\n",
        "user-data": ("#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n"
                      f"    ssh_authorized_keys: ['{pub}']\n"),
        "network-config": json.dumps(netcfg),
    }
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for i, (n, text) in enumerate(files.items()):
        data = text.encode()
        iso.add_fp(io.BytesIO(data), len(data), f"/F{i}.;1", rr_name=n, joliet_path=f"/{n}")
    iso.write(str(path))
    iso.close()


def create(n, d, disk, nics, mem=512, cpus=1):
    """nics: one list of VBoxManage modifyvm arguments per adapter."""
    vbox("createvm", "--name", n, "--ostype", "Debian12_64", "--register", "--basefolder", d, "--groups", "/argoslab")
    vbox("modifyvm", n, "--memory", mem, "--cpus", cpus, "--audio-enabled", "off", "--rtc-use-utc", "on", "--ioapic", "on",
         "--graphicscontroller", "vmsvga", "--vram", "9", "--uart1", "0x3F8", "4", "--uart-mode1", "file", d / "serial.log",
         "--boot1", "disk", "--boot2", "none")
    for args in nics:
        vbox("modifyvm", n, *args)
    vbox("storagectl", n, "--name", "scsi", "--add", "virtio-scsi", "--bootable", "on")
    vbox("storageattach", n, "--storagectl", "scsi", "--port", "0", "--type", "hdd", "--medium", disk)
    vbox("storageattach", n, "--storagectl", "scsi", "--port", "1", "--type", "dvddrive", "--medium", d / "seed.iso")


def destroy(n):
    assert n.startswith("argoslab-")
    if running(n):
        vbox("controlvm", n, "poweroff", stderr=subprocess.DEVNULL)
        time.sleep(1.5)
    if listed("vms", n):
        # Not "unregistervm --delete": that also deletes the shared base image under the VM's disk.
        info = subprocess.run(["VBoxManage", "showvminfo", n, "--machinereadable"], capture_output=True, text=True).stdout
        disk = next((l.split("=", 1)[1].strip('"') for l in info.splitlines() if l.startswith('"scsi-0-0"=')), None)
        vbox("unregistervm", n)
        if disk and disk != str(BASE):
            vbox("closemedium", "disk", disk, "--delete", stderr=subprocess.DEVNULL, check=False)


def base():
    lock = open(LAB / "base.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("another build of the base image is running")
    if BASE.exists():
        return print("base already built")
    if not KEY.exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", KEY)
    n, d, m = "argoslab-base", LAB / "_base", "52:54:00:00:00:01"
    destroy(n)
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
    seed(d / "seed.iso", "argos-base", {"version": 2, "ethernets": {"mgmt0": {"match": {"macaddress": m}, "dhcp4": True}}})
    disk = d / "disk.vdi"
    run("qemu-img", "convert", "-O", "vdi", CLOUD, disk)
    vbox("modifymedium", "disk", disk, "--resize", "8192", stderr=subprocess.DEVNULL)
    create(n, d, disk, [["--nic1", "nat", "--nic-type1", "virtio", "--mac-address1", m.replace(":", ""),
                         "--nat-pf1", "ssh,tcp,127.0.0.1,21999,,22"]], mem=1024, cpus=2)
    vbox("startvm", n, "--type", "headless")
    wait_ssh(21999)
    script = ("export DEBIAN_FRONTEND=noninteractive; set -e; apt-get update -q; "
              f"apt-get install -yq --no-install-recommends {' '.join(PACKAGES)}; "
              "systemctl disable --now unbound keepalived conntrackd ulogd2 2>/dev/null || true; "
              "systemctl mask apt-daily.timer apt-daily-upgrade.timer; "
              # The kernel real machines run: the cloud one has no PPPoE.
              "echo linux-base linux-base/removing-running-kernel boolean false | debconf-set-selections; "
              "apt-get purge -yq 'linux-image*cloud*'; apt-get clean; "
              # Only downloaded: once installed, cloud-init would configure the network through it.
              "apt-get install -yq --download-only ifupdown; "
              "cloud-init clean --logs; rm -f /etc/ssh/ssh_host_*; truncate -s0 /etc/machine-id; sync; "
              "systemd-run --on-active=1 systemctl poweroff")
    run("ssh", *ssh_args(21999), "root@127.0.0.1", script)
    for _ in range(60):
        if not running(n):
            break
        time.sleep(1)
    else:
        sys.exit("base VM did not power off")
    time.sleep(2)
    run("qemu-img", "convert", "-O", "vdi", disk, BASE)
    destroy(n)
    shutil.rmtree(d, ignore_errors=True)
    print("base ready", BASE)


def free_mb():
    return next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemAvailable")) // 1024


def turn(name, *cmd):
    """One lab at a time on this machine. The turn ends when COMMAND ends, or after 20 minutes (ARGOS_LAB_LIMIT seconds, up to two hours).
    ARGOS_LAB_SECOND=1 runs beside the round that has the turn: only with memory to spare, and for tests that measure no time."""
    second = bool(os.environ.get("ARGOS_LAB_SECOND"))
    limit = min(int(os.environ.get("ARGOS_LAB_LIMIT", 1200)), 7200)
    lab_index(name)
    lock = open(LAB / ("turn2.lock" if second else "turn.lock"), "a+")
    fcntl.flock(lock, fcntl.LOCK_EX)                 # blocking: the kernel serves the waiters in order of arrival
    while not second and any(x.startswith("argoslab-") and not x.startswith(f"argoslab-{name}-") for x in
              subprocess.run(["VBoxManage", "list", "runningvms"], capture_output=True, text=True).stdout.split('"')):
        time.sleep(3)                                # a lab started without a turn: wait, never stop it
    lock.truncate(0)
    lock.write(f"{name} {time.strftime('%H:%M:%S')}\n")
    lock.flush()
    for s in signal.SIGTERM, signal.SIGHUP:          # stopped from outside: still clean up below
        signal.signal(s, lambda *_: sys.exit(143))
    p = subprocess.Popen(cmd, env={**os.environ, "ARGOS_LAB_TURN": name}, start_new_session=True)
    try:
        code = p.wait(limit)
    except subprocess.TimeoutExpired:
        code = 124
        print("turn over: 20 minutes", file=sys.stderr)
    finally:
        for s in signal.SIGTERM, signal.SIGKILL:     # nothing of the command may start a VM after down()
            try:
                os.killpg(p.pid, s)
                p.wait(10)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
        down(name)
    sys.exit(code)


def up(name, *vms):
    if os.environ.get("ARGOS_LAB_TURN") != name:
        sys.exit(f"memory is shared: use  lab.py turn {name} COMMAND...  and call `up` inside COMMAND")
    lab_index(name)
    lock = open(LAB / "up.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)                 # one lab starts at a time
    need = 1200 + sum(max(350, (FW_MB if v.startswith("fw") else VM_MB) - 150) for v in vms if not running(vmname(name, v)))
    if free_mb() < need:
        sys.exit(f"only {free_mb()} MB of memory available, {need} needed: wait for another lab to go down")
    for vm in vms:
        n, d = vmname(name, vm), LAB / name / vm
        if running(n):
            print(vm, "already up")
            continue
        if not listed("vms", n):
            d.mkdir(parents=True, exist_ok=True)
            mm = mac(name, vm, "m")
            eth = {"mgmt0": {"match": {"macaddress": mm}, "set-name": "mgmt0", "addresses": ["10.0.2.15/24"]}}
            nics = [["--nic1", "nat", "--nic-type1", "virtio", "--mac-address1", mm.replace(":", ""),
                     "--nat-pf1", f"ssh,tcp,127.0.0.1,{port(name, vm)},10.0.2.15,22",
                     "--nat-pf1", f"web,tcp,127.0.0.1,{web_port(name, vm)},10.0.2.15,8443"]]
            for i, seg in enumerate(SEGS, 2):
                if seg not in NET[vm]:
                    continue
                m = mac(name, vm, seg)
                e = {"match": {"macaddress": m}, "set-name": seg, "addresses": [NET[vm][seg]]}
                if vm == "client":
                    e["routes"] = [{"to": "0.0.0.0/0", "via": "192.168.50.1"}]
                eth[seg] = e
                nics.append([f"--nic{i}", "intnet", f"--intnet{i}", f"argoslab-{name}-{seg}", f"--nic-type{i}", "virtio",
                             f"--mac-address{i}", m.replace(":", ""), f"--nic-promisc{i}", "allow-all"])
            seed(d / "seed.iso", vm, {"version": 2, "ethernets": eth})
            child = d / "disk.vdi"
            vbox("createmedium", "disk", "--filename", child, "--diffparent", BASE, "--format", "VDI", stderr=subprocess.DEVNULL)
            create(n, d, child, nics, mem=FW_MB if vm.startswith("fw") else VM_MB, cpus=VM_CPUS)
        vbox("startvm", n, "--type", "headless")
    for vm in vms:
        wait_ssh(port(name, vm))
        print(f"{vm}: ssh 127.0.0.1:{port(name, vm)}  web https://127.0.0.1:{web_port(name, vm)}")


def kill(name, vm):
    vbox("controlvm", vmname(name, vm), "poweroff", stderr=subprocess.DEVNULL)


def down(name):
    for vm in VMS:
        destroy(vmname(name, vm))
    shutil.rmtree(LAB / name, ignore_errors=True)


def link(name, vm, seg, state):
    vbox("controlvm", vmname(name, vm), f"setlinkstate{SEGS.index(seg) + 2}", state, stderr=subprocess.DEVNULL)


def cable(name, vm, port_, seg):
    """The cable of card PORT_ goes to the switch of SEG, as when somebody swaps two of them."""
    vbox("controlvm", vmname(name, vm), f"nic{SEGS.index(port_) + 2}", "intnet", f"argoslab-{name}-{seg}", stderr=subprocess.DEVNULL)
    vbox("controlvm", vmname(name, vm), f"nicpromisc{SEGS.index(port_) + 2}", "allow-all", stderr=subprocess.DEVNULL)


def main(a):
    if not a:
        sys.exit(__doc__)
    c, rest = a[0], a[1:]
    if c == "base":
        base()
    elif c == "turn":
        turn(*rest)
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
        link(*rest)
    elif c == "cable":
        cable(*rest)
    elif c == "down":
        down(rest[0])
    elif c == "ls":
        run("VBoxManage", "list", "runningvms")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
