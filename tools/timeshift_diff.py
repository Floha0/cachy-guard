"""Read-only: list the first 40 differences between / and the newest Timeshift snapshot."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from cachy_guard import backup, privileged as p
latest = backup.snapshots()[-1]
uuid, btrfs = backup._settings()
kind, inside = ("btrfs", ("timeshift-btrfs", "@")) if btrfs else ("auto", ("timeshift", "localhost"))
p.mount_dir().mkdir(parents=True, exist_ok=True)
if p.run(p.mount(uuid, kind)).returncode: sys.exit("mount failed")
try:
    proc = subprocess.Popen(p.command(p.compare(p.mount_dir() / inside[0] / "snapshots" / latest / inside[1])),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    n = 0
    for line in proc.stdout:
        change, _, path = line.rstrip("\n").partition(" ")
        path = "/" + path.strip()
        if path == "/" or backup._is_noise(change, path): continue
        print(change, path); n += 1
        if n == 40: break
    proc.stdout.close(); print("snapshot:", latest, "| differences listed:", n, "| exit code:", proc.wait(20) if n < 40 else "-")
finally:
    p.run(p.umount())
