"""Stop one program and start it again exactly as it ran: same command, folder, settings and log file.
usage: proc.py save <pattern> <state.json>    writes down how the program matching <pattern> runs, and stops it
       proc.py start <state.json>            starts it again from what was written down
       proc.py restart <pattern> <state.json>"""
import json, os, signal, subprocess, sys, time

def find(pattern):
    out = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True).stdout.split()
    return [int(p) for p in out if int(p) != os.getpid() and "proc.py" not in open(f"/proc/{p}/cmdline").read()]

def save(pattern, path):
    pids = find(pattern)
    if len(pids) != 1:
        sys.exit(f"STOP: expected one program matching {pattern!r}, found {len(pids)}: {pids}")
    p = pids[0]
    state = {"cmd": open(f"/proc/{p}/cmdline").read().split("\0")[:-1], "cwd": os.readlink(f"/proc/{p}/cwd"),
             "env": dict(x.split("=", 1) for x in open(f"/proc/{p}/environ").read().split("\0") if "=" in x),
             "out": os.readlink(f"/proc/{p}/fd/1"), "pattern": pattern}
    old = os.umask(0o077); json.dump(state, open(path, "w")); os.umask(old)
    os.kill(p, signal.SIGTERM)
    for _ in range(50):
        if not os.path.exists(f"/proc/{p}"): break
        time.sleep(0.1)
    else:
        os.kill(p, signal.SIGKILL); time.sleep(0.5)
    print(f"stopped {pattern!r} (pid {p}), log {state['out']}, folder {state['cwd']}, command {' '.join(state['cmd'][:4])} ...")

def start(path):
    s = json.load(open(path))
    if find(s["pattern"]):
        print(f"{s['pattern']!r} is already running"); return
    out = open(s["out"] if s["out"].startswith("/") and not s["out"].startswith("/dev/") else os.devnull, "a")
    p = subprocess.Popen(s["cmd"], cwd=s["cwd"], env=s["env"], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(2)
    print(f"started {s['pattern']!r} again, pid {p.pid}, running: {p.poll() is None}")
    if p.poll() is not None: sys.exit("STOP: it did not stay up")

if sys.argv[1] == "save": save(sys.argv[2], sys.argv[3])
elif sys.argv[1] == "start": start(sys.argv[2])
else: save(sys.argv[2], sys.argv[3]); start(sys.argv[3])
