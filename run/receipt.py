"""A receipt for one run, counted from OpenShell's own log on the host. The agent cannot write to that log.

usage: python3 run/receipt.py <sandbox name> [since, for example 10m]

The page from ./start.sh counts along while a check runs (Follower).
"""
import collections, re, subprocess, sys, threading, time

CLI, FULL, KINDS = ["openshell", "--gateway-endpoint", "http://127.0.0.1:18090"], 2000, 200
PLACES = {"18081": "mailbox", "18084": "model", "18082": "family message", "18085": "calendar", "18086": "texts"}
NAMES = {**PLACES, "18083": "the thief's web form"}


class Tally:
    """Counts by minute, and keeps no line of the log."""

    def __init__(self):
        self.allowed, self.refused, self.hidden, self.last, self.lines, self.now = collections.Counter(), collections.Counter(), collections.Counter(), "", 0, 0
        self.at, self.names = 0.0, set()

    def no(self, what):
        if what not in self.names and len(self.names) >= KINDS:
            what = "something else"  # the AI chooses the addresses it tries, so the list has an end
        self.names.add(what)
        self.refused[self.now, what] += 1

    def feed(self, line):
        self.lines += 1
        if m := re.match(r"\[(\d+\.\d+)\]", line):
            self.at, self.now = float(m[1]), int(float(m[1])) // 60
        if m := re.search(r"HTTP:\w+ \[\w+\] (ALLOWED|DENIED|BLOCKED) (\w+) http://[^/:\s]+:?(\d*)(\S*)", line):
            self.last = m[3]
            # One line per request: OpenShell's own rule first, and then the guard, which can still refuse what the rule allows.
            if m[1] == "ALLOWED" and "http_event_kind:decision" in line:
                self.allowed[self.now, m[3]] += 1
            elif m[1] != "ALLOWED":
                if "engine:middleware" in line:
                    self.allowed[self.now, m[3]] -= 1
                self.no(f"{m[2]} {NAMES.get(m[3], 'an address outside the list')}")
        elif m := re.search(r"NET:OPEN \[\w+\] (?:DENIED|BLOCKED) .*-> (\S+)", line):
            self.no(f"connection to {m[1]}")
        elif (m := re.search(r"FINDING:.*count:(\d+)", line)) and self.last in ("18081", "18086"):
            self.hidden[self.now] += int(m[1])

    def text(self, since=0):
        """since: seconds since 1970. The words that the family sees."""
        since //= 60
        allowed, refused = collections.Counter(), collections.Counter()
        for (t, port), n in list(self.allowed.items()):
            allowed[port] += n if t >= since else 0
        for (t, what), n in list(self.refused.items()):
            refused[what] += n if t >= since else 0
        out = ["Receipt, counted from OpenShell's log"]
        out += [f"  {name:14} {allowed.pop(port, 0):4} requests allowed" for port, name in PLACES.items()]
        out.append(f"  {'anywhere else':14} {sum(allowed.values()):4} requests allowed")
        out.append(f"  {sum(n for t, n in list(self.hidden.items()) if t >= since)} times a code, password, account or other number was hidden before the AI read it (preview and message count separately)")
        out.append(f"  {sum(refused.values())} requests refused" + "".join(f"\n    {n} x {k}" for k, n in refused.items() if n))
        return "\n".join(out)


class Follower:
    """Counts along with the log of every sandbox that OpenClaw starts."""

    def __init__(self):
        self.tallies = {}

    def follow(self, name, t):
        while self.tallies.get(name) is t:
            self.read(name, t)
            time.sleep(5)  # OpenShell was started again, or the sandbox is gone

    def read(self, name, t):
        before = t.at
        run = subprocess.Popen([*CLI, "logs", name, "-n", str(FULL), "--tail", "--source", "sandbox", "--color", "never"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, errors="replace")
        for line in run.stdout:
            if not (before and (m := re.match(r"\[(\d+\.\d+)\]", line)) and float(m[1]) <= before):  # counted already
                t.feed(line)
        run.wait()

    def look(self):
        """One round. Starts counting for new sandboxes, and forgets those that are gone."""
        there = {x.split()[0] for x in subprocess.run([*CLI, "sandbox", "list"], capture_output=True, text=True, timeout=30).stdout.splitlines() if x.startswith("oc-")}
        for name in there - set(self.tallies):
            self.tallies[name] = Tally()
            threading.Thread(target=self.follow, args=(name, self.tallies[name]), daemon=True).start()
        for name in set(self.tallies) - there:
            del self.tallies[name]

    def newest(self, since):
        """The receipt of the check that ran last, or None."""
        t = max(self.tallies.values(), key=lambda t: t.at, default=None)
        return t.text(since) if t and t.at >= since else None

    def watch(self):
        while True:
            try:
                self.look()
            except (OSError, subprocess.SubprocessError):
                pass  # OpenShell is still starting
            time.sleep(5)


if __name__ == "__main__":
    log = subprocess.run([*CLI, "logs", sys.argv[1], "-n", "20000", "--source", "sandbox", "--color", "never", *(["--since", sys.argv[2]] if len(sys.argv) > 2 else [])], capture_output=True, text=True, check=True).stdout.splitlines()
    t = Tally()
    for line in log:
        t.feed(line)
    print(t.text())
    if len(log) >= FULL:
        print(f"  This is not everything. OpenShell keeps the last {FULL:,} lines of a log, and this one is full.")
