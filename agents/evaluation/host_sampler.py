"""CPU use, steal, pressure and the busiest processes of a Linux host, one
JSON line per second (standard library only). E16 timing repeats run it on
the site host at nice 19 (PLAN.md change log 2026-12-25).

    nice -n 19 python host_sampler.py OUT.jsonl SECONDS
"""
import json
import os
import sys
import time


def cpu():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return dict(zip(("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"), v))


def procs():
    out = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                s = open(f"/proc/{p}/stat").read()
            except OSError:
                continue
            a, b = s.index("("), s.rindex(")")
            f = s[b + 2:].split()
            out[p] = (s[a + 1:b], int(f[11]) + int(f[12]))
    return out


def pressure():
    try:
        return float(open("/proc/pressure/cpu").readline().split("total=")[1])
    except (OSError, IndexError, ValueError):
        return None


if __name__ == "__main__":
    c0, p0, s0, end = cpu(), procs(), pressure(), time.time() + float(sys.argv[2])
    with open(sys.argv[1], "w") as out:
        while time.time() < end:
            time.sleep(1.0)
            c1, p1, s1 = cpu(), procs(), pressure()
            top = sorted(((t - p0.get(k, (n, 0))[1], n) for k, (n, t) in p1.items()), reverse=True)[:6]
            out.write(json.dumps({"t": round(time.time(), 3), "cpu": {k: c1[k] - c0[k] for k in c1},
                                  "wait_us": None if s1 is None or s0 is None else s1 - s0,
                                  "top": [[n, d] for d, n in top if d > 0]}) + "\n")
            out.flush()
            c0, p0, s0 = c1, p1, s1
