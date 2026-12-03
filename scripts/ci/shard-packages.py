#!/usr/bin/env python3
"""Print the Go packages of shard INDEX (1-based) out of TOTAL, balanced by weight.

Usage: shard-packages.py INDEX TOTAL [--tags TAGS] [--weights FILE] [PATTERN ...]
Defaults: all packages (./...), test-weights.txt, no build tags. With --tags, only the packages
that have a test file under those tags are sharded.
Greedy longest-first packing over `go list ./...` and test-weights.txt, so every
shard computes the same split and a new package lands somewhere without edits.
"""
import os
import subprocess
import sys

DEFAULT_WEIGHT = 1.0


def main() -> None:
    index, total = int(sys.argv[1]), int(sys.argv[2])
    rest = sys.argv[3:]
    tags, weights_file, patterns = "", "test-weights.txt", []
    while rest:
        arg = rest.pop(0)
        if arg == "--tags":
            tags = rest.pop(0)
        elif arg == "--weights":
            weights_file = rest.pop(0)
        else:
            patterns.append(arg)
    here = os.path.dirname(os.path.abspath(__file__))
    cmd = ["go", "list"]
    if tags:
        cmd += ["-tags", tags, "-f", "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}"]
    out = subprocess.run(cmd + (patterns or ["./..."]), check=True, capture_output=True, text=True).stdout
    pkgs = sorted(out.split())
    module = subprocess.run(["go", "list", "-m"], check=True, capture_output=True, text=True).stdout.strip()

    weights = {}
    with open(os.path.join(here, weights_file)) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                name, secs = line.rsplit(None, 1)
                weights[module + "/" + name] = float(secs)

    bins = [[0.0, []] for _ in range(total)]
    for pkg in sorted(pkgs, key=lambda p: (-weights.get(p, DEFAULT_WEIGHT), p)):
        target = min(bins, key=lambda b: b[0])
        target[0] += weights.get(pkg, DEFAULT_WEIGHT)
        target[1].append(pkg)

    print("\n".join(bins[index - 1][1]))
    print("shard %d/%d: %d packages, ~%.0fs" % (index, total, len(bins[index - 1][1]), bins[index - 1][0]), file=sys.stderr)


if __name__ == "__main__":
    main()
