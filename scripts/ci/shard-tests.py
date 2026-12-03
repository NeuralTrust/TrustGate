#!/usr/bin/env python3
"""Print the go test -run pattern of shard INDEX (1-based) out of TOTAL for one Go package.

Usage: shard-tests.py INDEX TOTAL DIR [--weights FILE] [--default SECS]
Defaults: functional-weights.txt, 0.1s per unlisted test.

For a package too big to shard by package (tests/functional is one package). The
top-level tests come from the source of DIR/*_test.go, never from go test -list:
listing runs TestMain, which boots the servers. Greedy longest-first packing, so
every shard computes the same split and a new test lands somewhere without edits.
"""
import glob
import os
import re
import sys

# Every top-level func go test would run: Test, then end of name or a non-lowercase
# character, whatever the parameter is called or however it is wrapped.
TEST_FUNC = re.compile(r"^func (Test(?:[^a-z\W]\w*)?)\s*\(", re.MULTILINE)


def main() -> None:
    index, total, directory = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    rest = sys.argv[4:]
    weights_file, default = "functional-weights.txt", 0.1
    while rest:
        arg = rest.pop(0)
        if arg == "--weights":
            weights_file = rest.pop(0)
        elif arg == "--default":
            default = float(rest.pop(0))
        else:
            sys.exit("unknown argument: " + arg)
    if not 1 <= index <= total:
        sys.exit("INDEX must be between 1 and TOTAL")

    tests = []
    for path in sorted(glob.glob(os.path.join(directory, "*_test.go"))):
        with open(path) as f:
            tests += [t for t in TEST_FUNC.findall(f.read()) if t != "TestMain"]
    if len(tests) != len(set(tests)):
        sys.exit("duplicate test names in " + directory)
    if not tests:
        sys.exit("no tests found in " + directory)

    weights = {}
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), weights_file)) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                name, secs = line.rsplit(None, 1)
                weights[name] = float(secs)

    bins = [[0.0, []] for _ in range(total)]
    for test in sorted(tests, key=lambda t: (-weights.get(t, default), t)):
        target = min(bins, key=lambda b: b[0])
        target[0] += weights.get(test, default)
        target[1].append(test)

    load, mine = bins[index - 1]
    print("^(" + "|".join(sorted(mine)) + ")$")
    print("shard %d/%d: %d of %d tests, ~%.0fs" % (index, total, len(mine), len(tests), load), file=sys.stderr)


if __name__ == "__main__":
    main()
