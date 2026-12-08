#!/usr/bin/env python3
"""Translate Rust's target triples for Zig's C compiler driver."""

import os
import sys

args = []
for arg in sys.argv[1:]:
    if arg.startswith("--target="):
        target = arg.removeprefix("--target=").replace("-unknown-", "-").replace("-pc-", "-")
        args.extend(("-target", target))
    else:
        args.append(arg)
os.execvp("zig", ["zig", "cc", *args])
