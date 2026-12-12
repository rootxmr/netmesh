#!/usr/bin/env python3
"""
NetMesh — backward-compatible entry point.
Prefer running as:  python -m netmesh  (or use run.sh / run.bat)
"""
from netmesh.cli import main
import sys

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
