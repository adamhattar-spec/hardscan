#!/usr/bin/env python3
"""Run hardscan without installing it: python3 -I /path/to/hardscan.py [PATH]"""
import os
import sys

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    # This file shares the package's name; the package directory wins on import.
    from hardscan.cli import main
    sys.exit(main())
