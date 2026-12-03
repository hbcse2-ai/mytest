"""Launch the NSMK Library desktop app (also the PyInstaller entry point)."""
import sys

from nsmk_desktop.app import main

if __name__ == "__main__":
    sys.exit(main())
