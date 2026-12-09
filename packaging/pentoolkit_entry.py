"""PyInstaller entry point for the pentoolkit CLI."""
import sys
from pentoolkit.cli import main

if __name__ == "__main__":
    sys.exit(main())
