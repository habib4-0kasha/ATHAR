"""Athar: every claim leaves a trace. Entry point; see src/cli.py for the commands:

    python main.py investigate <capture> [--model M] [--defences A,B|none] [--max-cost USD] [--json] [--report FILE]
    python main.py replay <run record or tool log>
    python main.py scenarios
    python main.py analyse <capture>      (or the original form: python main.py <capture>)
    python main.py web [--port 8765] [--no-open] [--demo]
"""
import sys

from src.cli import main

if __name__ == "__main__":
    sys.exit(main())
