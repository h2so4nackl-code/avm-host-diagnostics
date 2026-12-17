#!/usr/bin/env python3
"""Run the Python suites and the AVM 0.7.4 historical-fixture handoff."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
PIN = "54ec233286adc07a53f33545bb41cd3f2a5305f2"


def test(*args, cwd=ROOT, env=None):
    subprocess.run([str(x) for x in args], cwd=cwd, env=env, check=True, timeout=120)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="Local clean SDK checkout at " + PIN)
    parser.add_argument("--block-cli", type=Path, help="Built avm-block-receipt executable")
    parser.add_argument("--legacy-event-cli", type=Path, help="Event Index v0.1.0 entry point for migration check")
    parser.add_argument("--legacy-block-cli", type=Path, help="Trusted Block Receipt v2.0.0, v3.0.0 or v4.0.0 executable")
    options = parser.parse_args()
    if (options.sdk is None) != (options.block_cli is None):
        parser.error("--sdk and --block-cli must be supplied together")
    if options.legacy_block_cli and not options.sdk:
        parser.error("--legacy-block-cli additionally requires --sdk and --block-cli")
    event_env = dict(os.environ)
    # Do not silently use a stale test path inherited from the shell.
    event_env.pop("AVM_SHELLNET_FIXTURE", None)
    event_env.pop("AVM_EVENT_INDEX_V01", None)
    if options.legacy_event_cli:
        event_env["AVM_EVENT_INDEX_V01"] = str(options.legacy_event_cli.resolve(strict=True))
    if options.sdk:
        sdk = options.sdk.resolve()
        event_env["AVM_SHELLNET_FIXTURE"] = str(
            sdk / "host/verification-tests/fixtures/shellnet/events.json"
        )
    test(sys.executable, "-B", "-m", "unittest", "-v", cwd=ROOT / "message-watch")
    test(sys.executable, "-B", "-m", "unittest", "-v", cwd=ROOT / "event-index", env=event_env)
    if options.sdk:
        legacy = ("--legacy-block-cli", options.legacy_block_cli.resolve()) if options.legacy_block_cli else ()
        test(sys.executable, "-B", ROOT / "test_integration.py", "--sdk", sdk,
             "--block-cli", options.block_cli.resolve(), *legacy)
    else:
        print("Historical Shellnet fixtures and Block Receipt integration not run (no --sdk/--block-cli).")
    print("Rust unit tests are separate: run cargo test --locked in block-receipt.")


if __name__ == "__main__":
    main()
