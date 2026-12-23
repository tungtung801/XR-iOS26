"""Offline SEP readiness observations from existing compact unified log exports."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re

from .activation_diagnostics import MAX_INPUT_BYTES, MAX_LINE_CHARS

# Match the actual compact log process header rather than process mentions in messages.
HEADER = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+"
    r"\S+\s+(?P<process>kernel|Setup|mobileactivationd|securityd|trustd|lockdownd)"
    r"\[\d+:[0-9a-fA-F]+\]\s+(?P<message>.*)$"
)
RULES = (
    ("sep_registration", {"kernel"}, r"\(AppleSEPManager\).*\bregistered\b"),
    ("sep_endpoint_timeout", {"kernel"}, r"\(AppleSEPManager\).*timed out waiting.*endpoint"),
    ("keystore_assertion_timer", {"kernel"}, r"\(AppleSEPKeyStore\).*assertion timer fired"),
    ("sik_collection_not_ready", {"Setup", "mobileactivationd"},
     r"failed to perform SIK collection\s*:\s*0xe00002d8\b"),
    ("sik_collection_failure", {"Setup", "mobileactivationd"}, r"failed to collect SIK\b"),
    ("keychain_metadata_failure", {"securityd"}, r"unable to find a suitable metadata key"),
    ("network_not_connected", {"Setup", "mobileactivationd", "trustd"},
     r"\bError Domain=(?:NSURLErrorDomain|kCFErrorDomainCFNetwork) Code=-1009\b"),
    ("network_connection_lost", {"Setup", "mobileactivationd", "trustd"},
     r"\bError Domain=NSURLErrorDomain Code=-1005\b"),
)
PATTERNS = [(label, processes, re.compile(pattern, re.I)) for label, processes, pattern in RULES]


def summarize(lines):
    counts = Counter({label: 0 for label, _, _ in PATTERNS})
    recognized = skipped = total = 0
    for line in lines:
        total += 1
        if len(line) > MAX_LINE_CHARS:
            skipped += 1
            continue
        match = HEADER.match(line)
        if match is None:
            continue
        recognized += 1
        for label, processes, pattern in PATTERNS:
            if match["process"] in processes and pattern.search(match["message"]):
                counts[label] += 1
    return {
        "input_lines": total,
        "recognized_header_lines": recognized,
        "skipped_overlong_lines": skipped,
        "observation_lines": dict(counts),
        "sik_not_ready_observed": bool(counts["sik_collection_not_ready"]),
        "network_error_observed": bool(counts["network_not_connected"] or counts["network_connection_lost"]),
        "root_cause_established": False,
        "runtime_sep_compatibility_verified": False,
        "activation_verified": False,
        "device_contacted": False,
        "device_write_performed": False,
        "interpretation": "Independent line counts only; categories may overlap. "
                          "Registration is not readiness; missing events do not establish success. "
                          "No chronology, correlation or server acceptance is inferred.",
    }


def read_lines(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular log export")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES or b"\x00" in data:
        raise ValueError("Expected bounded text input")
    return data.decode("utf-8", errors="replace").splitlines()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="+")
    args = parser.parse_args(argv)
    if len(args.log) > 4:
        parser.error("Supply at most four text exports")
    try:
        # Keep reports separate because different exports can overlap.
        reports = [summarize(read_lines(path)) for path in args.log]
    except (OSError, ValueError):
        parser.exit(2, "Could not read bounded local text log. No device contacted.\n")
    print(json.dumps({"reports": reports}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
