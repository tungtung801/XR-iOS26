"""Summarize local, text-form activation logs without emitting raw messages.

This is an offline observation tool, not an activation client. It does not
read activation records, contact a service, connect to a device or change
device state. Categories describe log observations, not confirmed causes.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
from typing import Iterable

MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_LINE_CHARS = 64 * 1024

# Fixed vocabulary: neither arbitrary process names nor unknown domains
# supplied by a log are copied into the report.
PROCESSES = ("mobileactivationd", "lockdownd", "Setup", "SetupAssistant", "PurpleBuddy")
DOMAINS = {
    "nsurlerrordomain": "NSURLErrorDomain",
    "kcferrordomaincfnetwork": "kCFErrorDomainCFNetwork",
    "nsposixerrordomain": "NSPOSIXErrorDomain",
    "nscocoaerrordomain": "NSCocoaErrorDomain",
    "nsosstatuserrordomain": "NSOSStatusErrorDomain",
    "mobileactivationerrordomain": "MobileActivationErrorDomain",
    "com.apple.mobileactivation.errordomain": "com.apple.MobileActivation.ErrorDomain",
}
PROCESS = re.compile(r"(?<![A-Za-z0-9_.-])(" + "|".join(PROCESSES) +
                     r")(?![A-Za-z0-9_.-])", re.IGNORECASE)
PROCESS_NAMES = {name.casefold(): name for name in PROCESSES}
ERROR = re.compile(r"\b(?:Error\s+)?Domain\s*=\s*([A-Za-z][A-Za-z0-9_.-]{0,127})"
                   r"\s+Code\s*=\s*([+-]?[0-9]{1,10})(?![A-Za-z0-9_.-])",
                   re.IGNORECASE)
HTTP = re.compile(r"\b(?:HTTP\s+(?:response\s+)?status(?:\s+code)?|statusCode)"
                  r"\s*[:=]\s*([1-5][0-9]{2})(?![0-9])", re.IGNORECASE)


def summarize(lines: Iterable[str]) -> dict:
    processes: Counter[str] = Counter()
    errors: Counter[tuple[str, int]] = Counter()
    statuses: Counter[int] = Counter()
    total = relevant = long_lines = other_domains = out_of_range = 0
    for line in lines:
        total += 1
        if len(line) > MAX_LINE_CHARS:
            long_lines += 1
            continue
        matches = {PROCESS_NAMES[m.group(1).casefold()] for m in PROCESS.finditer(line)}
        if not matches:
            continue
        relevant += 1
        processes.update(matches)
        for match in ERROR.finditer(line):
            domain = DOMAINS.get(match.group(1).casefold())
            if domain is None:
                other_domains += 1
                continue
            code = int(match.group(2))
            if not -(2**31) <= code < 2**31:
                out_of_range += 1
                continue
            errors[domain, code] += 1
        statuses.update(int(match.group(1)) for match in HTTP.finditer(line))
    return {
        "format_version": 1,
        "input_lines": total,
        "activation_process_mention_lines": relevant,
        "skipped_overlong_lines": long_lines,
        "process_mentions": dict(sorted(processes.items())),
        "recognized_error_occurrences": [
            {"domain": domain, "code": code, "count": count}
            for (domain, code), count in sorted(errors.items())
        ],
        "unrecognized_error_domain_occurrences": other_domains,
        "out_of_range_error_codes_ignored": out_of_range,
        "explicit_status_mentions": [
            {"code": code, "count": count} for code, count in sorted(statuses.items())
        ],
        "interpretation": "Text matches only. Process mentions, error codes and status "
                          "mentions are not proof of causation or activation success.",
        "activation_result": "unknown",
        "device_contacted": False,
        "raw_messages_in_report": False,
    }


def summarize_file(path: Path) -> dict:
    """Bound file input; no directory traversal, subprocesses or writes."""
    if not path.is_file() or path.is_symlink():
        raise ValueError("Supply a regular local text log file, not a directory or symlink")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("Log exceeds 32 MiB; select a shorter activation-related excerpt")
    if b"\x00" in data:
        raise ValueError("Expected exported text, not a binary log archive")
    return summarize(data.decode("utf-8", errors="replace").splitlines())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logfile", type=Path, help="Local text log excerpt, not a .logarchive")
    args = parser.parse_args(argv)
    try:
        report = summarize_file(args.logfile)
    except (OSError, ValueError):
        # Do not echo local paths, file contents or raw decoding errors.
        parser.exit(2, "Unable to summarize input; use a regular text log of at most 32 MiB.\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
