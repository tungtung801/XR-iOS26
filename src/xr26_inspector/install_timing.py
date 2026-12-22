"""Host-only wall-clock telemetry for long installation phases."""
from contextlib import contextmanager
import json
import sys
import time


@contextmanager
def phase(name: str, *, volume: str | None = None, planned_bytes: int | None = None,
          verification: str | None = None):
    """Emit one timing record, without changing returns or retrying operations."""
    started = time.monotonic()
    status = "failed"
    try:
        yield
        status = "ok"
    except KeyboardInterrupt:
        status = "interrupted"
        raise
    finally:
        record = {"phase": name, "elapsed_seconds": round(time.monotonic() - started, 3),
                  "status": status}
        if volume is not None:
            record["volume"] = volume
        if planned_bytes is not None:
            record["planned_bytes"] = planned_bytes
        if verification is not None:
            record["verification"] = verification
        # A closed log pipe must not mask an installation error or cause a retry.
        try:
            print("XR26_TIMING " + json.dumps(record, sort_keys=True), file=sys.stderr, flush=True)
        except (OSError, ValueError):
            pass
