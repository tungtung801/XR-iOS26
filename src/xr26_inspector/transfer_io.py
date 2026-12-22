"""Bounded, deadline-aware subprocess output draining for image transfers."""
from __future__ import annotations

import os
import selectors
import subprocess
import time

READ_SIZE = 1024 * 1024
STDERR_LIMIT = 64 * 1024


def drain_transfer(process: subprocess.Popen, *, timeout: float,
                   on_stdout=None, on_tick=None) -> tuple[int, bytes]:
    """Drain both pipes concurrently and reap the process on every exit.

    For downloads, on_stdout consumes data incrementally. For uploads,
    stdout is discarded; stderr retains only the last 64 KiB in either case.
    Callbacks must be synchronous and return promptly.
    """
    deadline = time.monotonic() + timeout
    stderr = bytearray()
    selector = None

    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError(f"Image transfer exceeded {timeout:g} seconds; staged bytes retained")
        return seconds

    try:
        selector = selectors.DefaultSelector()
        for pipe, stream in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            selector.register(pipe, selectors.EVENT_READ, stream)
            os.set_blocking(pipe.fileno(), False)
        while selector.get_map():
            for key, _ in selector.select(min(0.25, remaining())):
                try:
                    chunk = os.read(key.fd, READ_SIZE)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                elif key.data == "stdout":
                    if on_stdout is not None:
                        on_stdout(chunk)
                else:
                    stderr.extend(chunk)
                    if len(stderr) > STDERR_LIMIT:
                        del stderr[:-STDERR_LIMIT]
            if on_tick is not None:
                on_tick()
        # EOF on the two pipes does not imply the child has exited.
        try:
            status = process.wait(timeout=remaining())
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(f"Image transfer exceeded {timeout:g} seconds; staged bytes retained") from error
        return status, bytes(stderr)
    finally:
        if selector is not None:
            selector.close()
        try:
            if process.poll() is None:
                process.kill()
            process.wait()
        finally:
            process.stdout.close()
            process.stderr.close()
