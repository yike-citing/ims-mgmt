"""Nested process and thread exclusion for a single modem's AT transactions."""
from contextlib import contextmanager
import os
import stat
import threading
import time

_local = threading.local()


@contextmanager
def at_transaction(timeout=8):
    import fcntl
    if getattr(_local, 'held', False):
        yield
        return
    path = os.environ['CAT1_AT_LOCK']
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError('invalid_at_lock')
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError('at_lock_busy') from None
                time.sleep(.03)
        _local.held = True
        try:
            yield
        finally:
            _local.held = False
    finally:
        os.close(fd)
