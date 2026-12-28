"""Coordinate concurrent artwork requests and publish complete cache files."""
import os
import tempfile
import threading
from concurrent.futures import Future
from contextlib import contextmanager


_pending = {}
_lock = threading.Lock()


def coalesce(key, produce):
    """Share one in-flight result or failure, without serializing unrelated keys."""
    with _lock:
        pending = _pending.get(key)
        if pending is None:
            current = _pending[key] = Future()
    if pending is not None:
        return pending.result()
    try:
        result = produce()
    except BaseException as exc:
        current.set_exception(exc)
        raise
    else:
        current.set_result(result)
        return result
    finally:
        with _lock:
            del _pending[key]


@contextmanager
def atomic_path(destination):
    """Keep staging files outside title-ID lookups and on the target filesystem."""
    directory = os.path.dirname(destination)
    os.makedirs(directory, exist_ok=True)
    suffix = os.path.splitext(destination)[1]
    with tempfile.NamedTemporaryFile(dir=directory, prefix='.media-', suffix=suffix, delete=False) as tmp:
        path = tmp.name
    try:
        yield path
        os.replace(path, destination)
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
