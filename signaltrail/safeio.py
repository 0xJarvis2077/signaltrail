"""Safely open caller-supplied input paths as regular files."""

import os
import stat
from pathlib import Path
from typing import BinaryIO


class SafeInputError(ValueError):
    """A path cannot be opened with the required safety guarantees."""


def open_regular_input(path: Path, label: str) -> BinaryIO:
    """Open without following a final symlink or blocking on a FIFO.

    Fail before opening if either required OS flag is unavailable. A separate
    pre-open path check would leave a race and is not an equivalent fallback.
    The caller owns the returned binary stream.
    """
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not nonblock:
        raise SafeInputError(
            f"{label} requires O_NOFOLLOW and O_NONBLOCK for safe file access"
        )
    descriptor = os.open(path, os.O_RDONLY | nofollow | nonblock)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise SafeInputError(f"{label} must be a regular file")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
