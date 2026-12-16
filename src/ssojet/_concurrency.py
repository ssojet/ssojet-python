"""Lock and sleep primitives, paired so generated sync code can swap them in.

``scripts/unasync.py`` rewrites ``AsyncLock`` to ``Lock`` and ``asleep`` to
``sleep`` when it generates ``ssojet._sync`` from ``ssojet._async``.
"""

from __future__ import annotations

import threading
import time

import anyio

AsyncLock = anyio.Lock
Lock = threading.Lock


async def asleep(seconds: float) -> None:
    await anyio.sleep(seconds)


def sleep(seconds: float) -> None:
    time.sleep(seconds)
