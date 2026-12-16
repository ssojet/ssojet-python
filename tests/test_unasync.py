"""The sync modules must be exactly what scripts/unasync.py generates."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_generated_sync_code_is_up_to_date() -> None:
    spec = importlib.util.spec_from_file_location("unasync", ROOT / "scripts" / "unasync.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def test_transform_rules() -> None:
    spec = importlib.util.spec_from_file_location("unasync", ROOT / "scripts" / "unasync.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = module.transform(
        "async def f(c: httpx.AsyncClient) -> AsyncIterator[int]:\n"
        "    async with AsyncLock():\n"
        "        await asleep(1)\n"
        "    async for x in y:\n"
        "        await c.aclose()\n"
    )
    assert "def f(c: httpx.Client) -> Iterator[int]:" in out
    assert "with Lock():" in out
    assert "sleep(1)" in out and "asleep" not in out
    assert "for x in y:" in out
    assert "c.close()" in out
    assert "await" not in out.split("\n", 2)[2]
