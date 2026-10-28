"""Publish and independently replay normalized event artifacts."""

import tempfile
from collections.abc import Generator, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

from signaltrail.normalize.config import NormalizeConfig, parse_config
from signaltrail.normalize.event import normalize_event
from signaltrail.storage import Storage

NORMALIZER_VERSION = 1


class NormalizeError(ValueError):
    """Normalization cannot proceed without publishing partial results."""


def _read_records(
    store: Storage, raw_id: str
) -> Generator[tuple[int, dict[str, Any]], None, None]:
    """Close a closable backing iterator when a consumer stops or fails."""
    iterator = store.iterate(raw_id, "raw")
    try:
        yield from iterator
    finally:
        close = getattr(iterator, "close", None)
        if callable(close):
            close()


def normalize(store: Storage, raw_id: str, config: NormalizeConfig) -> str:
    """Normalize every raw event and atomically publish an immutable artifact.

    The input kind check and all record reads happen inside the write
    transaction owned by ``Storage.store``. A failure in any record rolls back
    the complete publication. Quarantine mode retains every event with issues;
    it does not decide which events the next stage will accept.
    """
    if not isinstance(config, NormalizeConfig):
        raise NormalizeError("config must be a NormalizeConfig")
    # Canonicalize/copy caller-owned mappings so the stored recipe is exactly
    # the one used by this run, and validate direct dataclass construction.
    frozen_config = parse_config(config.as_dict())
    metadata = {
        "normalizer_version": NORMALIZER_VERSION,
        "config": frozen_config.as_dict(),
    }

    def records() -> Iterator[tuple[int, dict[str, Any]]]:
        # This generator is first advanced only after Storage.store has opened
        # its write transaction and checked the parent artifact's integrity.
        store.verify(raw_id, "raw")
        with closing(_read_records(store, raw_id)) as source:
            for line, raw in source:
                event = normalize_event(raw, line, frozen_config)
                if event["issues"] and frozen_config.on_error == "fail":
                    # Codes and field names describe the problem without
                    # placing source event values into logs or exceptions.
                    issues = ", ".join(
                        f"{issue['field']}:{issue['code']}" for issue in event["issues"]
                    )
                    raise NormalizeError(
                        f"line {line}: normalization failed ({issues})"
                    )
                yield line, event

    return store.store("normalized", raw_id, metadata, records())


def replay_normalization(store: Storage, normalized_id: str) -> dict[str, Any]:
    """Recompute from the verified parent in a disposable catalog.

    Neither the original catalog nor its list of artifacts is modified. The
    temporary directory is cleaned on success and on any failure.
    """
    with store.read_snapshot():
        artifact = store.verify(normalized_id, "normalized")
        version = artifact.metadata.get("normalizer_version")
        if type(version) is not int or version != NORMALIZER_VERSION:
            raise NormalizeError("unsupported normalizer version")
        if artifact.parent_id is None:
            raise NormalizeError("normalized artifact is missing its raw parent")
        recipe = artifact.metadata.get("config")
        if not isinstance(recipe, dict):
            raise NormalizeError("normalized artifact is missing its configuration")
        config = parse_config(recipe)
        raw = store.verify(artifact.parent_id, "raw")
        with (
            tempfile.TemporaryDirectory(prefix="signaltrail-replay-") as directory,
            Storage(Path(directory) / "replay.sqlite", limits=store.limits) as scratch,
        ):
            with closing(_read_records(store, raw.id)) as source:
                copied_id = scratch.store_raw(source, raw.metadata)
            if copied_id != raw.id:
                raise NormalizeError("raw artifact changed during replay")
            replayed_id = normalize(scratch, copied_id, config)
    return {
        "normalized_id": normalized_id,
        "raw_id": raw.id,
        "replayed_id": replayed_id,
        "matched": replayed_id == normalized_id,
    }
