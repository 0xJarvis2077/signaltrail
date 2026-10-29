"""JSON command-line interface to an offline investigation."""

import argparse
import json
import sqlite3
import sys
from collections.abc import Generator, Sequence
from contextlib import closing
from itertools import islice
from pathlib import Path
from typing import Any, Protocol, TextIO

from signaltrail import __version__
from signaltrail.alerts.compare import compare_alerts
from signaltrail.alerts.config import parse_alert_config
from signaltrail.alerts.report import alert_preview, alert_report
from signaltrail.alerts.service import evaluate_alerts, replay_alerts
from signaltrail.bundle_compare.series import compare_series
from signaltrail.bundle_compare.service import (
    compare_bundles,
    verify_comparison,
    verify_series,
)
from signaltrail.configio import load_config
from signaltrail.correlation.compare import compare_correlation
from signaltrail.correlation.config import parse_correlation_config
from signaltrail.correlation.report import correlation_preview, correlation_report
from signaltrail.correlation.service import correlate, replay_correlation
from signaltrail.delivery.bundle import export_bundle
from signaltrail.delivery.verify import verify_bundle
from signaltrail.ingest import IngestError, ParseLimits, open_source, parse_source
from signaltrail.ingest.source_verify import verify_source
from signaltrail.normalize.compare import compare
from signaltrail.normalize.config import parse_config
from signaltrail.normalize.preview import preview
from signaltrail.normalize.service import normalize, replay_normalization
from signaltrail.profile import ProfileError, profile_events
from signaltrail.quality.compare import compare_quality
from signaltrail.quality.config import parse_quality_config
from signaltrail.quality.report import quality_preview, quality_report
from signaltrail.quality.service import replay_validation, validate
from signaltrail.storage import Artifact, Storage, StorageError


class _SupportsWrite(Protocol):
    def write(self, value: str, /) -> object: ...


class _StdoutPipeClosed(Exception):
    """A write or flush to the CLI's stdout hit a broken pipe."""


class _ArgumentParser(argparse.ArgumentParser):
    def _print_message(self, message: str, file: _SupportsWrite | None = None) -> None:
        # argparse normally suppresses OSError, including an unbuffered stdout
        # EPIPE. Let stdout failures propagate while keeping stderr behavior.
        if message and file is not None and file is sys.stdout:
            try:
                file.write(message)
            except BrokenPipeError as exc:
                raise _StdoutPipeClosed from exc
        else:
            super()._print_message(message, file)


def _json_for_stream(
    value: Any, stream: TextIO, *, sort_keys: bool = False, allow_nan: bool = True
) -> str:
    """Prepare complete JSON that the particular text stream can encode."""
    result = json.dumps(
        value, ensure_ascii=False, sort_keys=sort_keys, allow_nan=allow_nan
    )
    encoding = getattr(stream, "encoding", None)
    if encoding:
        try:
            result.encode(encoding)
        except (UnicodeEncodeError, LookupError):
            pass
        else:
            return result
    return json.dumps(
        value, ensure_ascii=True, sort_keys=sort_keys, allow_nan=allow_nan
    )


def _artifact_data(artifact: Artifact) -> dict[str, Any]:
    """Expose catalog fields without recursively copying the metadata tree."""
    return {
        "id": artifact.id,
        "kind": artifact.kind,
        "parent_id": artifact.parent_id,
        "metadata": artifact.metadata,
        "record_count": artifact.record_count,
        "byte_count": artifact.byte_count,
    }


def _check_workspace_file_path(path: str | Path, database: str | Path) -> None:
    """Reject ordinary aliases of the workspace and its SQLite sidecars."""
    database_path = Path(database)
    if str(database_path) == ":memory:":
        return
    file_path = Path(path).absolute()
    database_path = database_path.absolute()
    try:
        resolved_file = file_path.resolve()
        resolved_database = database_path.resolve()
        for base in (database_path, resolved_database):
            for suffix in ("", "-journal", "-wal", "-shm"):
                target = Path(f"{base}{suffix}")
                if file_path == target or resolved_file == target.resolve():
                    raise ValueError(
                        "file path must not be the workspace database or its SQLite sidecars"
                    )
                try:
                    if file_path.samefile(target):
                        raise ValueError(
                            "file path must not be the workspace database or its SQLite sidecars"
                        )
                except FileNotFoundError:
                    pass
    except RuntimeError as exc:
        raise ValueError(
            "cannot determine whether file path conflicts with workspace"
        ) from exc


def _read_records(
    store: Storage, artifact_id: str, kind: str | None = None
) -> Generator[tuple[int, dict[str, Any]], None, None]:
    """Close the backing cursor if a caller stops early or raises."""
    source = store.iterate(artifact_id, kind)
    try:
        yield from source
    finally:
        close = getattr(source, "close", None)
        if callable(close):
            close()


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="signaltrail",
        description="Investigate event logs in an offline workspace.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "--db", default="signaltrail.sqlite3", help="local artifact database"
    )
    commands = parser.add_subparsers(dest="command")
    ingest = commands.add_parser("ingest", help="import a bounded event source")
    ingest.add_argument("source")
    ingest.add_argument(
        "--format", choices=("jsonl", "csv", "logfmt", "syslog"), required=True
    )
    ingest.add_argument("--sha256", help="expected external source SHA-256 digest")
    source_verifier = commands.add_parser(
        "verify-source", help="compare a source file with a raw artifact's digest"
    )
    source_verifier.add_argument("artifact_id")
    source_verifier.add_argument("source")
    for name in ("inspect", "verify", "events", "profile"):
        command = commands.add_parser(name)
        command.add_argument("artifact_id")
        if name == "inspect":
            command.add_argument(
                "--verify",
                action="store_true",
                help="verify the artifact and its ancestors before showing metadata",
            )
        if name == "events":
            command.add_argument("--limit", type=int, default=1000)
            command.add_argument(
                "--after-line",
                type=int,
                default=0,
                help="return records after this source line (default: 0)",
            )
        if name == "profile":
            command.add_argument(
                "--timestamp-field", help="JSON Pointer of timestamp field"
            )
    listing = commands.add_parser("list")
    listing.add_argument("--limit", type=int, default=100)
    listing.add_argument("--offset", type=int, default=0)
    listing.add_argument("--kind", help="filter by artifact type before pagination")
    normalizer = commands.add_parser(
        "normalize", help="normalize an imported raw artifact"
    )
    normalizer.add_argument("artifact_id")
    normalizer.add_argument("--config", required=True)
    preview_parser = commands.add_parser(
        "normalize-preview", help="check a mapping without writing"
    )
    preview_parser.add_argument("artifact_id")
    preview_parser.add_argument("--config", required=True)
    preview_parser.add_argument("--sample-limit", type=int, default=20)
    compare_parser = commands.add_parser(
        "normalize-compare", help="compare two mappings"
    )
    compare_parser.add_argument("artifact_id")
    compare_parser.add_argument("--left", required=True)
    compare_parser.add_argument("--right", required=True)
    compare_parser.add_argument("--sample-limit", type=int, default=20)
    replay = commands.add_parser(
        "replay-normalization", help="recompute a normalized artifact"
    )
    replay.add_argument("artifact_id")
    validator = commands.add_parser(
        "validate", help="apply quality rules to normalized events"
    )
    validator.add_argument("artifact_id")
    validator.add_argument("--config", required=True)
    check = commands.add_parser(
        "quality-preview", help="preview quality rules without writing"
    )
    check.add_argument("artifact_id")
    check.add_argument("--config", required=True)
    check.add_argument("--sample-limit", type=int, default=20)
    report = commands.add_parser(
        "quality-report", help="verify and summarize quality decisions"
    )
    report.add_argument("artifact_id")
    report.add_argument("--sample-limit", type=int, default=20)
    quality_comparison = commands.add_parser(
        "quality-compare", help="compare two quality rule sets"
    )
    quality_comparison.add_argument("artifact_id")
    quality_comparison.add_argument("--left", required=True)
    quality_comparison.add_argument("--right", required=True)
    quality_comparison.add_argument("--sample-limit", type=int, default=20)
    replay_quality = commands.add_parser(
        "replay-validation", help="recompute quality decisions"
    )
    replay_quality.add_argument("artifact_id")
    correlate_parser = commands.add_parser(
        "correlate", help="group validated events by entity and time"
    )
    correlate_parser.add_argument("artifact_id")
    correlate_parser.add_argument("--config", required=True)
    correlate_preview = commands.add_parser(
        "correlation-preview", help="preview correlation without writing"
    )
    correlate_preview.add_argument("artifact_id")
    correlate_preview.add_argument("--config", required=True)
    correlate_preview.add_argument("--sample-limit", type=int, default=20)
    correlate_report = commands.add_parser(
        "correlation-report", help="verify and summarize correlation"
    )
    correlate_report.add_argument("artifact_id")
    correlate_report.add_argument("--sample-limit", type=int, default=20)
    correlation_comparison = commands.add_parser(
        "correlation-compare", help="compare time windows"
    )
    correlation_comparison.add_argument("artifact_id")
    correlation_comparison.add_argument("--left", required=True)
    correlation_comparison.add_argument("--right", required=True)
    correlation_comparison.add_argument("--sample-limit", type=int, default=20)
    correlate_replay = commands.add_parser(
        "replay-correlation", help="recompute correlated groups"
    )
    correlate_replay.add_argument("artifact_id")
    alerts_parser = commands.add_parser(
        "alert", help="evaluate alerts for correlated groups"
    )
    alerts_parser.add_argument("artifact_id")
    alerts_parser.add_argument("--config", required=True)
    alerts_preview = commands.add_parser(
        "alert-preview", help="preview alert rules without writing"
    )
    alerts_preview.add_argument("artifact_id")
    alerts_preview.add_argument("--config", required=True)
    alerts_preview.add_argument("--sample-limit", type=int, default=20)
    alerts_report = commands.add_parser(
        "alert-report", help="verify and summarize alerts"
    )
    alerts_report.add_argument("artifact_id")
    alerts_report.add_argument("--sample-limit", type=int, default=20)
    alert_comparison = commands.add_parser(
        "alert-compare", help="compare two alert policies"
    )
    alert_comparison.add_argument("artifact_id")
    alert_comparison.add_argument("--left", required=True)
    alert_comparison.add_argument("--right", required=True)
    alert_comparison.add_argument("--sample-limit", type=int, default=20)
    alerts_replay = commands.add_parser("replay-alerts", help="recompute alerts")
    alerts_replay.add_argument("artifact_id")
    exporter = commands.add_parser(
        "export-bundle", help="export a self-contained investigation"
    )
    exporter.add_argument("artifact_id")
    exporter.add_argument("destination")
    verifier = commands.add_parser(
        "verify-bundle", help="verify an independent investigation bundle"
    )
    verifier.add_argument("bundle")
    verifier.add_argument("--sha256", help="expected external SHA-256 digest")
    comparison = commands.add_parser(
        "compare-bundles", help="compare two verified investigation bundles"
    )
    comparison.add_argument("left")
    comparison.add_argument("right")
    comparison.add_argument("--left-sha256")
    comparison.add_argument("--right-sha256")
    replay_comparison = commands.add_parser(
        "verify-comparison", help="recompute an investigation comparison"
    )
    replay_comparison.add_argument("left")
    replay_comparison.add_argument("right")
    replay_comparison.add_argument("receipt")
    replay_comparison.add_argument("--left-sha256")
    replay_comparison.add_argument("--right-sha256")
    series = commands.add_parser(
        "compare-series", help="compare an ordered series of verified bundles"
    )
    series.add_argument("bundles", nargs="+")
    series.add_argument(
        "--sha256", action="append", help="one expected digest per input, in order"
    )
    series_replay = commands.add_parser(
        "verify-series", help="recompute an ordered series comparison"
    )
    series_replay.add_argument("receipt")
    series_replay.add_argument("bundles", nargs="+")
    series_replay.add_argument(
        "--sha256", action="append", help="one expected digest per input, in order"
    )
    return parser


def execute(args: argparse.Namespace) -> dict:
    if args.command == "verify-bundle":
        return verify_bundle(Path(args.bundle), args.sha256)
    if args.command == "compare-bundles":
        return compare_bundles(
            Path(args.left),
            Path(args.right),
            left_sha256=args.left_sha256,
            right_sha256=args.right_sha256,
        )
    if args.command == "compare-series":
        return compare_series([Path(path) for path in args.bundles], args.sha256)
    if args.command == "verify-series":
        return verify_series(
            [Path(path) for path in args.bundles],
            Path(args.receipt),
            expected_sha256=args.sha256,
        )
    if args.command == "verify-comparison":
        return verify_comparison(
            Path(args.left),
            Path(args.right),
            Path(args.receipt),
            left_sha256=args.left_sha256,
            right_sha256=args.right_sha256,
        )
    database = args.db
    if str(database).startswith("file:"):
        raise ValueError("SQLite URI workspace paths are not supported")
    if str(database) == ":memory:" and args.command != "ingest":
        raise ValueError("cannot reopen an in-memory workspace")
    # Path removes leading './', which can turn a literal filename into a
    # SQLite URI or the special ':memory:' database. Keep those paths literal.
    normalized_database = str(Path(database))
    if normalized_database.startswith("file:") or (
        normalized_database == ":memory:" and str(database) != ":memory:"
    ):
        database = Path(database).absolute()
    for name in ("source", "config", "left", "right", "destination"):
        path = getattr(args, name, None)
        if path is not None:
            _check_workspace_file_path(path, database)
    with Storage(database, create=args.command == "ingest") as store:
        if args.command == "verify-source":
            return verify_source(store, args.artifact_id, args.source)
        if args.command == "ingest":
            limits = ParseLimits()
            with open_source(
                args.source, limits, expected_sha256=args.sha256
            ) as snapshot:
                source_records = parse_source(snapshot, args.format, limits)
                metadata = {
                    "source_sha256": snapshot.sha256,
                    "source_size": snapshot.size,
                    "format": args.format,
                }
                identifier = store.store_raw(
                    ((record.line, record.value) for record in source_records), metadata
                )
                header = store.get(identifier, "raw")
                return {"artifact_id": identifier, "record_count": header.record_count}
        if args.command == "normalize":
            normalize_config = parse_config(load_config(args.config))
            identifier = normalize(store, args.artifact_id, normalize_config)
            return {"artifact_id": identifier}
        if args.command == "normalize-preview":
            return preview(
                store,
                args.artifact_id,
                parse_config(load_config(args.config)),
                args.sample_limit,
            )
        if args.command == "normalize-compare":
            return compare(
                store,
                args.artifact_id,
                parse_config(load_config(args.left)),
                parse_config(load_config(args.right)),
                args.sample_limit,
            )
        if args.command == "replay-normalization":
            return replay_normalization(store, args.artifact_id)
        if args.command == "validate":
            quality_config = parse_quality_config(load_config(args.config))
            return {"artifact_id": validate(store, args.artifact_id, quality_config)}
        if args.command == "quality-preview":
            quality_preview_config = parse_quality_config(load_config(args.config))
            return quality_preview(
                store, args.artifact_id, quality_preview_config, args.sample_limit
            )
        if args.command == "quality-report":
            return quality_report(store, args.artifact_id, args.sample_limit)
        if args.command == "quality-compare":
            return compare_quality(
                store,
                args.artifact_id,
                parse_quality_config(load_config(args.left)),
                parse_quality_config(load_config(args.right)),
                args.sample_limit,
            )
        if args.command == "replay-validation":
            return replay_validation(store, args.artifact_id)
        if args.command == "correlate":
            correlation_config = parse_correlation_config(load_config(args.config))
            return {
                "artifact_id": correlate(store, args.artifact_id, correlation_config)
            }
        if args.command == "correlation-preview":
            return correlation_preview(
                store,
                args.artifact_id,
                parse_correlation_config(load_config(args.config)),
                args.sample_limit,
            )
        if args.command == "correlation-report":
            return correlation_report(store, args.artifact_id, args.sample_limit)
        if args.command == "correlation-compare":
            return compare_correlation(
                store,
                args.artifact_id,
                parse_correlation_config(load_config(args.left)),
                parse_correlation_config(load_config(args.right)),
                args.sample_limit,
            )
        if args.command == "replay-correlation":
            return replay_correlation(store, args.artifact_id)
        if args.command == "alert":
            return {
                "artifact_id": evaluate_alerts(
                    store,
                    args.artifact_id,
                    parse_alert_config(load_config(args.config)),
                )
            }
        if args.command == "alert-preview":
            return alert_preview(
                store,
                args.artifact_id,
                parse_alert_config(load_config(args.config)),
                args.sample_limit,
            )
        if args.command == "alert-report":
            return alert_report(store, args.artifact_id, args.sample_limit)
        if args.command == "alert-compare":
            return compare_alerts(
                store,
                args.artifact_id,
                parse_alert_config(load_config(args.left)),
                parse_alert_config(load_config(args.right)),
                args.sample_limit,
            )
        if args.command == "replay-alerts":
            return replay_alerts(store, args.artifact_id)
        if args.command == "export-bundle":
            return export_bundle(store, args.artifact_id, Path(args.destination))
        if args.command == "list":
            return {
                "artifacts": [
                    _artifact_data(item)
                    for item in store.list_artifacts(
                        args.limit, args.offset, kind=args.kind
                    )
                ]
            }
        if args.command == "inspect":
            artifact = (
                store.verify(args.artifact_id)
                if args.verify
                else store.get(args.artifact_id)
            )
            return _artifact_data(artifact)
        if args.command == "verify":
            store.verify(args.artifact_id)
            return {"artifact_id": args.artifact_id, "valid": True}
        if args.command == "events":
            if args.limit < 1 or args.limit > 1000:
                raise ValueError("event limit must be between 1 and 1000")
            if args.after_line < 0 or args.after_line > 2**63 - 1:
                raise ValueError("after-line must be between 0 and 9223372036854775807")
            with store.read_snapshot():
                store.verify(args.artifact_id)
                with closing(_read_records(store, args.artifact_id)) as stream:
                    remaining = (item for item in stream if item[0] > args.after_line)
                    event_records = list(islice(remaining, args.limit + 1))
            return {
                "events": [
                    {"line": line, "value": value}
                    for line, value in event_records[: args.limit]
                ],
                "truncated": len(event_records) > args.limit,
            }
        if args.command == "profile":
            with store.read_snapshot():
                store.verify(args.artifact_id, "raw")
                with closing(_read_records(store, args.artifact_id, "raw")) as stream:
                    events = (value for _, value in stream)
                    return profile_events(events, timestamp_field=args.timestamp_field)
    raise ValueError("a command is required")


def _main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        result = execute(args)
        output = _json_for_stream(result, sys.stdout, sort_keys=True, allow_nan=False)
    except RecursionError:
        print(
            _json_for_stream(
                {"error": "result exceeds supported nesting depth"}, sys.stderr
            ),
            file=sys.stderr,
        )
        return 1
    except (
        IngestError,
        StorageError,
        ProfileError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:
        print(_json_for_stream({"error": str(exc)}, sys.stderr), file=sys.stderr)
        return 1
    try:
        print(output)
    except BrokenPipeError as exc:
        raise _StdoutPipeClosed from exc
    if (
        args.command
        in (
            "replay-normalization",
            "replay-validation",
            "replay-correlation",
            "replay-alerts",
        )
        and result["matched"] is False
    ):
        return 1
    return 0


def _flush_stdout() -> None:
    try:
        sys.stdout.flush()
    except BrokenPipeError as exc:
        raise _StdoutPipeClosed from exc


def _run_and_flush(argv: Sequence[str] | None) -> int:
    try:
        result = _main(argv)
    except SystemExit:
        # argparse help/version exit during parsing, before _main returns.
        _flush_stdout()
        raise
    _flush_stdout()
    return result


def main(argv: Sequence[str] | None = None) -> int:
    """Run in process without closing or replacing the caller's stdout."""
    try:
        return _run_and_flush(argv)
    except _StdoutPipeClosed:
        return 1


def entrypoint() -> int:
    """Run as a process, closing broken stdout to prevent a second flush."""
    try:
        return _run_and_flush(None)
    except _StdoutPipeClosed:
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        return 1
