"""Deterministic time-window correlation of validated event artifacts."""

from signaltrail.correlation.config import (
    CorrelationConfig,
    CorrelationConfigError,
    parse_correlation_config,
)
from signaltrail.correlation.engine import CorrelationError
from signaltrail.correlation.service import (
    CorrelationServiceError,
    correlate,
    replay_correlation,
)

__all__ = [
    "CorrelationConfig",
    "CorrelationConfigError",
    "CorrelationError",
    "CorrelationServiceError",
    "correlate",
    "parse_correlation_config",
    "replay_correlation",
]
