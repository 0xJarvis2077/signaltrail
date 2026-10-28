"""Errors at the untrusted source boundary."""


class IngestError(ValueError):
    """Input cannot be safely snapshotted or read."""


class InputFormatError(IngestError):
    """The source does not conform to the requested format."""


class InputLimitError(IngestError):
    """The source exceeds a configured resource budget."""
