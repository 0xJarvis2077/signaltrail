"""Errors at the artifact storage boundary."""


class StorageError(Exception):
    """Base class for storage errors."""


class InvalidArtifact(StorageError, ValueError):
    """The caller supplied an invalid artifact."""


class ArtifactNotFound(StorageError):
    """The requested artifact is absent."""


class ArtifactCorrupt(StorageError):
    """Stored content no longer matches its identity."""
