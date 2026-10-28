"""Privacy-conscious, bounded summaries of JSON event streams.

Object keys are reported as JSON Pointer paths. Arrays count as values; their
contents are validated against budgets but are not individually summarized.
Reports never contain field values except for an explicitly selected timestamp
field, whose earliest and latest timestamps are returned in UTC.
"""

from signaltrail.profile.analyzer import ProfileError, profile_events
from signaltrail.profile.limits import ProfileLimits

__all__ = ["ProfileError", "ProfileLimits", "profile_events"]
