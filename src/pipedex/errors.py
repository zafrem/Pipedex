from __future__ import annotations


class PipedexError(Exception):
    """Base class for all expected, user-facing errors."""


class ConfigError(PipedexError):
    pass


class Forbidden(PipedexError):
    pass


class ConflictError(PipedexError):
    def __init__(self, message, fields=None):
        super().__init__(message)
        self.fields = fields or []


class ValidationError(PipedexError):
    pass


class NotFound(PipedexError):
    pass


class AuditError(PipedexError):
    pass


class ReadOnlyViolation(PipedexError):
    """A connector tried to send something that is not an allowlisted read."""


class AuthError(PipedexError):
    pass


class LockError(PipedexError):
    pass
