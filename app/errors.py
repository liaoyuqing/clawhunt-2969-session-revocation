from __future__ import annotations


class AuthError(Exception):
    """Domain auth failure carrying a stable machine-readable code."""

    def __init__(self, code: str, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
