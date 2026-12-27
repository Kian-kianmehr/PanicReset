"""Explicit authentication and emergency-state values."""

from enum import StrEnum


class EmergencyState(StrEnum):
    READY = "ready"
    ACTIVE = "emergency"


class AuthResult(StrEnum):
    AUTHENTICATED = "authenticated"
    EMERGENCY = "emergency"
    REJECTED = "rejected"
    LOCKED = "locked"
    UNAVAILABLE = "unavailable"
