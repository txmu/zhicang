"""Ziokt federation, independently delivered native providers."""
__version__ = "9.0.8"
__release_name__ = "Fluorine"

# Install offline network guards before importing providers or application bridges.
from . import runtime_policy as runtime_policy
