"""Call-time module lookup shared by the lower analyzer helper layers."""

from importlib import import_module


def _late_module(name):
    """Return a sibling analyzer module at call time, as ``from . import name`` would.

    Lower helpers that take an analyzer module as an explicit context object use
    this instead of a static import, so the module stays above them.
    """
    return import_module(f"factoryline.{name}")
