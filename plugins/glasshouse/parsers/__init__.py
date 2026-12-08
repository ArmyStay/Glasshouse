"""Framework-neutral parsers for browser automation protocols.

Nothing in this package imports Volatility.  Every module here works on plain
``bytes`` and ``dict`` objects, which keeps the interesting logic testable
without a memory image.
"""
