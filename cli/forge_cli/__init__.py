# SPDX-License-Identifier: MIT-0
"""agent-forge CLI — submit, watch, and gate CI on autonomous development jobs.

The package is deliberately layered so each piece is testable without the one above it:
``config`` (SSM discovery) → ``client`` (SigV4-signed, typed HTTP) → ``main`` (presentation
and exit codes), with ``configure`` and ``dashboard`` as leaves hanging off ``main``.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
