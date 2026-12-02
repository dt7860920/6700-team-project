"""``python -m ono`` / ``ono`` - run the app with uvicorn using settings."""

from __future__ import annotations

import sys

import uvicorn
from pydantic import ValidationError

from ono.config import get_settings


def main() -> None:
    """CLI entry point: load settings and run the app under uvicorn."""
    try:
        settings = get_settings()
    except ValidationError as exc:
        # Settings validation (e.g. a profile missing a required env var) raises a
        # pydantic ValidationError with a 15+ line traceback that buries the one
        # useful line. Print just the message(s) and exit non-zero instead.
        for error in exc.errors():
            sys.stderr.write(f"ono: invalid configuration: {error['msg']}\n")
        sys.exit(1)
    reload = settings.environment == "local"
    uvicorn.run(
        "ono.api:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        reload=reload,
        # Only watch source, never the per-scan workspace clones (which would
        # otherwise trigger a reload storm mid-scan and restart the server).
        reload_dirs=["src"] if reload else None,
    )


if __name__ == "__main__":
    main()
