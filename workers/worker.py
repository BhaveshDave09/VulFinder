"""Minimal worker service entrypoint for Phase 2 scaffolding."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import time

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format='{"level":"%(levelname)s","logger":"%(name)s","message":"%(message)s"}',
)
logger = logging.getLogger("vulfinder.worker")

_running = True


def _handle_stop(_signum: int, _frame: object) -> None:
    global _running
    logger.info("Worker received shutdown signal")
    _running = False


def main(argv: list[str] | None = None) -> int:
    """Run worker idle loop or perform container healthcheck."""
    parser = argparse.ArgumentParser(description="VulFinder background worker")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Verify worker entrypoint imports cleanly and exit 0.",
    )
    args = parser.parse_args(argv)

    if args.healthcheck:
        logger.debug("Worker healthcheck OK")
        return 0

    poll_interval = max(1, int(os.getenv("WORKER_POLL_INTERVAL_SECONDS", "5")))
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    logger.info("VulFinder worker scaffold started (queue consumers not wired in Phase 2)")
    while _running:
        time.sleep(poll_interval)
    logger.info("VulFinder worker stopped cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
