# workers/

Background worker service entrypoint for asynchronous scan dispatch, verification runs, and notification jobs.

Queue broker integration (Redis/Celery/ARQ) is deferred to a subsequent phase.
