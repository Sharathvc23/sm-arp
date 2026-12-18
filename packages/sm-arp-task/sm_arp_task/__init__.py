"""Task acceptance on top of Agency Receipt Protocol receipts.

Agreements, deliveries, decisions and disputes (``task-acceptance/0.1``), evaluator
attestations and the experimental checkpointed task status (``task-status/0.1``),
with its producer, monitor and feed. Receipts, identities and logs come from
``sm-arp``, which this package depends on; ``sm-arp`` does not depend on it.
"""

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _dist_version

from .task_acceptance import (
    ExchangeResult,
    artifact,
    create_agreement,
    criteria_digest,
    digest,
    export_bundle,
    issue_decision,
    issue_dispute,
    record_delivery,
    verify_exchange,
)
from .task_status_feed import (
    SqliteTaskMonitorFeed,
    SqliteTaskStatusFeed,
    StatusFeedClient,
    status_feed_server,
)
from .task_status_monitor import TaskStatusMonitor, verify_status_conflict
from .task_status_publication import publish_status_evidence, verify_status_publication
from .task_status_registration import verify_registration, verify_registration_challenge
from .task_status_store import SqliteTaskStatusLog
from .task_store import TaskLog

# Derived from installed distribution metadata, never hand-maintained.
try:  # pragma: no cover - trivial branch
    __version__ = _dist_version("sm-arp-task")
except _PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"

__all__ = [
    "ExchangeResult",
    "SqliteTaskMonitorFeed",
    "SqliteTaskStatusFeed",
    "SqliteTaskStatusLog",
    "StatusFeedClient",
    "TaskLog",
    "TaskStatusMonitor",
    "__version__",
    "artifact",
    "create_agreement",
    "criteria_digest",
    "digest",
    "export_bundle",
    "issue_decision",
    "issue_dispute",
    "publish_status_evidence",
    "record_delivery",
    "status_feed_server",
    "verify_exchange",
    "verify_registration",
    "verify_registration_challenge",
    "verify_status_conflict",
    "verify_status_publication",
]
