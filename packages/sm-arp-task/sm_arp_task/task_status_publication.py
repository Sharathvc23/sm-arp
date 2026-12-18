"""Private, crash-recoverable export of monitor attestations."""

from __future__ import annotations

import os
import stat
import uuid
from pathlib import Path
from typing import Any

from .task_status import _MONITOR_DOMAIN, MONITOR_FORMAT, _bundle, _canonical, _hash, _verify_signed
from .task_status_monitor import TaskStatusMonitor, _checked_checkpoint, verify_status_conflict

PUBLICATION_FORMAT = "arp.task-status-publication/0.1"


def verify_status_publication(
    value: Any, *, trusted_log_did: str, trusted_monitor_did: str
) -> bool:
    """Verify both signatures and the checkpoint binding in an export."""
    try:
        item = _bundle(value)
        if set(item) != {"format", "checkpoint", "attestation"}:
            return False
        if item["format"] != PUBLICATION_FORMAT:
            return False
        checkpoint = _checked_checkpoint(item["checkpoint"], trusted_log_did)
        attestation = _bundle(item["attestation"])
        return (
            set(attestation) == {"format", "checkpoint_digest", "monitor_did", "signature"}
            and attestation["format"] == MONITOR_FORMAT
            and attestation["monitor_did"] == trusted_monitor_did
            and attestation["checkpoint_digest"] == _hash(_canonical(checkpoint))
            and _verify_signed(attestation, trusted_monitor_did, _MONITOR_DOMAIN)
        )
    except (KeyError, TypeError, ValueError):
        return False


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) & 0o077
    ):
        raise ValueError("publication_directory_permissions")


def _existing_matches(path: Path, content: bytes) -> bool:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) & 0o077
        or metadata.st_size != len(content)
        or path.read_bytes() != content
    ):
        raise ValueError("publication_conflict")
    return True


def _write_once(directory: Path, name: str, content: bytes) -> bool:
    destination = directory / name
    if _existing_matches(destination, content):
        return False
    temporary = directory / ("." + name + "." + uuid.uuid4().hex + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, destination)
        except FileExistsError:
            if not _existing_matches(destination, content):
                raise ValueError("publication_conflict") from None
            return False
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return True
    finally:
        temporary.unlink(missing_ok=True)


def publish_status_evidence(monitor: TaskStatusMonitor, directory: str | Path) -> dict[str, int]:
    """Reconcile signed attestations and fork evidence after any restart."""
    if not hasattr(os, "getuid") or not hasattr(os, "O_DIRECTORY"):
        # The export relies on POSIX ownership, modes and directory sync.
        raise ValueError("publication_requires_posix")
    monitor.audit_storage()
    target = Path(directory).expanduser().absolute()
    _private_directory(target)
    created = 0
    publications = monitor.publications()
    for item in publications:
        if not verify_status_publication(
            item, trusted_log_did=monitor.trusted_log_did, trusted_monitor_did=monitor.signer.did
        ):
            raise ValueError("invalid_stored_publication")
        digest = item["attestation"]["checkpoint_digest"]
        name = digest.removeprefix("sha256:") + ".json"
        created += _write_once(target, name, _canonical(item))
    conflicts = monitor.conflicts()
    conflicts_created = 0
    if conflicts:
        conflict_dir = target / "conflicts"
        _private_directory(conflict_dir)
        for item in conflicts:
            if not verify_status_conflict(item, trusted_log_did=monitor.trusted_log_did):
                raise ValueError("invalid_stored_conflict")
            encoded = _canonical(item)
            conflicts_created += _write_once(
                conflict_dir, _hash(encoded).removeprefix("sha256:") + ".json", encoded
            )
    return {
        "created": created,
        "total": len(publications),
        "conflicts_created": conflicts_created,
        "conflicts_total": len(conflicts),
    }
