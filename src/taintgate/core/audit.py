"""Tamper-evident hash-chained JSONL audit log for TaintGate."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from taintgate.core.canonical import canonical_dumps, sha256_canonical
from taintgate.core.types import AuditRecord

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditChainVerificationResult:
    """Result of verifying a hash-chained JSONL audit log."""

    valid: bool
    total_entries: int
    broken_at_seq: int | None = None
    reason: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "total_entries": self.total_entries,
            "broken_at_seq": self.broken_at_seq,
            "reason": self.reason,
        }


class JsonlAuditLog:
    """Durable append-only hash-chained JSONL audit store."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._log_path = Path(log_path) if log_path is not None else None
        self._records: list[AuditRecord] = []
        self._next_seq = 1
        self._last_entry_hash = GENESIS_HASH
        if self._log_path is not None and self._log_path.exists():
            self._reload_from_disk()

    @property
    def log_path(self) -> Path | None:
        return self._log_path

    def _reload_from_disk(self) -> None:
        assert self._log_path is not None
        text = self._log_path.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if "seq" in obj and "entry_hash" in obj:
                self._next_seq = int(obj["seq"]) + 1
                self._last_entry_hash = str(obj["entry_hash"])
            rec = obj.get("record")
            if isinstance(rec, dict):
                self._records.append(
                    AuditRecord(
                        event_id=str(rec["event_id"]),
                        event_type=rec["event_type"],
                        timestamp=float(rec["timestamp"]),
                        session_id=str(rec["session_id"]),
                        payload=dict(rec.get("payload", {})),
                    )
                )

    def append(self, record: AuditRecord) -> AuditRecord:
        self._records.append(record)
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            seq = self._next_seq
            prev_h = self._last_entry_hash
            record_dict = record.to_canonical_dict()
            entry_h = sha256_canonical({"seq": seq, "prev_entry_hash": prev_h, "record": record_dict})
            line_obj = {
                "seq": seq,
                "prev_entry_hash": prev_h,
                "entry_hash": entry_h,
                "record": record_dict,
            }
            with self._log_path.open("a", encoding="utf-8") as f:
                f.write(canonical_dumps(line_obj) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._next_seq = seq + 1
            self._last_entry_hash = entry_h
        return record

    def records(self) -> tuple[AuditRecord, ...]:
        return tuple(self._records)

    def verify_chain(self) -> AuditChainVerificationResult:
        if self._log_path is None:
            return AuditChainVerificationResult(valid=True, total_entries=len(self._records))
        return self.verify_file(self._log_path)

    @staticmethod
    def verify_file(log_path: str | Path) -> AuditChainVerificationResult:
        path = Path(log_path)
        if not path.exists():
            return AuditChainVerificationResult(valid=True, total_entries=0)

        prev_hash = GENESIS_HASH
        expected_seq = 1
        total = 0

        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            total += 1
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return AuditChainVerificationResult(
                    valid=False,
                    total_entries=total,
                    broken_at_seq=expected_seq,
                    reason=f"Invalid JSON at seq {expected_seq}: {exc}",
                )

            seq = obj.get("seq")
            entry_prev = obj.get("prev_entry_hash")
            entry_hash = obj.get("entry_hash")
            record = obj.get("record")
            if seq != expected_seq:
                return AuditChainVerificationResult(
                    valid=False,
                    total_entries=total,
                    broken_at_seq=expected_seq,
                    reason=f"Sequence mismatch: expected {expected_seq}, got {seq!r}",
                )
            if entry_prev != prev_hash:
                return AuditChainVerificationResult(
                    valid=False,
                    total_entries=total,
                    broken_at_seq=expected_seq,
                    reason=f"prev_entry_hash mismatch at seq {expected_seq}",
                )
            computed = sha256_canonical({"seq": seq, "prev_entry_hash": entry_prev, "record": record})
            if computed != entry_hash:
                return AuditChainVerificationResult(
                    valid=False,
                    total_entries=total,
                    broken_at_seq=expected_seq,
                    reason=f"entry_hash mismatch at seq {expected_seq}",
                )
            prev_hash = str(entry_hash)
            expected_seq += 1

        return AuditChainVerificationResult(valid=True, total_entries=total)
