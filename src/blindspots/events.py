"""Read and normalise Windows event records of OTRF Security-Datasets.

Each archive holds JSON lines produced by NXLog/Logstash: one Windows event per
line with its EventData fields at the top level (Sysmon ``Image``, Security
``TargetUserName``…). Normalisation keeps the event's own fields as strings,
makes ``Channel`` canonical (the datasets spell ``Security`` in two cases),
keeps ``EventID`` as an integer and drops transport metadata added by the
collection pipeline. ``Computer`` is added from ``Hostname``, the name Sigma
rules use for the event's host.
"""

from __future__ import annotations

import json
import tarfile
import zipfile
from collections.abc import Iterator
from pathlib import Path

TRANSPORT = {"@timestamp", "@version", "tags", "port", "host", "EventReceivedTime", "SourceModuleName",
             "SourceModuleType", "EventTypeOrignal", "Keywords", "SeverityValue", "Severity", "RecordNumber",
             "ExecutionProcessID", "ThreadID", "OpcodeValue", "Opcode", "EventTime", "SourceName",
             "ProviderGuid", "Version", "Task", "Category", "EventType_", "ActivityID", "RelatedActivityID"}

_CANON = {}


def canonical_channel(ch) -> str | None:
    if not ch:
        return None
    key = str(ch).lower()
    return _CANON.setdefault(key, str(ch) if key != "security" else "Security")


def _lines(fh) -> Iterator[dict]:
    for line in fh:
        line = line.strip()
        if line:
            try:
                yield json.loads(line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                pass


def iter_records(path: str | Path) -> Iterator[dict]:
    """Raw JSON records of one dataset archive (.zip or .tar.gz)."""
    path = str(path)
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for m in sorted(z.namelist()):
                if m.endswith(".json"):
                    with z.open(m) as fh:
                        yield from _lines(fh)
    else:
        with tarfile.open(path, "r:gz") as t:
            for m in sorted(t.getmembers(), key=lambda m: m.name):
                if m.isfile() and m.name.endswith(".json"):
                    yield from _lines(t.extractfile(m))


def _winlogbeat(rec: dict) -> dict:
    """Flatten a Winlogbeat 6 record (``event_data``, ``log_name``, ``computer_name``) to the NXLog shape."""
    out = {}
    for sub in ("event_data", "user_data"):
        if isinstance(rec.get(sub), dict):
            out.update(rec[sub])
    user = rec.get("user") if isinstance(rec.get("user"), dict) else {}
    for src, dst in (("name", "AccountName"), ("domain", "Domain"), ("identifier", "UserID")):
        if user.get(src) is not None:
            out.setdefault(dst, user[src])
    out.update({"Channel": rec.get("log_name"), "EventID": rec.get("event_id"),
                "Hostname": rec.get("computer_name"), "Message": rec.get("message")})
    return out


def normalise(rec: dict) -> dict:
    if "Channel" not in rec and "log_name" in rec:
        rec = _winlogbeat(rec)
    ev: dict = {}
    for k, v in rec.items():
        if k in TRANSPORT or v is None or isinstance(v, (dict, list)):
            continue
        ev[k] = v if isinstance(v, str) else str(v)
    ev["Channel"] = canonical_channel(rec.get("Channel"))
    try:
        ev["EventID"] = int(rec.get("EventID"))
    except (TypeError, ValueError):
        ev["EventID"] = None
    if "Hostname" in ev and "Computer" not in ev:
        ev["Computer"] = ev["Hostname"]
    return ev


def dataset_files(root: str | Path) -> list[Path]:
    """Windows host datasets (atomic) of a Security-Datasets checkout, in a stable order."""
    base = Path(root) / "datasets" / "atomic" / "windows"
    files = [p for p in base.rglob("*")
             if p.is_file() and p.name.endswith((".zip", ".tar.gz")) and p.parent.name in ("host", "other")]
    return sorted(files)


def load_dataset(path: str | Path) -> list[dict]:
    return [normalise(r) for r in iter_records(path)]
