#!/usr/bin/env python3
"""Validate explicit normalized-view ownership and monotonic lifetimes.

This parses events only. It cannot prove complete scan coverage, RSS budgets,
root/member residency, or arbitrary normalization equivalence by itself.
"""
import argparse
import json
from pathlib import Path
import re

EVENT = re.compile(r"RAM_VIRTUAL_EVENT event=(\S+) monotonic_ns=(\d+) "
                   r"view=(\S+) source_map=(\S+) owner_object_id=(\d+) "
                   r"owner_recursion_level=(\d+) source_bytes=(\d+) "
                   r"output_bytes=(\d+) index_bytes=(\d+)$")
ORDER = ("created", "indexed", "scan-begin", "scan-end", "released")


def validate(log, expected_source_bytes=None):
    active = {}
    complete = []
    last_stamp = 0
    for line in log.splitlines():
        if "RAM_VIRTUAL_EVENT" not in line:
            continue
        match = EVENT.search(line)
        if match is None:
            raise ValueError("malformed virtual lifetime event")
        event, stamp, view, source, owner, depth, source_bytes, output, index = match.groups()
        stamp, owner, depth, source_bytes, output, index = map(int, (stamp, owner, depth, source_bytes, output, index))
        if stamp < last_stamp:
            raise ValueError("nonmonotonic combined representation timeline")
        last_stamp = stamp
        identity = (source, owner, depth, source_bytes)
        if event == "created":
            if view in active or owner == (1 << 64) - 1:
                raise ValueError("duplicate view or unknown raw owner")
            if expected_source_bytes is not None and source_bytes != expected_source_bytes:
                raise ValueError("wrong source object size")
            active[view] = {"identity": identity, "events": [], "view": view}
        if view not in active:
            raise ValueError("event without active view")
        record = active[view]
        events = record["events"]
        if event != ORDER[len(events)] or record["identity"] != identity:
            raise ValueError("event order/owner mismatch or retained view")
        if stamp <= 0 or (events and stamp < events[-1]["monotonic_ns"]):
            raise ValueError("nonmonotonic representation lifetime")
        if len(events) >= 2 and (output, index) != (events[1]["output_bytes"], events[1]["index_bytes"]):
            raise ValueError("indexed representation changed during scanning")
        events.append({"event": event, "monotonic_ns": stamp, "output_bytes": output, "index_bytes": index})
        if event == "released":
            complete.append({"view": view, "source_map": source, "owner_object_id": owner,
                             "owner_recursion_level": depth, "source_bytes": source_bytes,
                             "output_bytes": output, "index_bytes": index,
                             "created_ns": events[0]["monotonic_ns"], "released_ns": stamp,
                             "lifetime_ns": stamp - events[0]["monotonic_ns"], "events": events})
            del active[view]
    if active or not complete:
        raise ValueError("missing view release or no explicit lifetime")
    return complete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--source-bytes", type=int)
    args = parser.parse_args()
    print(json.dumps(validate(args.log.read_text(), args.source_bytes), sort_keys=True))


if __name__ == "__main__":
    main()
