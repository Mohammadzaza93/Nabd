# -*- coding: utf-8 -*-
"""كتابة وقراءة القياسات الزمنية عبر طبقة db.py فقط."""

from __future__ import annotations

from typing import Iterable, List, Tuple

from ..models.sample import ProbeSample

INSERT_SQL = (
    "INSERT INTO samples "
    "(ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total) "
    "VALUES (?,?,?,?,?,?,?,?,?)"
)

class SampleStore:
    """يجمّع الصفوف ويكتبها في استعلام واحد Bulk Insert."""

    def __init__(self, database) -> None:
        self.db = database

    def append(self, samples: Iterable[ProbeSample]) -> int:
        rows = [sample.as_row() for sample in samples]
        if not rows:
            return 0
        return self.db.executemany(INSERT_SQL, rows)

    def append_rows(self, rows: Iterable[Tuple[object, ...]]) -> int:
        materialized = [tuple(row) for row in rows]
        if not materialized:
            return 0
        return self.db.executemany(INSERT_SQL, materialized)

    def latest(self, name: str, limit: int = 1) -> List[Tuple[object, ...]]:
        return self.db.query(
            "SELECT ts, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total "
            "FROM samples WHERE name = ? ORDER BY ts DESC LIMIT ?",
            (name, max(1, int(limit))),
        )
