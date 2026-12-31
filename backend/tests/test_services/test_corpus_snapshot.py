"""Nightly corpus snapshots (#94 / S5.1): write, overwrite, read back."""

from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy import func, select

from app.models.corpus_snapshot import CorpusSnapshot
from app.models.detection import Detection
from app.services.corpus_snapshot import read_corpus_snapshot, write_corpus_snapshot


def _rule(i: int, source: str = "sigma") -> Detection:
    return Detection(
        id=f"{source}-{i}", source=source, source_file=f"{i}.yml", source_repo_url="https://x",
        title=f"Rule {i} with unicode → and detail", detection_logic="selection: x",
        language="sigma", raw_content="title: x\ndetection: y", severity="high", status="stable",
        mitre_techniques=["T1059.001"], quality_score=70,
    )


@pytest.mark.asyncio
async def test_snapshot_round_trips_every_rule(db_session):
    db_session.add_all([_rule(1), _rule(2), _rule(3, source="elastic")])
    await db_session.commit()

    day = date(2026, 8, 31)
    counts = await write_corpus_snapshot(db_session, snapshot_date=day)
    assert counts == {"elastic": 1, "sigma": 2}

    back = await read_corpus_snapshot(db_session, day, "sigma")
    assert len(back) == 2
    ids = {r["id"] for r in back}
    assert ids == {"sigma-1", "sigma-2"}
    one = next(r for r in back if r["id"] == "sigma-1")
    assert one["title"].startswith("Rule 1 with unicode")
    assert one["mitre_techniques"] == ["T1059.001"]
    assert one["raw_content"] == "title: x\ndetection: y"
    assert "sync_run_id" not in one  # bookkeeping excluded


@pytest.mark.asyncio
async def test_same_day_rerun_overwrites_not_duplicates(db_session):
    db_session.add(_rule(1))
    await db_session.commit()
    day = date(2026, 8, 31)
    await write_corpus_snapshot(db_session, snapshot_date=day)

    db_session.add(_rule(2))
    await db_session.commit()
    await write_corpus_snapshot(db_session, snapshot_date=day)

    n = (
        await db_session.execute(
            select(func.count()).select_from(CorpusSnapshot).where(
                CorpusSnapshot.snapshot_date == day, CorpusSnapshot.source == "sigma",
            )
        )
    ).scalar()
    assert n == 1
    assert len(await read_corpus_snapshot(db_session, day, "sigma")) == 2


@pytest.mark.asyncio
async def test_missing_snapshot_reads_empty(db_session):
    assert await read_corpus_snapshot(db_session, date(2020, 1, 1), "sigma") == []


@pytest.mark.asyncio
async def test_snapshot_skipped_when_database_over_volume_cap(db_session, monkeypatch):
    """Postgres cannot see free disk; the snapshot is the one optional
    consumer of the volume, so it stops at 70% of POSTGRES_VOLUME_MB
    (2026-09-02 disk-full PANIC). SQLite dev never trips it."""
    from app.services import corpus_snapshot as cs

    db_session.add(_rule(1))
    await db_session.commit()

    calls: list[bool] = []

    async def over_cap(_db):
        calls.append(True)
        return True

    monkeypatch.setattr(cs, "_database_over_snapshot_cap", over_cap)
    assert await write_corpus_snapshot(db_session, date(2026, 9, 2)) == {}
    assert calls == [True]
    n = (await db_session.execute(select(func.count()).select_from(CorpusSnapshot))).scalar()
    assert n == 0



@pytest.mark.asyncio
async def test_volume_cap_is_a_no_op_outside_postgres(db_session):
    from app.services.corpus_snapshot import _database_over_snapshot_cap

    assert await _database_over_snapshot_cap(db_session) is False


@pytest.mark.asyncio
async def test_unchanged_source_is_stored_once_and_every_day_reads_back(db_session):
    """Day 1 full copy; day 2 unchanged; day 3 sigma changed, elastic not."""
    days = [date(2026, 12, 29), date(2026, 12, 30), date(2026, 12, 31)]
    # Inserted out of id order: row order must not make a copy look changed.
    db_session.add_all([_rule(2), _rule(1), _rule(3, source="elastic")])
    await db_session.commit()
    await write_corpus_snapshot(db_session, snapshot_date=days[0])
    assert await write_corpus_snapshot(db_session, snapshot_date=days[1]) == {"elastic": 1, "sigma": 2}

    rule = (await db_session.execute(select(Detection).where(Detection.id == "sigma-1"))).scalar_one()
    rule.title = "Changed"
    await db_session.commit()
    await write_corpus_snapshot(db_session, snapshot_date=days[2])

    rows = (await db_session.execute(select(CorpusSnapshot))).scalars().all()
    stored = {(r.snapshot_date, r.source) for r in rows if r.payload_bytes}
    assert len(rows) == 6, "every (day, source) keeps its row"
    assert stored == {(days[0], "sigma"), (days[0], "elastic"), (days[2], "sigma")}
    assert all(r.payload_gz == b"" for r in rows if not r.payload_bytes)
    assert {r.rule_count for r in rows if r.source == "sigma"} == {2}

    first = await read_corpus_snapshot(db_session, days[0], "sigma")
    assert len(first) == 2 and await read_corpus_snapshot(db_session, days[1], "sigma") == first
    third = {r["id"]: r["title"] for r in await read_corpus_snapshot(db_session, days[2], "sigma")}
    assert third["sigma-1"] == "Changed"
    assert len(await read_corpus_snapshot(db_session, days[2], "elastic")) == 1


@pytest.mark.asyncio
async def test_same_day_rerun_back_to_the_previous_state_is_a_reference(db_session):
    """A re-run compares with earlier days, never with the row it replaces."""
    db_session.add(_rule(1))
    await db_session.commit()
    d1, d2 = date(2026, 12, 30), date(2026, 12, 31)
    await write_corpus_snapshot(db_session, snapshot_date=d1)
    await write_corpus_snapshot(db_session, snapshot_date=d2)
    await write_corpus_snapshot(db_session, snapshot_date=d2)
    assert len(await read_corpus_snapshot(db_session, d2, "sigma")) == 1
    # Re-running the day that holds the copy keeps a full payload.
    await db_session.execute(CorpusSnapshot.__table__.delete().where(CorpusSnapshot.snapshot_date == d2))
    await write_corpus_snapshot(db_session, snapshot_date=d1)
    assert len(await read_corpus_snapshot(db_session, d1, "sigma")) == 1


@pytest.mark.asyncio
async def test_reference_without_its_copy_is_an_error_not_an_empty_corpus(db_session):
    db_session.add(CorpusSnapshot(
        snapshot_date=date(2026, 12, 31), source="sigma", rule_count=5, payload_gz=b"", payload_bytes=0,
    ))
    await db_session.commit()
    with pytest.raises(ValueError, match="missing"):
        await read_corpus_snapshot(db_session, date(2026, 12, 31), "sigma")
