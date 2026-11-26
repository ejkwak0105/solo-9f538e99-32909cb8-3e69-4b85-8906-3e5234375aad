"""持久层测试：执行计划全索引化、计数口径、WAL 快照隔离与事务原子性。"""
from __future__ import annotations

import json

import pytest

from app import rpki, store
from app.counter import Counter
from app.store import (
    SQL_CAND_COUNT_PREFIX,
    SQL_CAND_DELETE,
    SQL_CAND_EXISTS,
    SQL_CAND_LPM,
    SQL_PREFIX_INDEX_GET,
    SQL_ROA_DELETE,
    SQL_ROA_ID_EXISTS,
    SQL_SUMMARY_GET,
)


@pytest.fixture()
def conn():
    store.reset_db()
    with store.connect() as c:
        yield c


def test_all_hot_sql_uses_indexes_no_scan(conn):
    plans = {
        "cand_exists": store.explain(conn, SQL_CAND_EXISTS, ("10.0.0.0", 8, 1)),
        "cand_count": store.explain(conn, SQL_CAND_COUNT_PREFIX, ("10.0.0.0", 8)),
        "cand_lpm": store.explain(conn, SQL_CAND_LPM, ("10.0.0.0", 8)),
        "roa_id": store.explain(conn, SQL_ROA_ID_EXISTS, (1,)),
        "roa_del": store.explain(conn, SQL_ROA_DELETE, (1,)),
        "prefix_idx": store.explain(conn, SQL_PREFIX_INDEX_GET, ("10.0.0.0", 8)),
        "summary": store.explain(conn, SQL_SUMMARY_GET, (64500,)),
        "cand_del": store.explain(conn, SQL_CAND_DELETE, ("10.0.0.0", 8, 1)),
    }
    for name, lines in plans.items():
        joined = " | ".join(lines)
        assert "SCAN" not in joined, f"{name} 出现全表扫描: {joined}"
        assert "SEARCH" in joined or "USING" in joined, f"{name} 未使用索引: {joined}"


def test_batch_probe_uses_row_value_index_and_counts_per_key(conn):
    """批量 UNION ALL 探查逐键计数（含未命中），返回仅实际存在覆盖的键；计划无 SCAN。"""
    counter = Counter()
    store.insert_roa(conn, counter, 1, "10.0.0.0", 8, 64500, 16)
    store.insert_roa(conn, counter, 2, "10.0.0.0", 16, 64501, 24)
    conn.commit()

    keys = [("10.0.0.0", 16), ("10.0.0.0", 8), ("9.9.9.0", 24), ("0.0.0.0", 0)]
    branch = (
        "SELECT prefix, prefix_len FROM roa_prefix_index "
        "WHERE prefix = ? AND prefix_len = ?"
    )
    plan_sql = " UNION ALL ".join(branch for _ in keys)
    params = [v for pair in keys for v in pair]
    plan = " | ".join(store.explain(conn, plan_sql, params))
    assert "SCAN" not in plan, plan
    assert plan.count("SEARCH") == len(keys), plan  # 每个键一个主键 SEARCH

    counter = Counter()
    hit = store.covering_prefix_keys(conn, counter, keys)
    assert hit == {("10.0.0.0", 16), ("10.0.0.0", 8)}
    assert counter.index_reads == 4  # 4 个键逐键计，未命中也计
    assert counter.index_writes == 0

    # 空批量不产生 IO
    assert store.covering_prefix_keys(conn, counter, []) == set()
    assert counter.index_reads == 4


def test_miss_still_counts(conn):
    counter = Counter()
    assert store.candidate_exists(conn, counter, "9.9.9.0", 24, 1) is False
    assert counter.index_reads == 1
    assert counter.index_writes == 0

    assert store.delete_candidate(conn, counter, "9.9.9.0", 24, 1) is False
    assert counter.index_reads == 2  # 又一次未命中点查
    assert counter.index_writes == 0

    assert store.roa_id_exists(conn, counter, 42) is False
    assert store.delete_roa(conn, counter, 42) is False
    assert counter.index_reads == 4
    assert counter.index_writes == 0

    # ASN 汇总未命中也计 1 次读
    assert store.asn_summary(conn, counter, 999) is None
    assert counter.index_reads == 5


def test_insert_and_delete_candidate_counts(conn):
    counter = Counter()
    store.insert_candidate(conn, counter, "10.0.0.0", 8, 1, 64500, "1.1.1.1", 10)
    # 候选：1 次存在性读 + 主键与选路索引各 1 次写
    assert (counter.index_reads, counter.index_writes) == (1, 2)
    assert store.delete_candidate(conn, counter, "10.0.0.0", 8, 1) is True
    assert (counter.index_reads, counter.index_writes) == (2, 4)


def test_roa_insert_maintains_derived_tables_with_counts(conn):
    """ROA 插入：3 读（id/覆盖键/ASN 汇总）+ 4 写（明细 2 + 派生表各 1）。"""
    counter = Counter()
    store.insert_roa(conn, counter, 7, "10.0.0.0", 8, 64500, 16)
    assert (counter.index_reads, counter.index_writes) == (3, 4)

    # 同键第二条 ROA：覆盖索引走计数 +1，不新增键
    store.insert_roa(conn, counter, 8, "10.0.0.0", 8, 64501, 16)
    assert (counter.index_reads, counter.index_writes) == (6, 8)
    row = conn.execute(
        "SELECT roa_count FROM roa_prefix_index WHERE prefix = '10.0.0.0' AND prefix_len = 8"
    ).fetchone()
    assert row[0] == 2

    # 同一 ASN 的汇总在一行 JSON 内（同区间第二条 ROA 合并为同一项，各自保留 max_len）
    items = store.asn_summary(conn, Counter(), 64500)
    assert items and len(items) == 1 and items[0]["refs"] == [[7, 16]]
    store.insert_roa(conn, Counter(), 9, "10.0.0.0", 8, 64500, 24)
    items = store.asn_summary(conn, Counter(), 64500)
    assert len(items) == 1 and items[0]["refs"] == [[7, 16], [9, 24]]
    assert items[0]["min_len"] == 8 and items[0]["max_len"] == 24

    # 撤销较宽授权 9 后，max_len 精确收窄回 16，不会被过度放行
    c = Counter()
    assert store.delete_roa(conn, c, 9) is True
    items = store.asn_summary(conn, Counter(), 64500)
    assert items[0]["refs"] == [[7, 16]] and items[0]["max_len"] == 16
    # /17 候选超过剩余授权 max_len 16 → invalid（区间仍覆盖）
    assert rpki.candidate_status("10.0.0.0", 17, True, items) == (False, "invalid")


def test_roa_delete_maintains_derived_tables_with_counts(conn):
    counter = Counter()
    store.insert_roa(conn, counter, 7, "10.0.0.0", 8, 64500, 16)
    store.insert_roa(conn, counter, 8, "10.0.0.0", 8, 64500, 24)
    conn.commit()

    counter = Counter()
    assert store.delete_roa(conn, counter, 7) is True
    # 点删 RETURNING 1 + 覆盖键点查 1 + 汇总点查 1 = 3 读；
    # 明细两索引 2 + 覆盖键点写 1 + 汇总点写 1 = 4 写
    assert (counter.index_reads, counter.index_writes) == (3, 4)
    # 同键仍有一条 ROA：覆盖键保留、计数降为 1
    row = conn.execute(
        "SELECT roa_count FROM roa_prefix_index WHERE prefix = '10.0.0.0' AND prefix_len = 8"
    ).fetchone()
    assert row[0] == 1
    items = store.asn_summary(conn, Counter(), 64500)
    assert [ref[0] for it in items for ref in it["refs"]] == [8]

    # 撤最后一条：覆盖键删除、ASN 汇总行删除
    assert store.delete_roa(conn, counter, 8) is True
    assert (counter.index_reads, counter.index_writes) == (6, 8)
    assert conn.execute("SELECT count(*) FROM roa_prefix_index").fetchone()[0] == 0
    assert store.asn_summary(conn, Counter(), 64500) is None
    assert store.delete_roa(conn, counter, 8) is False
    # 未命中只计 1 次读、0 次写
    assert (counter.index_reads, counter.index_writes) == (7, 8)


def test_summary_cap_16_rejects_and_rolls_back(conn):
    from app.errors import ConflictError

    counter = Counter()
    for i in range(16):
        # 同一 ASN、不同 /20 区间，恰好填满 16 项
        store.insert_roa(conn, counter, i, f"10.{i * 16}.0.0", 20, 64500, 24)
    conn.commit()
    items = store.asn_summary(conn, Counter(), 64500)
    assert len(items) == 16

    # 显式事务内触发上限冲突：整笔事务回滚，已写入的第 17 条不留残
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    with pytest.raises(ConflictError):
        store.insert_roa(conn, counter, 999, "192.0.2.0", 24, 64500, 24)
    conn.rollback()

    # 回滚后派生表与明细都没有第 17 项
    assert len(store.asn_summary(conn, Counter(), 64500)) == 16
    assert store.roa_id_exists(conn, Counter(), 999) is False
    assert conn.execute("SELECT count(*) FROM roas").fetchone()[0] == 16

    # 另一 ASN 不受影响，仍可写入
    store.insert_roa(conn, Counter(), 1000, "192.0.2.0", 24, 64501, 24)
    conn.commit()
    assert len(store.asn_summary(conn, Counter(), 64501)) == 1


def test_dense_roas_same_prefix_do_not_increase_lookup_probe_cost(conn):
    """同网段挂大量 ROA：查路工作量只与候选长度/候选 ASN 数有关。"""
    counter = Counter()
    for i in range(1, 501):
        store.insert_roa(conn, counter, i, "198.20.0.0", 16, 65000 + i, 32)
    conn.commit()

    keys = [("198.20.4.0", 24), ("198.20.0.0", 16), ("0.0.0.0", 0)]
    c = Counter()
    hit = store.covering_prefix_keys(conn, c, keys)
    assert hit == {("198.20.0.0", 16)}
    assert c.index_reads == 3  # 500 条 ROA 也只逐键计 3 次

    # 未被授权的候选 ASN 只有 1 次汇总点查（未命中）
    assert store.asn_summary(conn, c, 64999) is None
    assert c.index_reads == 4


def test_candidate_status_from_summary(conn):
    counter = Counter()
    # 粗 /16 授权允许 64800，max_len 24
    store.insert_roa(conn, counter, 100, "198.19.0.0", 16, 64800, 24)
    # 错误 ASN 的授权落在别的区间，不覆盖 198.19.4.0/24
    store.insert_roa(conn, counter, 101, "203.0.113.0", 24, 64899, 24)
    conn.commit()

    good = store.asn_summary(conn, Counter(), 64800)
    bad = store.asn_summary(conn, Counter(), 64899)

    # 有覆盖 + ASN 匹配且长度合规 → valid
    assert rpki.candidate_status("198.19.4.0", 24, True, good) == (True, "valid")
    # 有覆盖但该 ASN 的汇总区间不含候选前缀 → invalid
    assert rpki.candidate_status("198.19.4.0", 24, True, bad) == (False, "invalid")
    # 有覆盖但候选 ASN 无任何汇总 → invalid
    assert rpki.candidate_status("198.19.4.0", 24, True, None) == (False, "invalid")
    # 无覆盖 → no_roa，即使 ASN 有汇总也照常参与
    assert rpki.candidate_status("203.0.113.0", 24, False, good) == (True, "no_roa")

    # max_len 边界：/25 超过 max_len 24 → invalid
    assert rpki.candidate_status("198.19.0.0", 25, True, good) == (False, "invalid")

    # 区间边界：跨出授权区间的候选（不同真实子网）不能被汇总项误判
    assert rpki.candidate_status("198.20.0.0", 16, True, good) == (False, "invalid")


def test_write_cost_independent_of_table_size(conn):
    """授权增撤只与本批条数相关，不随存量增长。"""
    for i in range(1, 51):
        c = Counter()
        store.insert_roa(conn, c, i, "172.16.0.0", 12, 64600 + i, 24)
        assert (c.index_reads, c.index_writes) == (3, 4)
        conn.commit()
    c = Counter()
    store.insert_roa(conn, c, 999, "172.17.0.0", 16, 64999, 20)
    assert (c.index_reads, c.index_writes) == (3, 4)
    c = Counter()
    store.delete_roa(conn, c, 999)
    assert (c.index_reads, c.index_writes) == (3, 4)


def test_transaction_rollback_on_error():
    store.reset_db()
    counter = Counter()
    with pytest.raises(RuntimeError):
        with store.transaction() as conn:
            store.insert_roa(conn, counter, 1, "10.0.0.0", 8, 1, 16)
            store.insert_roa(conn, counter, 2, "10.0.0.0", 8, 2, 16)
            raise RuntimeError("boom")
    with store.snapshot() as conn:
        assert conn.execute("SELECT count(*) FROM roas").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM roa_prefix_index").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM roa_asn_summary").fetchone()[0] == 0


def test_snapshot_isolation_during_concurrent_write():
    """读连接拿到快照后，写连接提交新授权，读连接仍看到旧状态。"""
    store.reset_db()
    with store.transaction() as conn:
        c = Counter()
        store.insert_candidate(conn, c, "192.0.2.0", 24, 1, 64700, "10.0.0.1", 10)
        store.insert_roa(conn, c, 1, "192.0.2.0", 24, 64777, 24)

    reader_cm = store.connect()
    reader = reader_cm.__enter__()
    reader.isolation_level = None
    reader.execute("BEGIN")  # deferred 事务：快照由第一条读语句固化
    # 必须在写者提交前执行一次读，把快照固定在旧状态
    assert reader.execute("SELECT count(*) FROM roas").fetchone()[0] == 1
    try:
        with store.transaction() as writer:
            store.delete_roa(writer, Counter(), 1)

        # 旧快照仍能读到授权、覆盖键与汇总
        row = reader.execute("SELECT count(*) FROM roas").fetchone()
        assert row[0] == 1
        counter = Counter()
        hit = store.covering_prefix_keys(reader, counter, [("192.0.2.0", 24)])
        assert hit == {("192.0.2.0", 24)}
        assert counter.index_reads == 1
        assert store.asn_summary(reader, Counter(), 64777) is not None
    finally:
        reader.rollback()
        reader.close()

    # 新快照看到已撤回的状态
    with store.snapshot() as conn:
        assert conn.execute("SELECT count(*) FROM roas").fetchone()[0] == 0
        assert store.covering_prefix_keys(conn, Counter(), [("192.0.2.0", 24)]) == set()
        assert store.asn_summary(conn, Counter(), 64777) is None


def test_reset_clears_derived_tables():
    store.reset_db()
    with store.transaction() as conn:
        c = Counter()
        store.insert_roa(conn, c, 1, "10.0.0.0", 8, 64500, 16)
    with store.connect() as conn:
        assert conn.execute("SELECT count(*) FROM roa_prefix_index").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM roa_asn_summary").fetchone()[0] == 1
    store.reset_db()
    with store.connect() as conn:
        for table in ("roas", "candidates", "roa_prefix_index", "roa_asn_summary"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert conn.execute("PRAGMA user_version").fetchone()[0] == store.SCHEMA_VERSION


def test_legacy_backfill_migration(tmp_path, monkeypatch):
    """沿用旧卷：只有 roas/candidates 的旧库启动后自动回填两张派生表。"""
    legacy = tmp_path / "legacy.db"
    monkeypatch.setenv("RPKI_DRILL_DB", str(legacy))
    # 手工造一个只有旧两张表、user_version=0 的库
    with store.connect() as conn:
        conn.executescript(
            """
            CREATE TABLE roas (
                id INTEGER NOT NULL, prefix TEXT NOT NULL, prefix_len INTEGER NOT NULL,
                asn INTEGER NOT NULL, max_len INTEGER NOT NULL,
                UNIQUE (id), PRIMARY KEY (prefix, prefix_len, id)
            ) WITHOUT ROWID;
            CREATE TABLE candidates (
                prefix TEXT NOT NULL, prefix_len INTEGER NOT NULL, seq INTEGER NOT NULL,
                asn INTEGER NOT NULL, next_hop TEXT NOT NULL, preference INTEGER NOT NULL,
                PRIMARY KEY (prefix, prefix_len, seq)
            ) WITHOUT ROWID;
            INSERT INTO roas VALUES (1, '10.0.0.0', 8, 64500, 16);
            INSERT INTO roas VALUES (2, '10.0.0.0', 8, 64501, 24);
            INSERT INTO roas VALUES (3, '10.1.0.0', 16, 64500, 24);
            """
        )
        conn.commit()

    store.init_db()  # 触发迁移
    with store.connect() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == store.SCHEMA_VERSION
        # 同键两条 ROA 合并为一个覆盖键、计数 2
        rows = conn.execute(
            "SELECT prefix, prefix_len, roa_count FROM roa_prefix_index "
            "ORDER BY prefix_len, prefix"
        ).fetchall()
        assert [tuple(r) for r in rows] == [
            ("10.0.0.0", 8, 2),
            ("10.1.0.0", 16, 1),
        ]
        items_64500 = json.loads(
            conn.execute("SELECT items FROM roa_asn_summary WHERE asn = 64500").fetchone()[0]
        )
        assert {ref[0] for it in items_64500 for ref in it["refs"]} == {1, 3}

    # 再启动一次不重复回填（幂等）
    store.init_db()
    with store.connect() as conn:
        assert conn.execute("SELECT count(*) FROM roa_prefix_index").fetchone()[0] == 2


def test_lpm_helpers():
    pfx = list(rpki.lpm_prefixes("192.168.1.9"))
    assert len(pfx) == 33
    assert pfx[0] == ("192.168.1.9", 32)
    assert pfx[-1] == ("0.0.0.0", 0)
    assert ("192.168.1.0", 24) in pfx
    with pytest.raises(rpki.ValidationError):
        rpki.parse_v4_network("bad")
    with pytest.raises(rpki.ValidationError):
        rpki.parse_v4_address("10.0.0.256")
