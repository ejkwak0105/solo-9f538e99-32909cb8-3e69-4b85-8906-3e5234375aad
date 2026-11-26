"""SQLite 持久层。

设计要点：
- candidates、roas 为 WITHOUT ROWID 表，所有查询路径只走索引，无全表扫描；
- roa_prefix_index：授权前缀键去重索引（带计数），查路对 33 个祖先键做一次
  批量 IN 探查即可判定「有无覆盖授权」，工作量与同网段 ROA 数量无关；
- roa_asn_summary：每 ASN 一行 JSON 汇总（最多 16 项区间），查路判断 ASN 是否
  匹配时只读候选 ASN 的汇总行，不读任何单条授权；
- 增、撤均为按键点查/点写，复杂度只与本批条数有关，与表内既有数据量无关；
- 每次连接开启 WAL；读路径用 deferred BEGIN 拿快照，写路径用 BEGIN IMMEDIATE 串行化；
- 索引键探测计数集中在本模块，见 counter.py 的口径说明。
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import sqlite3
from collections.abc import Iterator, Sequence
from typing import Any

from .config import db_path
from .counter import Counter

# 每个 ASN 的授权汇总最多容纳的区间/前缀项数（需求硬约束）。
SUMMARY_CAP = 16
# 旧库版本号；升级到该版本后两张派生表已回填。
SCHEMA_VERSION = 2

# ---------------------------------------------------------------------------
# 表结构
# ---------------------------------------------------------------------------
# candidates：聚簇主键 (prefix, prefix_len, seq)；
# 二级索引 (prefix, prefix_len, preference, seq) 与选路 ORDER BY 对齐，
# 消除排序临时 B 树。单条 INSERT/DELETE 共维护 2 个索引。
SCHEMA_CANDIDATES = """
CREATE TABLE IF NOT EXISTS candidates (
    prefix     TEXT    NOT NULL,
    prefix_len INTEGER NOT NULL CHECK (prefix_len BETWEEN 0 AND 32),
    seq        INTEGER NOT NULL CHECK (seq BETWEEN 0 AND 4294967295),
    asn        INTEGER NOT NULL CHECK (asn BETWEEN 0 AND 4294967295),
    next_hop   TEXT    NOT NULL,
    preference INTEGER NOT NULL CHECK (preference BETWEEN 0 AND 4294967295),
    PRIMARY KEY (prefix, prefix_len, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_candidates_route
    ON candidates (prefix, prefix_len, preference, seq);
"""

# roas：聚簇主键 (prefix, prefix_len, id) 让「某前缀的授权」成为一次
# 覆盖索引区间扫描（asn/max_len 就在叶子页，无需回表）；UNIQUE(id) 保证编号唯一，
# 单条 INSERT/DELETE 共维护 2 个索引。
SCHEMA_ROAS = """
CREATE TABLE IF NOT EXISTS roas (
    id         INTEGER NOT NULL,
    prefix     TEXT    NOT NULL,
    prefix_len INTEGER NOT NULL CHECK (prefix_len BETWEEN 0 AND 32),
    asn        INTEGER NOT NULL CHECK (asn BETWEEN 0 AND 4294967295),
    max_len    INTEGER NOT NULL CHECK (max_len BETWEEN prefix_len AND 32),
    UNIQUE (id),
    PRIMARY KEY (prefix, prefix_len, id)
) WITHOUT ROWID;
"""

# roa_prefix_index：授权「覆盖索引」。每个被至少一条 ROA 占用的
# (网络地址, 长度) 键一行，roa_count 为该键上的授权条数。
# 查路对目的 IP 的 33 个祖先键做一次批量 IN 点查即可知道哪些长度存在覆盖，
# 同网段挂多少条 ROA 都不会增加查路工作量。
SCHEMA_ROA_PREFIX_INDEX = """
CREATE TABLE IF NOT EXISTS roa_prefix_index (
    prefix     TEXT    NOT NULL,
    prefix_len INTEGER NOT NULL CHECK (prefix_len BETWEEN 0 AND 32),
    roa_count  INTEGER NOT NULL CHECK (roa_count > 0),
    PRIMARY KEY (prefix, prefix_len)
) WITHOUT ROWID;
"""

# roa_asn_summary：每个 ASN 一行，items 为该 ASN 全部授权按整数区间合并出的
# 区间项列表（每项 {start, end, min_len, max_len, refs:[[id, max_len], ...]}，
# 最多 SUMMARY_CAP 项）。查路判断 ASN 是否匹配时只点查候选 ASN 的这一行；
# 明细仅在增撤时点写维护。
SCHEMA_ROA_ASN_SUMMARY = """
CREATE TABLE IF NOT EXISTS roa_asn_summary (
    asn   INTEGER NOT NULL CHECK (asn BETWEEN 0 AND 4294967295),
    items TEXT    NOT NULL,
    PRIMARY KEY (asn)
) WITHOUT ROWID;
"""

# ---------------------------------------------------------------------------
# SQL（模块级常量，便于用 EXPLAIN QUERY PLAN 核对索引使用情况）
# ---------------------------------------------------------------------------
SQL_CAND_EXISTS = (
    "SELECT 1 FROM candidates WHERE prefix = ? AND prefix_len = ? AND seq = ? LIMIT 1"
)
SQL_CAND_COUNT_PREFIX = (
    "SELECT count(*) FROM candidates WHERE prefix = ? AND prefix_len = ?"
)
SQL_CAND_INSERT = (
    "INSERT INTO candidates (prefix, prefix_len, seq, asn, next_hop, preference) "
    "VALUES (?, ?, ?, ?, ?, ?)"
)
SQL_CAND_DELETE = "DELETE FROM candidates WHERE prefix = ? AND prefix_len = ? AND seq = ?"
SQL_CAND_LPM = (
    "SELECT seq, asn, next_hop, preference "
    "FROM candidates WHERE prefix = ? AND prefix_len = ? "
    "ORDER BY preference ASC, seq ASC"
)
SQL_CAND_LIST_FILTERED = (
    "SELECT prefix, prefix_len, seq, asn, next_hop, preference "
    "FROM candidates WHERE prefix = ? AND prefix_len = ?"
)
SQL_CAND_LIST_ALL = (
    "SELECT prefix, prefix_len, seq, asn, next_hop, preference FROM candidates"
)

SQL_ROA_ID_EXISTS = "SELECT 1 FROM roas WHERE id = ? LIMIT 1"
SQL_ROA_INSERT = (
    "INSERT INTO roas (id, prefix, prefix_len, asn, max_len) VALUES (?, ?, ?, ?, ?)"
)
# 撤销时通过 UNIQUE(id) 点查并一次取回维护派生表所需的全部列，
# 不再对 roas 明细做第二次读；查路路径完全不使用该语句。
SQL_ROA_DELETE = (
    "DELETE FROM roas WHERE id = ? "
    "RETURNING prefix, prefix_len, asn, max_len"
)
# 管理/诊断用列表（/roas），查路不使用；仍是聚簇索引前缀区间。
SQL_ROA_LIST_FILTERED = (
    "SELECT id, prefix, prefix_len, asn, max_len FROM roas "
    "WHERE prefix = ? AND prefix_len = ?"
)
SQL_ROA_LIST_ALL = "SELECT id, prefix, prefix_len, asn, max_len FROM roas"

SQL_PREFIX_INDEX_GET = (
    "SELECT roa_count FROM roa_prefix_index WHERE prefix = ? AND prefix_len = ?"
)
SQL_PREFIX_INDEX_INSERT = (
    "INSERT INTO roa_prefix_index (prefix, prefix_len, roa_count) VALUES (?, ?, 1)"
)
SQL_PREFIX_INDEX_BUMP = (
    "UPDATE roa_prefix_index SET roa_count = roa_count + 1 "
    "WHERE prefix = ? AND prefix_len = ?"
)
SQL_PREFIX_INDEX_DROP = (
    "DELETE FROM roa_prefix_index WHERE prefix = ? AND prefix_len = ? AND roa_count = 1"
)
SQL_PREFIX_INDEX_DECREMENT = (
    "UPDATE roa_prefix_index SET roa_count = roa_count - 1 "
    "WHERE prefix = ? AND prefix_len = ? AND roa_count > 1"
)

SQL_SUMMARY_GET = "SELECT items FROM roa_asn_summary WHERE asn = ?"
SQL_SUMMARY_INSERT = "INSERT INTO roa_asn_summary (asn, items) VALUES (?, ?)"
SQL_SUMMARY_UPDATE = "UPDATE roa_asn_summary SET items = ? WHERE asn = ?"
SQL_SUMMARY_DELETE = "DELETE FROM roa_asn_summary WHERE asn = ?"


def init_db() -> None:
    """建库建表（幂等）；沿用旧 SQLite 卷时一次性回填派生表并升级版本号。"""
    with connect() as conn:
        conn.executescript(SCHEMA_CANDIDATES)
        conn.executescript(SCHEMA_ROAS)
        conn.executescript(SCHEMA_ROA_PREFIX_INDEX)
        conn.executescript(SCHEMA_ROA_ASN_SUMMARY)
        _migrate_legacy_derived_tables(conn)
        conn.commit()


def reset_db() -> None:
    """演练重置：清空全部业务表与派生汇总并重建。属于 DDL，不计入索引键读写。"""
    with connect() as conn:
        conn.execute("DROP TABLE IF EXISTS candidates")
        conn.execute("DROP TABLE IF EXISTS roas")
        conn.execute("DROP TABLE IF EXISTS roa_prefix_index")
        conn.execute("DROP TABLE IF EXISTS roa_asn_summary")
        conn.executescript(SCHEMA_CANDIDATES)
        conn.executescript(SCHEMA_ROAS)
        conn.executescript(SCHEMA_ROA_PREFIX_INDEX)
        conn.executescript(SCHEMA_ROA_ASN_SUMMARY)
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()


def _migrate_legacy_derived_tables(conn: sqlite3.Connection) -> None:
    """旧卷升级：从 roas 明细一次性重建覆盖索引与 ASN 汇总（启动 DDL，不计请求计数）。"""
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version >= SCHEMA_VERSION:
        return
    conn.execute("DELETE FROM roa_prefix_index")
    conn.execute("DELETE FROM roa_asn_summary")
    prefix_counts: dict[tuple[str, int], int] = {}
    summaries: dict[int, list[dict]] = {}
    for rid, prefix, prefix_len, asn, max_len in conn.execute(SQL_ROA_LIST_ALL):
        prefix_counts[(prefix, prefix_len)] = prefix_counts.get((prefix, prefix_len), 0) + 1
        item = _summary_item(rid, prefix, prefix_len, max_len)
        bucket = summaries.setdefault(asn, [])
        existing = _find_range_item(bucket, item["start"], item["end"])
        if existing is None:
            item["refs"] = [[rid, max_len]]
            bucket.append(item)
        else:
            existing["min_len"] = min(existing["min_len"], item["min_len"])
            existing["max_len"] = max(existing["max_len"], max_len)
            existing["refs"].append([rid, max_len])
    conn.executemany(
        "INSERT INTO roa_prefix_index (prefix, prefix_len, roa_count) VALUES (?, ?, ?)",
        [(p, l, c) for (p, l), c in prefix_counts.items()],
    )
    conn.executemany(
        "INSERT INTO roa_asn_summary (asn, items) VALUES (?, ?)",
        [(asn, json.dumps(items)) for asn, items in summaries.items()],
    )
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


@contextlib.contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path())
    try:
        conn.row_factory = sqlite3.Row
        # WAL 允许写事务进行时其它连接继续读快照。
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
    finally:
        conn.close()


@contextlib.contextmanager
def snapshot() -> Iterator[sqlite3.Connection]:
    """读快照：deferred BEGIN 后的第一条 SELECT 固化同一已提交状态。"""
    with connect() as conn:
        conn.isolation_level = None
        conn.execute("BEGIN")
        try:
            yield conn
        finally:
            conn.rollback()


@contextlib.contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    """写事务：BEGIN IMMEDIATE 立即拿写锁，整批成功才 COMMIT，失败全部回滚。"""
    with connect() as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


# ---------------------------------------------------------------------------
# candidates 操作
# ---------------------------------------------------------------------------
def candidate_exists(
    conn: sqlite3.Connection,
    counter: Counter,
    prefix: str,
    prefix_len: int,
    seq: int,
) -> bool:
    counter.read()  # 1 次主键点查，未命中也计
    row = conn.execute(SQL_CAND_EXISTS, (prefix, prefix_len, seq)).fetchone()
    return row is not None


def count_candidates_for_prefix(
    conn: sqlite3.Connection, counter: Counter, prefix: str, prefix_len: int
) -> int:
    counter.read()  # 1 次主键前缀区间统计
    return int(
        conn.execute(SQL_CAND_COUNT_PREFIX, (prefix, prefix_len)).fetchone()[0]
    )


def insert_candidate(
    conn: sqlite3.Connection,
    counter: Counter,
    prefix: str,
    prefix_len: int,
    seq: int,
    asn: int,
    next_hop: str,
    preference: int,
) -> None:
    # 唯一性由主键兜底；这里显式点查 1 次以便给出 409 语义（未命中也计入读）。
    if candidate_exists(conn, counter, prefix, prefix_len, seq):
        return
    conn.execute(
        SQL_CAND_INSERT, (prefix, prefix_len, seq, asn, next_hop, preference)
    )
    counter.write(2)  # 聚簇主键 + idx_candidates_route：2 次键写


def delete_candidate(
    conn: sqlite3.Connection,
    counter: Counter,
    prefix: str,
    prefix_len: int,
    seq: int,
) -> bool:
    counter.read()  # 1 次主键点查
    cur = conn.execute(SQL_CAND_DELETE, (prefix, prefix_len, seq))
    existed = cur.rowcount > 0
    if existed:
        counter.write(2)  # 同步维护 2 个索引
    return existed


def candidates_for_prefix(
    conn: sqlite3.Connection, counter: Counter, prefix: str, prefix_len: int
) -> list[sqlite3.Row]:
    """LPM 中对某个长度的候选前缀做 1 次主键探测（可能未命中，未命中也计）。"""
    counter.read()
    return list(conn.execute(SQL_CAND_LPM, (prefix, prefix_len)).fetchall())


def list_candidates(
    conn: sqlite3.Connection,
    counter: Counter,
    prefix: str | None,
    prefix_len: int | None = None,
) -> list[sqlite3.Row]:
    if prefix is None:
        rows = list(conn.execute(SQL_CAND_LIST_ALL).fetchall())
        # 全量列表：实际触达的索引键即返回行数
        counter.read(len(rows))
        return rows
    counter.read()  # 1 次主键前缀区间
    return list(
        conn.execute(SQL_CAND_LIST_FILTERED, (prefix, prefix_len)).fetchall()
    )


# ---------------------------------------------------------------------------
# roas 明细操作（增撤路径；查路不读本表）
# ---------------------------------------------------------------------------
def roa_id_exists(conn: sqlite3.Connection, counter: Counter, roa_id: int) -> bool:
    counter.read()  # 1 次 UNIQUE(id) 点查，未命中也计
    row = conn.execute(SQL_ROA_ID_EXISTS, (roa_id,)).fetchone()
    return row is not None


def insert_roa(
    conn: sqlite3.Connection,
    counter: Counter,
    roa_id: int,
    prefix: str,
    prefix_len: int,
    asn: int,
    max_len: int,
) -> None:
    """单条授权插入，同事务内维护两张派生表，全程点查/点写、无扫描。

    读：roas 的 id 点查 1 + 覆盖索引键点查 1 + ASN 汇总点查 1 = 3；
    写：roas 两索引 2 + 覆盖索引点写 1 + ASN 汇总点写 1 = 4。
    该 ASN 汇总已满 SUMMARY_CAP 项且新授权不与既有项同区间时抛 ConflictError，
    由调用方整批回滚。
    """
    if roa_id_exists(conn, counter, roa_id):
        from .errors import ConflictError

        raise ConflictError(f"授权编号 {roa_id} 已存在")

    # 1) 明细行：聚簇主键 + UNIQUE(id) 两个索引
    conn.execute(SQL_ROA_INSERT, (roa_id, prefix, prefix_len, asn, max_len))
    counter.write(2)

    # 2) 覆盖索引：同键已存在则计数 +1，否则插入新键（各 1 次点写）
    counter.read()  # 覆盖索引键点查，未命中也计
    existing = conn.execute(
        SQL_PREFIX_INDEX_GET, (prefix, prefix_len)
    ).fetchone()
    if existing is None:
        conn.execute(SQL_PREFIX_INDEX_INSERT, (prefix, prefix_len))
    else:
        conn.execute(SQL_PREFIX_INDEX_BUMP, (prefix, prefix_len))
    counter.write(1)

    # 3) ASN 汇总：读候选 ASN 的汇总行（不读其它 ASN、不读授权明细）
    counter.read()
    row = conn.execute(SQL_SUMMARY_GET, (asn,)).fetchone()
    items: list[dict] = json.loads(row["items"]) if row is not None else []
    item = _summary_item(roa_id, prefix, prefix_len, max_len)
    existing = _find_range_item(items, item["start"], item["end"])
    if existing is None:
        # 新区间才占项；同一 (ASN, 区间) 的多条 ROA 合并为一项，
        # 每条引用保留各自 max_len，撤销后仍能精确判定，不做并集放宽
        if len(items) >= SUMMARY_CAP:
            from .errors import ConflictError

            raise ConflictError(
                f"ASN {asn} 的授权汇总已达 {SUMMARY_CAP} 项上限，"
                f"授权 {roa_id} 无法加入（整批回滚）"
            )
        item["refs"] = [[roa_id, max_len]]
        items.append(item)
    else:
        # 同区间合并：登记引用并更新长度上下界（同区间前缀长度必然相同，
        # max_len 取现存引用的最大值；删除时按剩余引用重算，避免过度放行）
        existing["min_len"] = min(existing["min_len"], item["min_len"])
        existing["max_len"] = max(existing["max_len"], max_len)
        existing["refs"].append([roa_id, max_len])
    if row is None:
        conn.execute(SQL_SUMMARY_INSERT, (asn, json.dumps(items)))
    else:
        conn.execute(SQL_SUMMARY_UPDATE, (json.dumps(items), asn))
    counter.write(1)


def delete_roa(conn: sqlite3.Connection, counter: Counter, roa_id: int) -> bool:
    """按编号撤销：UNIQUE(id) 点删并一次取回明细，再点写维护两张派生表。

    读：roas 点删（RETURNING，未命中也计）1 + 覆盖索引点查 1 + ASN 汇总点查 1 = 3；
    写（命中时）：roas 两索引 2 + 覆盖索引点写 1 + ASN 汇总点写 1 = 4。
    """
    counter.read()  # UNIQUE(id) 点删，未命中也计
    cur = conn.execute(SQL_ROA_DELETE, (roa_id,))
    row = cur.fetchone()
    if row is None:
        return False
    prefix, prefix_len, asn, _max_len = row
    counter.write(2)  # 聚簇主键 + UNIQUE(id)

    # 覆盖索引：计数降到 0 即删键，否则计数 -1
    counter.read()
    indexed = conn.execute(SQL_PREFIX_INDEX_GET, (prefix, prefix_len)).fetchone()
    if indexed is not None and int(indexed["roa_count"]) == 1:
        conn.execute(SQL_PREFIX_INDEX_DROP, (prefix, prefix_len))
    else:
        conn.execute(SQL_PREFIX_INDEX_DECREMENT, (prefix, prefix_len))
    counter.write(1)

    # ASN 汇总：从对应区间项的引用列表中移除该授权（连同它的 max_len）；
    # 项无引用则删项，整行清空则删行
    counter.read()
    srow = conn.execute(SQL_SUMMARY_GET, (asn,)).fetchone()
    if srow is not None:
        items = json.loads(srow["items"])
        next_items: list[dict] = []
        for it in items:
            refs = [ref for ref in it.get("refs", []) if ref[0] != roa_id]
            if refs:
                it["refs"] = refs
                it["max_len"] = max(ref[1] for ref in refs)
                next_items.append(it)
        if next_items:
            conn.execute(SQL_SUMMARY_UPDATE, (json.dumps(next_items), asn))
        else:
            conn.execute(SQL_SUMMARY_DELETE, (asn,))
    counter.write(1)
    return True


# ---------------------------------------------------------------------------
# 查路专用：覆盖索引批量探查 + 候选 ASN 汇总点查
# ---------------------------------------------------------------------------
def covering_prefix_keys(
    conn: sqlite3.Connection,
    counter: Counter,
    keys: Sequence[tuple[str, int]],
) -> set[tuple[str, int]]:
    """对一批 (网络地址, 长度) 键做一次批量探查，返回实际存在覆盖的键集合。

    用 UNION ALL 把每个键拼成一个独立主键点查（EXPLAIN 全部为
    SEARCH ... USING PRIMARY KEY，无 SCAN）；逐键计数：传入 N 个键就计
    N 次索引读，命中与未命中都计。同网段挂多少条 ROA 都只产生这一次批量
    探查，工作量不随 ROA 数量增长。
    """
    if not keys:
        return set()
    branch = "SELECT prefix, prefix_len FROM roa_prefix_index WHERE prefix = ? AND prefix_len = ?"
    sql = " UNION ALL ".join(branch for _ in keys)
    params: list[Any] = [v for pair in keys for v in pair]
    rows = conn.execute(sql, params).fetchall()
    counter.read(len(keys))  # 批量探查逐键计数，未命中也计
    return {(r["prefix"], r["prefix_len"]) for r in rows}


def asn_summary(
    conn: sqlite3.Connection, counter: Counter, asn: int
) -> list[dict] | None:
    """只读候选 ASN 的授权汇总行（1 次聚簇主键点查，未命中也计）。"""
    counter.read()
    row = conn.execute(SQL_SUMMARY_GET, (asn,)).fetchone()
    if row is None:
        return None
    return json.loads(row["items"])


def list_roas(
    conn: sqlite3.Connection,
    counter: Counter,
    prefix: str | None,
    prefix_len: int | None = None,
) -> list[sqlite3.Row]:
    if prefix is None:
        rows = list(conn.execute(SQL_ROA_LIST_ALL).fetchall())
        counter.read(len(rows))
        return rows
    counter.read()  # 1 次聚簇索引前缀区间
    return list(
        conn.execute(SQL_ROA_LIST_FILTERED, (prefix, prefix_len)).fetchall()
    )


def explain(conn: sqlite3.Connection, sql: str, params: Sequence[Any] = ()) -> list[str]:
    """供测试核对执行计划（期望全部出现 USING 索引、无 SCAN）。"""
    return [
        str(row[3]) if len(row) >= 4 else str(tuple(row))
        for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    ]


# ---------------------------------------------------------------------------
# 汇总项工具
# ---------------------------------------------------------------------------
def _summary_item(roa_id: int, prefix: str, prefix_len: int, max_len: int) -> dict:
    """把一条 ROA 表达成整数区间项：[start, end] + 允许的候选长度上下界。"""
    net = ipaddress.IPv4Network((prefix, prefix_len), strict=False)
    return {
        "start": int(net.network_address),
        "end": int(net.broadcast_address),
        "min_len": prefix_len,
        "max_len": max_len,
    }


def _find_range_item(items: list[dict], start: int, end: int) -> dict | None:
    for it in items:
        if it["start"] == start and it["end"] == end:
            return it
    return None
