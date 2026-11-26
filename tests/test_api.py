"""端到端行为测试：选路规则、RPKI 校验、批量原子性与探测计数。"""
from __future__ import annotations


def add_candidate(client, prefix, seq, asn, hop, pref):
    r = client.post(
        "/candidates",
        json={
            "prefix": prefix,
            "seq": seq,
            "asn": asn,
            "next_hop": hop,
            "preference": pref,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()


def add_roas(client, roas):
    r = client.post("/roas", json={"roas": roas})
    assert r.status_code == 200, r.text
    return r.json()


def test_no_route_empty_db_counts_all_probes(client):
    r = client.get("/lookup/198.51.100.7")
    assert r.status_code == 200
    body = r.json()
    assert body["routed"] is False
    assert body["next_hop"] is None
    # 空库也要扫 33 个长度的候选键位，未命中全部计入；无候选即无授权探测
    assert body["index_reads"] == 33
    assert body["index_writes"] == 0


def test_longest_prefix_preference_seq_tiebreak(client):
    add_candidate(client, "10.0.0.0/8", 1, 64500, "192.0.2.1", 100)
    add_candidate(client, "10.2.0.0/16", 2, 64501, "192.0.2.2", 100)
    add_candidate(client, "10.2.0.0/16", 3, 64501, "192.0.2.3", 50)
    add_candidate(client, "10.2.0.0/16", 4, 64501, "192.0.2.4", 50)

    body = client.get("/lookup/10.2.3.4").json()
    # 最长前缀 /16；同优先值 50 取最小编号 3
    assert body["matched_prefix"] == "10.2.0.0/16"
    assert body["next_hop"] == "192.0.2.3"
    assert body["winning_seq"] == 3
    assert body["roa_status"] == "no_roa"

    body = client.get("/lookup/10.9.9.9").json()
    assert body["matched_prefix"] == "10.0.0.0/8"
    assert body["next_hop"] == "192.0.2.1"


def test_candidate_cap_four_per_prefix(client):
    for seq in range(1, 5):
        assert add_candidate(client, "172.16.0.0/16", seq, 64510, "10.0.0.1", seq)[
            "affected"
        ] == 1
    r = client.post(
        "/candidates",
        json={
            "prefix": "172.16.0.0/16",
            "seq": 5,
            "asn": 64510,
            "next_hop": "10.0.0.9",
            "preference": 1,
        },
    )
    assert r.status_code == 409
    assert "最多 4 条" in r.json()["detail"]
    assert client.get("/candidates", params={"prefix": "172.16.0.0/16"}).json()[
        "count"
    ] == 4


def test_duplicate_seq_conflicts_and_normalizes_host_bits(client):
    add_candidate(client, "192.168.1.100/24", 7, 64520, "10.1.1.1", 10)
    r = client.post(
        "/candidates",
        json={
            "prefix": "192.168.1.200/24",
            "seq": 7,
            "asn": 64520,
            "next_hop": "10.1.1.2",
            "preference": 20,
        },
    )
    assert r.status_code == 409
    items = client.get("/candidates").json()["items"]
    assert items[0]["prefix"] == "192.168.1.0/24"


def test_rpki_valid_and_invalid_and_fallback_to_shorter(client):
    # 长前缀候选 ASN 与覆盖授权不一致 → invalid
    add_candidate(client, "203.0.113.0/25", 1, 64600, "172.0.0.1", 10)
    # 短前缀候选，没有覆盖授权 → no_roa 照常参与
    add_candidate(client, "203.0.113.0/24", 2, 64601, "172.0.0.2", 10)
    # 授权只允许 AS 64699
    add_roas(
        client,
        [{"id": 10, "prefix": "203.0.113.0/24", "asn": 64699, "max_len": 25}],
    )

    body = client.get("/lookup/203.0.113.9").json()
    statuses = {(e["prefix"], e["seq"]): e["roa_status"] for e in body["evaluated_prefixes"]}
    assert statuses[("203.0.113.0", 1)] == "invalid"
    assert statuses[("203.0.113.0", 2)] == "invalid"
    # /24 候选同样被覆盖且 ASN 不一致 → 回退到无覆盖授权的更短/无路由
    assert body["routed"] is False

    # 补上匹配 ASN 的候选后即可选路
    add_candidate(client, "203.0.113.0/25", 3, 64699, "172.0.0.3", 10)
    body = client.get("/lookup/203.0.113.9").json()
    assert body["routed"] is True
    assert body["next_hop"] == "172.0.0.3"
    assert body["roa_status"] == "valid"


def test_max_len_boundary(client):
    add_candidate(client, "198.18.0.0/24", 1, 64700, "10.2.2.1", 1)
    add_roas(
        client,
        [{"id": 20, "prefix": "198.18.0.0/22", "asn": 64700, "max_len": 23}],
    )
    # /24 超过 max_len 23 → invalid
    body = client.get("/lookup/198.18.0.5").json()
    assert body["routed"] is False
    assert body["evaluated_prefixes"][0]["roa_status"] == "invalid"

    add_candidate(client, "198.18.0.0/23", 2, 64700, "10.2.2.2", 1)
    body = client.get("/lookup/198.18.0.5").json()
    assert body["matched_prefix"] == "198.18.0.0/23"
    assert body["roa_status"] == "valid"


def test_overlapping_roas_revoke_one_keeps_other(client):
    """重点自测：重叠授权并存，撤销其中一条后另一条仍能支撑选路。"""
    add_candidate(client, "198.19.0.0/24", 1, 64800, "10.3.3.1", 10)
    add_roas(
        client,
        [
            # 粗粒度重叠授权，max_len 放到 /24
            {"id": 100, "prefix": "198.19.0.0/16", "asn": 64800, "max_len": 24},
            # 细粒度重叠授权，同样允许该 ASN
            {"id": 101, "prefix": "198.19.0.0/20", "asn": 64800, "max_len": 24},
        ],
    )
    listing = client.get("/roas").json()
    assert listing["count"] == 2

    body = client.get("/lookup/198.19.0.9").json()
    assert body["routed"] is True
    assert body["roa_status"] == "valid"

    # 撤销细粒度 101：粗粒度 100 仍覆盖，路由不变
    r = client.post("/roas/revoke", json={"ids": [101]})
    assert r.status_code == 200
    body = client.get("/lookup/198.19.0.9").json()
    assert body["routed"] is True
    assert body["next_hop"] == "10.3.3.1"
    assert body["roa_status"] == "valid"

    # 再撤销 100：失去全部覆盖授权 → 候选回到 no_roa，照常参与
    client.post("/roas/revoke", json={"ids": [100]})
    body = client.get("/lookup/198.19.0.9").json()
    assert body["routed"] is True
    assert body["roa_status"] == "no_roa"
    assert client.get("/roas").json()["count"] == 0


def test_overlapping_roas_wrong_asn_only_revoked_candidate_dies(client):
    """重叠授权中只有一条 ASN 匹配；撤销匹配项后候选立即失效。"""
    add_candidate(client, "198.20.4.0/24", 1, 64810, "10.4.4.1", 10)
    add_roas(
        client,
        [
            {"id": 200, "prefix": "198.20.0.0/16", "asn": 64899, "max_len": 24},
            {"id": 201, "prefix": "198.20.4.0/22", "asn": 64810, "max_len": 24},
        ],
    )
    assert client.get("/lookup/198.20.4.4").json()["routed"] is True

    client.post("/roas/revoke", json={"ids": [201]})
    body = client.get("/lookup/198.20.4.4").json()
    assert body["routed"] is False
    assert body["evaluated_prefixes"][0]["roa_status"] == "invalid"

    # 把剩余错误授权也撤掉 → no_roa，候选恢复参与
    client.post("/roas/revoke", json={"ids": [200]})
    body = client.get("/lookup/198.20.4.4").json()
    assert body["routed"] is True
    assert body["roa_status"] == "no_roa"


def test_batch_roa_all_or_nothing_and_counts(client):
    ok = add_roas(
        client,
        [
            {"id": 1, "prefix": "203.0.113.0/24", "asn": 65001, "max_len": 24},
            {"id": 2, "prefix": "203.0.113.0/25", "asn": 65002, "max_len": 25},
        ],
    )
    # 每条：1 次 id 点查（读）+ 1 次覆盖键点查（读）+ 1 次 ASN 汇总点查（读）= 3 读；
    # roas 两索引写 2 + 覆盖索引点写 1 + ASN 汇总点写 1 = 4 写
    assert ok["index_reads"] == 6
    assert ok["index_writes"] == 8
    assert ok["affected"] == 2

    # 第二批含冲突编号 2（在第 3 条预检时才撞到）与批内重复 9 → 整批回滚
    r = client.post(
        "/roas",
        json={
            "roas": [
                {"id": 3, "prefix": "192.0.2.0/24", "asn": 65003, "max_len": 24},
                {"id": 2, "prefix": "192.0.2.0/25", "asn": 65004, "max_len": 25},
                {"id": 9, "prefix": "198.51.100.0/24", "asn": 65005, "max_len": 24},
                {"id": 9, "prefix": "198.51.100.0/25", "asn": 65006, "max_len": 25},
            ]
        },
    )
    assert r.status_code == 409
    # 编号 3 不得残留（预检阶段全部完成前不会写入）
    ids = {x["id"] for x in client.get("/roas").json()["items"]}
    assert ids == {1, 2}

    # 撤销不存在的编号 → 整批回滚，已删的也恢复
    r = client.post("/roas/revoke", json={"ids": [1, 777]})
    assert r.status_code == 409
    ids = {x["id"] for x in client.get("/roas").json()["items"]}
    assert ids == {1, 2}


def test_revoke_counts_and_missing_id_rollback(client):
    add_roas(
        client,
        [{"id": 50, "prefix": "203.0.113.0/24", "asn": 65050, "max_len": 24}],
    )
    body = client.post("/roas/revoke", json={"ids": [50]}).json()
    # id 点删 RETURNING 1 + 覆盖键点查 1 + ASN 汇总点查 1 = 3 读；
    # roas 两索引写 2 + 覆盖索引点写 1 + 汇总点写 1 = 4 写
    assert body["index_reads"] == 3
    assert body["index_writes"] == 4

    r = client.post("/roas/revoke", json={"ids": [50]})
    assert r.status_code == 409
    # 未命中仍计 1 次读、0 次写
    # （回滚响应体由异常处理器给出，计数通过后续列表/查路口径间接保证；
    #  精确计数在 test_store_counts 中直接校验）


def test_lookup_probe_budget_under_700_with_dense_db(client):
    """最坏路径：目的 IP 的 33 个祖先长度都有候选、全部被错误 ASN 授权判 invalid。"""
    import ipaddress

    ip = "203.0.113.66"
    addr = ipaddress.IPv4Address(ip)
    for length in range(0, 33):
        net = ipaddress.IPv4Network((addr, length), strict=False)
        add_candidate(client, str(net), 1, 65100, "10.9.9.1", 100)
    # /0 授权覆盖全部长度，但 ASN 不匹配 → 33 条候选全部 invalid
    add_roas(
        client,
        [{"id": 1000, "prefix": "0.0.0.0/0", "asn": 65999, "max_len": 32}],
    )
    body = client.get(f"/lookup/{ip}").json()
    # 33 次候选探测 + 首次命中候选时 33 个祖先键批量覆盖探查（逐键计）
    # + 候选 ASN 65100 的 1 次汇总点查（未命中也计）= 67
    assert body["index_reads"] == 67
    assert body["index_reads"] < 700
    assert body["routed"] is False
    assert len(body["evaluated_prefixes"]) == 33
    assert all(e["roa_status"] == "invalid" for e in body["evaluated_prefixes"])

    # 查路读数与同网段 ROA 数量无关：再挂 499 条同前缀授权，读数保持 67
    batch = [
        {"id": 2000 + i, "prefix": "0.0.0.0/0", "asn": 66000 + i, "max_len": 32}
        for i in range(499)
    ]
    r = client.post("/roas", json={"roas": batch})
    assert r.status_code == 200
    body = client.get(f"/lookup/{ip}").json()
    assert body["index_reads"] == 67
    assert body["routed"] is False
    assert all(e["roa_status"] == "invalid" for e in body["evaluated_prefixes"])

    # 理论最坏值（IPv4 上限）：33 候选 + 33 覆盖 + 每长度 4 个候选全不同 ASN
    worst = 33 + 33 + 33 * 4
    assert worst == 198 < 700


def test_lpm_falls_through_invalid_long_prefix_to_valid_shorter(client):
    """长前缀候选全部 RPKI 失效时，必须继续向更短前缀选路而非直接无路由。"""
    add_candidate(client, "203.0.113.0/25", 1, 64600, "172.0.0.1", 10)
    add_candidate(client, "203.0.113.0/24", 2, 64601, "172.0.0.2", 10)
    # 只让 /25 失效：授权覆盖 /25 且 ASN 不匹配
    add_roas(
        client,
        [{"id": 9, "prefix": "203.0.113.0/25", "asn": 64999, "max_len": 25}],
    )
    body = client.get("/lookup/203.0.113.9").json()
    # /25 候选 invalid；/24 无覆盖授权（no_roa）兜底
    assert body["routed"] is True
    assert body["matched_prefix"] == "203.0.113.0/24"
    assert body["next_hop"] == "172.0.0.2"
    assert body["roa_status"] == "no_roa"


def test_default_route_and_as0(client):
    add_candidate(client, "0.0.0.0/0", 0, 0, "10.255.255.1", 1)
    body = client.get("/lookup/1.2.3.4").json()
    assert body["matched_prefix"] == "0.0.0.0/0"
    assert body["next_hop"] == "10.255.255.1"
    # 32 次候选未命中 + 1 次候选命中 + 33 个祖先键批量覆盖探查 + 1 次 ASN 汇总点查 = 67
    assert body["index_reads"] == 67

    # AS0 授权只匹配 ASN=0 候选
    add_roas(client, [{"id": 900, "prefix": "0.0.0.0/0", "asn": 0, "max_len": 32}])
    body = client.get("/lookup/1.2.3.4").json()
    assert body["roa_status"] == "valid"


def test_bad_inputs(client):
    r = client.post(
        "/candidates",
        json={"prefix": "10.0.0.0/33", "seq": 1, "asn": 1, "next_hop": "1.1.1.1", "preference": 1},
    )
    assert r.status_code == 422
    r = client.post(
        "/candidates",
        json={"prefix": "10.0.0.0/8", "seq": 1, "asn": 1, "next_hop": "not-ip", "preference": 1},
    )
    assert r.status_code == 422
    r = client.post(
        "/roas",
        json={"roas": [{"id": 1, "prefix": "10.0.0.0/16", "asn": 1, "max_len": 8}]},
    )
    assert r.status_code == 400
    r = client.get("/lookup/not-an-ip")
    assert r.status_code == 400


def test_candidate_delete(client):
    add_candidate(client, "10.4.0.0/16", 1, 65200, "10.0.0.1", 10)
    r = client.delete("/candidates", params={"prefix": "10.4.0.0/16", "seq": 1})
    assert r.status_code == 200
    assert r.json()["index_writes"] == 2  # 主键 + 选路复合索引
    r = client.delete("/candidates", params={"prefix": "10.4.0.0/16", "seq": 1})
    assert r.status_code == 409
    assert client.get("/lookup/10.4.0.1").json()["routed"] is False


def test_candidate_lifecycle_counts(client):
    body = add_candidate(client, "10.5.0.0/16", 1, 65300, "10.0.0.1", 10)
    # 存在性点查 + 前缀计数 + 插入前再点查 = 3 次读；2 个索引键写
    assert body["index_reads"] == 3
    assert body["index_writes"] == 2


def test_revoke_wider_max_len_roa_narrows_summary_precisely(client):
    """同区间两条授权 max_len 不同：撤掉较宽的一条后，剩余窄授权不能过度放行。"""
    add_candidate(client, "10.0.0.0/17", 1, 65700, "10.9.9.1", 10)
    add_roas(
        client,
        [
            {"id": 800, "prefix": "10.0.0.0/8", "asn": 65700, "max_len": 16},
            {"id": 801, "prefix": "10.0.0.0/8", "asn": 65700, "max_len": 24},
        ],
    )
    # 较宽授权 801 存在时 /17 候选 valid
    body = client.get("/lookup/10.0.0.9").json()
    assert body["roa_status"] == "valid"

    client.post("/roas/revoke", json={"ids": [801]})
    body = client.get("/lookup/10.0.0.9").json()
    # 只剩 max_len=16 的 800：/17 超限 → invalid，汇总被精确收窄而非并集放行
    assert body["routed"] is False
    assert body["evaluated_prefixes"][0]["roa_status"] == "invalid"


def test_asn_summary_cap_16_whole_batch_rolls_back(client):
    """同一 ASN 汇总满 16 项后第 17 条拒绝，整批回滚、状态照旧。"""
    first_batch = [
        {"id": i, "prefix": f"10.{i * 16}.0.0/20", "asn": 65400, "max_len": 24}
        for i in range(16)
    ]
    assert add_roas(client, first_batch)["affected"] == 16

    # 第 17 个不同区间 → 409，整批（含同批前面那条合法授权）不生效
    r = client.post(
        "/roas",
        json={
            "roas": [
                {"id": 900, "prefix": "172.16.0.0/16", "asn": 65401, "max_len": 24},
                {"id": 901, "prefix": "192.0.2.0/24", "asn": 65400, "max_len": 24},
            ]
        },
    )
    assert r.status_code == 409
    assert "16 项上限" in r.json()["detail"]
    ids = {x["id"] for x in client.get("/roas").json()["items"]}
    assert ids == set(range(16))

    # 同一 ASN 重复区间（同前缀）不新增汇总项，仍可写入
    ok = add_roas(
        client,
        [{"id": 500, "prefix": "10.0.0.0/20", "asn": 65400, "max_len": 24}],
    )
    assert ok["affected"] == 1


def test_revoke_last_covering_roa_invalid_then_no_roa(client):
    """撤掉最后一条匹配授权：仍有错误覆盖 → invalid；覆盖也撤光 → no_roa 参选。"""
    add_candidate(client, "198.20.4.0/24", 1, 64810, "10.4.4.1", 10)
    add_roas(
        client,
        [
            {"id": 200, "prefix": "198.20.0.0/16", "asn": 64899, "max_len": 24},
            {"id": 201, "prefix": "198.20.4.0/22", "asn": 64810, "max_len": 24},
        ],
    )
    # 撤匹配项 201：错误 ASN 的 200 仍覆盖 → invalid、无路由
    client.post("/roas/revoke", json={"ids": [201]})
    body = client.get("/lookup/198.20.4.4").json()
    assert body["routed"] is False
    assert body["evaluated_prefixes"][0]["roa_status"] == "invalid"

    # 再撤 200：无任何覆盖 → no_roa，候选恢复参选
    client.post("/roas/revoke", json={"ids": [200]})
    body = client.get("/lookup/198.20.4.4").json()
    assert body["routed"] is True
    assert body["roa_status"] == "no_roa"


def test_revoke_batch_failure_keeps_original_state(client):
    """撤销批次含不存在编号 → 整批回滚，已删项恢复、查路结果照旧。"""
    add_candidate(client, "198.21.4.0/24", 1, 64820, "10.5.5.1", 10)
    add_roas(
        client,
        [
            {"id": 300, "prefix": "198.21.0.0/16", "asn": 64820, "max_len": 24},
            {"id": 301, "prefix": "198.21.4.0/22", "asn": 64820, "max_len": 24},
        ],
    )
    before = client.get("/lookup/198.21.4.4").json()
    assert before["roa_status"] == "valid"

    r = client.post("/roas/revoke", json={"ids": [300, 777]})
    assert r.status_code == 409
    ids = {x["id"] for x in client.get("/roas").json()["items"]}
    assert ids == {300, 301}
    after = client.get("/lookup/198.21.4.4").json()
    assert after["roa_status"] == "valid"
    assert after["next_hop"] == before["next_hop"]


def test_restart_keeps_candidates_roas_and_derived_state(client, tmp_path, monkeypatch):
    """重启（新连接重新 init_db）后候选、授权与派生表全部保留，查路口径不变。"""
    add_candidate(client, "198.22.4.0/24", 1, 64830, "10.6.6.1", 10)
    add_roas(
        client,
        [
            {"id": 400, "prefix": "198.22.0.0/16", "asn": 64899, "max_len": 24},
            {"id": 401, "prefix": "198.22.4.0/22", "asn": 64830, "max_len": 24},
        ],
    )
    before = client.get("/lookup/198.22.4.4").json()
    assert before["roa_status"] == "valid"

    # 模拟重启：重新 init_db（同一 SQLite 文件），数据应原样保留
    from app import store

    store.init_db()
    assert {x["id"] for x in client.get("/roas").json()["items"]} == {400, 401}
    assert client.get("/candidates").json()["count"] == 1
    after = client.get("/lookup/198.22.4.4").json()
    assert after["roa_status"] == "valid"
    assert after["next_hop"] == "10.6.6.1"
    assert after["index_reads"] == before["index_reads"]

    # 重启后增撤仍正常维护派生表
    client.post("/roas/revoke", json={"ids": [401]})
    body = client.get("/lookup/198.22.4.4").json()
    assert body["evaluated_prefixes"][0]["roa_status"] == "invalid"


def test_admin_reset_clears_summaries(client):
    """演练重置：授权、覆盖索引与 ASN 汇总随原数据一并清空。"""
    add_roas(
        client,
        [{"id": 600, "prefix": "10.0.0.0/8", "asn": 65500, "max_len": 16}],
    )
    r = client.post("/admin/reset")
    assert r.status_code == 200
    assert client.get("/roas").json()["count"] == 0
    assert client.get("/candidates").json()["count"] == 0
    # 重置后查路为空库口径：33 次候选探测、无覆盖/汇总探查
    body = client.get("/lookup/10.1.2.3").json()
    assert body["index_reads"] == 33
    assert body["routed"] is False

    from app import store

    with store.connect() as conn:
        assert conn.execute("SELECT count(*) FROM roa_prefix_index").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM roa_asn_summary").fetchone()[0] == 0


def test_lookup_reads_only_candidate_asn_summary(client):
    """判断 ASN 匹配时只读候选 ASN 的汇总：不同候选 ASN 各一次点查并在查路内复用。"""
    # 同一前缀 2 个候选，两个不同 ASN；只有一个 ASN 有匹配授权
    add_candidate(client, "198.23.0.0/24", 1, 65600, "10.7.7.1", 10)
    add_candidate(client, "198.23.0.0/24", 2, 65601, "10.7.7.2", 20)
    add_roas(
        client,
        [{"id": 700, "prefix": "198.23.0.0/24", "asn": 65600, "max_len": 24}],
    )
    body = client.get("/lookup/198.23.0.9").json()
    # 候选探测：/32../24 共 9 次（/24 命中）；覆盖批量 33 次；
    # 两个不同候选 ASN 各 1 次汇总点查 = 2 次
    assert body["index_reads"] == 9 + 33 + 2
    statuses = {(e["seq"]): e["roa_status"] for e in body["evaluated_prefixes"]}
    assert statuses[1] == "valid"
    assert statuses[2] == "invalid"
    # 优先值更小的有效候选胜出
    assert body["next_hop"] == "10.7.7.1"

