"""IPv4 前缀工具与 RPKI 覆盖授权判定。"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterator

MAX_PREFIX_LEN = 32


class ValidationError(ValueError):
    """输入校验失败，路由层翻译成 422 之外的业务 400。"""


def parse_v4_network(value: str) -> tuple[str, int]:
    """解析 IPv4 前缀并强制规范化（主机位清零），返回 (规范化前缀, 长度)。"""
    try:
        net = ipaddress.IPv4Network(value, strict=False)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValidationError(f"非法 IPv4 前缀: {value!r}") from exc
    return str(net.network_address), net.prefixlen


def parse_v4_address(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValidationError(f"非法 IPv4 地址: {value!r}") from exc


def lpm_prefixes(ip: str) -> Iterator[tuple[str, int]]:
    """目的 IP 的 /32 → /0 全部可能前缀（网络地址形式），共 33 个。"""
    addr = ipaddress.IPv4Address(ip)
    for length in range(MAX_PREFIX_LEN, -1, -1):
        net = ipaddress.IPv4Network((addr, length), strict=False)
        yield str(net.network_address), length


def candidate_status(
    candidate_network: str,
    candidate_len: int,
    covered: bool,
    asn_summary_items: list[dict] | None,
) -> tuple[bool, str]:
    """基于覆盖索引与候选 ASN 汇总的 RPKI 判定（查路不读单条授权）。

    - covered=False：不存在任何覆盖授权 → 照常参与（no_roa）；
    - covered=True 且本候选 ASN 的汇总中存在一项区间完整包住候选前缀，
      且该项的某条引用满足 授权前缀长度 <= 候选长度 <= 该引用 max_len → valid；
    - 其余情况 invalid，不参与选路。
    每条引用保留各自 max_len，因此撤销较宽授权后不会被剩余窄授权过度放行。
    ASN 0（AS0）按普通来源 ASN 处理，仅 ASN=0 的候选能读到 AS0 的汇总。
    """
    if not covered:
        return True, "no_roa"
    cand_net = ipaddress.IPv4Network((candidate_network, candidate_len), strict=False)
    cand_start = int(cand_net.network_address)
    cand_end = int(cand_net.broadcast_address)
    if asn_summary_items:
        for item in asn_summary_items:
            if item["start"] <= cand_start and cand_end <= item["end"]:
                if item["min_len"] <= candidate_len and any(
                    candidate_len <= ref_max for _ref_id, ref_max in item["refs"]
                ):
                    return True, "valid"
    return False, "invalid"
