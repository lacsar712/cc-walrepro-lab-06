# -*- coding: utf-8 -*-
"""预写日志内核：段头解析、检查点、撕裂页、崩溃重放与复原校验。

磁盘段布局（WAL1）：
段头 32 字节 = 4 字节标记 WAL1 + 24 字节字段 + 4 字节校验和。
字段依次为：版本 u16、页宽 u16、段号 u32、起始日志号 u64、记录条数 u16、标志 u16、填充 u32。
校验和覆盖前 28 字节。
每条记录：种类 u8、日志号 u64、事务号 u32、页号 u32、负载长度 u16、负载、校验和 u32。
种类：1 开始，2 插入，3 更新，4 提交，5 中止，6 检查点，7 整页映像。
检查点负载 9 字节：重做起点 u64 + 模糊标记 u8。
整页映像长度必须等于页宽；前 8 字节与后半起点 8 字节各是一个日志号，不一致即撕裂页。

未提交锁：崩溃重放详情、脏页策略、升正放行三处共用同一把锁。崩溃时仍打开的事务
整笔拒绝安装，相关页以未提交影子态留在重放详情里；主从两侧争用同一开放事务时，
安装主行互相覆盖前先过锁，映像计数只增一次。
"""
from __future__ import annotations

import struct
import threading
import zlib
from typing import Any

MAGIC = b"WAL1"
VERSION = 1
MIN_PAGE = 32
MAX_PAGE = 8192
HEADER_BODY = 28
HEADER_LEN = 32
REC_FIXED = 19

REC_BEGIN = 1
REC_INSERT = 2
REC_UPDATE = 3
REC_COMMIT = 4
REC_ABORT = 5
REC_CHECKPOINT = 6
REC_PAGE = 7

REC_NAMES = {
    REC_BEGIN: "开始",
    REC_INSERT: "插入",
    REC_UPDATE: "更新",
    REC_COMMIT: "提交",
    REC_ABORT: "中止",
    REC_CHECKPOINT: "检查点",
    REC_PAGE: "整页映像",
}

TXN_OPS = {REC_BEGIN, REC_INSERT, REC_UPDATE, REC_PAGE, REC_COMMIT, REC_ABORT}
DATA_OPS = {REC_INSERT, REC_UPDATE, REC_PAGE}

TXN_UNSEEN = "未见"
TXN_OPEN = "打开"
TXN_COMMITTED = "已提交"
TXN_ABORTED = "已中止"

PAGE_INSTALLED = "已安装"
PAGE_INSTALLABLE = "可安装"
PAGE_UNCOMMITTED = "未提交"
PAGE_ABORTED = "已中止"
PAGE_TORN = "撕裂"

# 未提交锁：崩溃重放详情、脏页策略、升正放行三处共用同一把锁。
# 主从两侧同时送去安装同一开放事务时，锁保证映像计数只增一次、且开放事务永不安装。
_INSTALL_LOCK = threading.RLock()
LOCK_NOTE = "未提交锁"
REPORT_PAGE_LIMIT = 64


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _fail(reason: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "失败", "reason": reason}
    out.update(extra)
    return out


def _ok(**kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "成功"}
    out.update(kw)
    return out


def is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def layout_notes() -> list[str]:
    return [
        "段头共 32 字节：标记 WAL1、版本、页宽、段号、起始日志号、记录条数、标志与填充，末 4 字节是前 28 字节的校验和。",
        "记录种类：1 开始，2 插入，3 更新，4 提交，5 中止，6 检查点，7 整页映像。",
        "检查点负载给出重做起点。模糊标记为 1 时，起点之后的整页可能只落下一半。",
        "整页映像按页宽切开，两半各写一个日志号。两半不同就是撕裂页，重放不会把该页装进复原映像。",
        "重放只安装已提交事务中、日志号不早于重做起点的插入、更新和完好整页。",
        "已中止的事务整笔跳过；崩溃时仍未提交的事务也不安装。",
        "未提交锁：崩溃重放详情、脏页策略、升正放行三处共用同一把锁，未提交事务的页一律拒绝装进复原映像。",
        "同一段里日志号必须逐条加一。跳号记成缺口，复原校验不会放行升正。",
    ]


def decode_hex(text: str) -> dict[str, Any]:
    try:
        if text is None or not str(text).strip():
            return _fail("十六进制为空")
        cleaned = "".join(str(text).split())
        return _ok(data=bytes.fromhex(cleaned))
    except ValueError:
        return _fail("十六进制无法解码")
    except Exception as exc:
        return _fail("十六进制解码异常：" + str(exc))


def pack_header(seg_no: int, start_lsn: int, page_size: int, record_count: int, flags: int = 0) -> bytes:
    raw = MAGIC + struct.pack(">HHIQHHI", VERSION, page_size, int(seg_no), int(start_lsn), int(record_count), int(flags), 0)
    if len(raw) != HEADER_BODY:
        raise ValueError("段头长度异常")
    return raw + struct.pack(">I", crc32(raw))


def pack_record(rec_type: int, lsn: int, txn_id: int, page_no: int, payload: bytes) -> bytes:
    blob = payload or b""
    if len(blob) > 65535:
        raise ValueError("负载过长")
    body = struct.pack(">BQIIH", int(rec_type), int(lsn), int(txn_id), int(page_no), len(blob)) + blob
    return body + struct.pack(">I", crc32(body))


def pack_page_image(page_size: int, half_a: int, half_b: int) -> bytes:
    if page_size < 16:
        raise ValueError("页宽不足以写下两半日志号")
    buf = bytearray(page_size)
    struct.pack_into(">Q", buf, 0, int(half_a) & 0xFFFFFFFFFFFFFFFF)
    struct.pack_into(">Q", buf, page_size // 2, int(half_b) & 0xFFFFFFFFFFFFFFFF)
    return bytes(buf)


def pack_checkpoint_payload(redo_lsn: int, fuzzy: int) -> bytes:
    return struct.pack(">QB", int(redo_lsn), 1 if fuzzy else 0)


def build_segment(seg_no: int, start_lsn: int, page_size: int, records: list[tuple], flags: int = 0) -> bytes:
    blobs = [pack_record(*rec) for rec in records]
    return pack_header(seg_no, start_lsn, page_size, len(blobs), flags) + b"".join(blobs)


def parse_header(data: bytes) -> dict[str, Any]:
    try:
        if data is None:
            return _fail("空输入")
        if not isinstance(data, (bytes, bytearray)):
            return _fail("输入不是字节序列")
        raw = bytes(data)
        if len(raw) == 0:
            return _fail("空段，无法读取段头")
        if len(raw) < HEADER_LEN:
            return _fail("截断：段头需要 32 字节，实际 " + str(len(raw)))
        if raw[:4] != MAGIC:
            return _fail("段头标记不符，拒绝按预写日志解析", got_hex=raw[:4].hex())
        version, page_size, seg_no, start_lsn, record_count, flags, _pad = struct.unpack(">HHIQHHI", raw[4:28])
        hdr_crc = struct.unpack(">I", raw[28:32])[0]
        expect = crc32(raw[:28])
        if expect != hdr_crc:
            return _fail("段头校验和不符", expect_crc=expect, got_crc=hdr_crc)
        if version != VERSION:
            return _fail("不支持的段版本 " + str(version))
        if (not is_power_of_two(page_size)) or page_size < MIN_PAGE or page_size > MAX_PAGE:
            return _fail("页宽非法：" + str(page_size))
        return _ok(
            version=version,
            page_size=page_size,
            seg_no=seg_no,
            start_lsn=start_lsn,
            record_count=record_count,
            flags=flags,
        )
    except struct.error:
        return _fail("段头字段损坏")
    except Exception as exc:
        return _fail("段头解析异常：" + str(exc))


def parse_records(data: bytes, record_count: int) -> dict[str, Any]:
    offset = HEADER_LEN
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    truncated = False
    raw = bytes(data)
    while offset < len(raw):
        if len(records) >= record_count:
            errors.append("段尾另有 " + str(len(raw) - offset) + " 字节未在段头声明")
            break
        remain = len(raw) - offset
        if remain < REC_FIXED + 4:
            truncated = True
            errors.append("截断：偏移 " + str(offset) + " 处记录头不完整")
            break
        try:
            rec_type, lsn, txn_id, page_no, plen = struct.unpack(">BQIIH", raw[offset:offset + REC_FIXED])
        except struct.error:
            truncated = True
            errors.append("记录头损坏")
            break
        total = REC_FIXED + plen + 4
        if remain < total:
            truncated = True
            errors.append("截断：记录声明负载 " + str(plen) + " 字节但段尾不足")
            break
        body = raw[offset:offset + REC_FIXED + plen]
        got_crc = struct.unpack(">I", raw[offset + REC_FIXED + plen:offset + total])[0]
        expect = crc32(body)
        payload = bytes(raw[offset + REC_FIXED:offset + REC_FIXED + plen])
        rec: dict[str, Any] = {
            "rec_type": rec_type,
            "type_name": REC_NAMES.get(rec_type, "未知"),
            "lsn": lsn,
            "txn_id": txn_id,
            "page_no": page_no,
            "payload_len": plen,
            "payload": payload,
            "crc_ok": expect == got_crc,
        }
        if expect != got_crc:
            rec["crc_error"] = True
            errors.append("校验坏：日志号 " + str(lsn) + " 的记录校验和不符")
        if rec_type not in REC_NAMES:
            rec["unknown"] = True
            errors.append("未知记录种类 " + str(rec_type) + " @日志号 " + str(lsn))
        records.append(rec)
        offset += total
    if not truncated and len(records) < record_count:
        truncated = True
        errors.append("截断：段头声明 " + str(record_count) + " 条，只解析到 " + str(len(records)) + " 条")
    return {"records": records, "errors": errors, "truncated": truncated, "end_offset": offset}


def inspect_page_image(payload: bytes, page_size: int) -> dict[str, Any]:
    blob = payload or b""
    if page_size < 16:
        return {"torn": True, "reason": "页宽不足以容纳两半日志号", "gap": 0}
    if len(blob) < 16:
        return {"torn": True, "reason": "整页映像过短，两半日志号读不出", "gap": 0}
    if len(blob) != page_size:
        return {
            "torn": True,
            "reason": "整页映像长度 " + str(len(blob)) + " 与页宽 " + str(page_size) + " 不符",
            "gap": abs(len(blob) - page_size),
        }
    half_a = struct.unpack(">Q", blob[:8])[0]
    mid = page_size // 2
    half_b = struct.unpack(">Q", blob[mid:mid + 8])[0]
    if half_a != half_b:
        gap = abs(int(half_a) - int(half_b))
        return {
            "torn": True,
            "half_a": half_a,
            "half_b": half_b,
            "gap": gap,
            "reason": "撕裂页：前半日志号 " + str(half_a) + " 与后半 " + str(half_b) + " 不一致",
        }
    return {"torn": False, "half_a": half_a, "half_b": half_b, "gap": 0, "reason": "两半日志号一致"}


def parse_checkpoint_payload(payload: bytes) -> dict[str, Any]:
    blob = payload or b""
    if len(blob) < 9:
        return _fail("检查点负载不足 9 字节")
    try:
        redo, fuzzy = struct.unpack(">QB", blob[:9])
    except struct.error:
        return _fail("检查点负载损坏")
    return _ok(redo_lsn=int(redo), fuzzy=bool(fuzzy))


def _public_record(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "rec_type": rec["rec_type"],
        "type_name": rec["type_name"],
        "lsn": rec["lsn"],
        "txn_id": rec["txn_id"],
        "page_no": rec["page_no"],
        "payload_len": rec["payload_len"],
        "payload_hex": (rec.get("payload") or b"")[:24].hex(),
        "crc_ok": rec.get("crc_ok"),
        "page_info": rec.get("page_info"),
        "checkpoint": rec.get("checkpoint"),
        "gap": bool(rec.get("gap")),
    }


def parse_segment(data: bytes) -> dict[str, Any]:
    try:
        header = parse_header(data)
        if header.get("status") != "成功":
            return header
        body = parse_records(data, int(header["record_count"]))
        records = body["records"]
        errors = list(body["errors"])
        prev = None
        for rec in records:
            rec["page_size"] = header["page_size"]
            if not rec.get("crc_ok"):
                continue
            if prev is not None and rec["lsn"] <= prev:
                errors.append("日志号回退：" + str(rec["lsn"]) + " 不大于 " + str(prev))
                rec["order_bad"] = True
            elif prev is not None and rec["lsn"] != prev + 1:
                errors.append("缺口：日志号从 " + str(prev) + " 跳到 " + str(rec["lsn"]))
                rec["gap"] = True
            prev = rec["lsn"]
        torns: list[dict[str, Any]] = []
        checkpoints: list[dict[str, Any]] = []
        for rec in records:
            if not rec.get("crc_ok"):
                continue
            if rec["rec_type"] == REC_PAGE:
                info = inspect_page_image(rec["payload"], int(header["page_size"]))
                info["lsn"] = rec["lsn"]
                info["page_no"] = rec["page_no"]
                info["txn_id"] = rec["txn_id"]
                rec["page_info"] = info
                if info.get("torn"):
                    torns.append(info)
            elif rec["rec_type"] == REC_CHECKPOINT:
                ck = parse_checkpoint_payload(rec["payload"])
                ck["lsn"] = rec["lsn"]
                rec["checkpoint"] = {k: v for k, v in ck.items()}
                if ck.get("status") == "成功":
                    checkpoints.append(ck)
                else:
                    errors.append(str(ck.get("reason") or "检查点负载损坏"))
        status = "成功"
        if body["truncated"]:
            status = "截断"
        elif any(not r.get("crc_ok") for r in records):
            status = "校验坏"
        elif torns:
            status = "撕裂"
        elif any("缺口" in e for e in errors):
            status = "缺口"
        return {
            "status": status,
            "reason": "；".join(errors),
            "header": {
                "version": header["version"],
                "page_size": header["page_size"],
                "seg_no": header["seg_no"],
                "start_lsn": header["start_lsn"],
                "record_count": header["record_count"],
                "flags": header["flags"],
            },
            "records": [_public_record(r) for r in records],
            "_raw_records": records,
            "torn_pages": torns,
            "checkpoints": checkpoints,
            "errors": errors,
            "truncated": body["truncated"],
        }
    except Exception as exc:
        return _fail("解析异常：" + str(exc))


def parse_segment_public(data: bytes) -> dict[str, Any]:
    parsed = parse_segment(data)
    parsed.pop("_raw_records", None)
    return parsed


def checkpoint_view(data: bytes) -> dict[str, Any]:
    parsed = parse_segment_public(data)
    if parsed.get("status") == "失败" and "header" not in parsed:
        return parsed
    found = parsed.get("checkpoints") or []
    if not found:
        return _fail("段内没有可用的检查点记录", parse_status=parsed.get("status"), reason_from_parse=parsed.get("reason"))
    latest = max(found, key=lambda item: item.get("lsn") or 0)
    return _ok(
        checkpoints=found,
        chosen=latest,
        parse_status=parsed.get("status"),
        note="取日志号最大的一条检查点作为重做起点",
    )


def _page_policy(rec: dict[str, Any], page_shadow: dict[int, dict[str, Any]]) -> dict[str, Any]:
    """脏页策略：一张页能否装进复原映像，先过未提交锁再看撕裂。

    页级影子集合与重放详情同源：任一未提交/已中止事务碰过该页，整页就是影子页，永远不可安装；
    存活事务的页才按撕裂结论。
    """
    page_no = int(rec["page_no"])
    txn_id = int(rec["txn_id"])
    base = {
        "page_no": page_no,
        "lsn": rec.get("lsn"),
        "txn_id": txn_id,
        "lock": LOCK_NOTE,
    }
    shadow = page_shadow.get(page_no)
    if shadow is not None:
        return dict(
            base,
            installed=False,
            installable=False,
            state=shadow.get("state"),
            torn=False,
            reason=str(shadow.get("refuse_reason") or "未提交影子页，拒绝安装"),
        )
    info = rec.get("page_info") or {"torn": False, "reason": "整页映像两半一致"}
    if info.get("torn"):
        return dict(
            base,
            installed=False,
            installable=False,
            state=PAGE_TORN,
            torn=True,
            gap=info.get("gap") or 0,
            half_a=info.get("half_a"),
            half_b=info.get("half_b"),
            reason=str(info.get("reason") or "撕裂页"),
        )
    return dict(
        base,
        installed=False,
        installable=True,
        state=PAGE_INSTALLABLE,
        torn=False,
        gap=info.get("gap") or 0,
        half_a=info.get("half_a"),
        half_b=info.get("half_b"),
        reason="两半日志号一致，可安装",
    )


def torn_view(data: bytes) -> dict[str, Any]:
    parsed = parse_segment(data)
    if parsed.get("status") == "失败" and "header" not in parsed:
        return parsed
    torns = parsed.get("torn_pages") or []
    all_recs = parsed.get("_raw_records") or []
    txns = _scan_transactions(all_recs, 0)
    page_shadow = _shadow_pages(all_recs, txns, 0)
    pages = [_page_policy(rec, page_shadow) for rec in parsed.get("records") or [] if rec.get("rec_type") == REC_PAGE]
    if not pages and parsed.get("status") == "失败":
        return parsed
    uncommitted = [p for p in pages if p.get("state") == PAGE_UNCOMMITTED]
    installable = [p for p in pages if p.get("installable")]
    if uncommitted:
        policy_status = "未提交"
        reason = "有 " + str(len(uncommitted)) + " 张未提交影子页，脏页策略拒绝安装"
    elif torns:
        policy_status = "撕裂"
        reason = "发现撕裂页，脏页策略拒绝安装"
    else:
        policy_status = "完好"
        reason = "整页映像两半一致，可安装"
    return {
        "status": policy_status,
        "reason": reason,
        "torn_pages": torns,
        "page_images": pages,
        "installable_pages": installable,
        "installable_count": len(installable),
        "uncommitted_pages": uncommitted,
        "uncommitted_count": len(uncommitted),
        "installable": bool(pages) and not uncommitted and not torns,
        "lock": LOCK_NOTE,
        "parse_status": parsed.get("status"),
    }


def select_checkpoint(parsed_list: list[dict[str, Any]]) -> dict[str, Any]:
    found: list[dict[str, Any]] = []
    max_lsn = 0
    for parsed in parsed_list:
        for rec in parsed.get("_raw_records") or []:
            if rec.get("crc_ok") and int(rec["lsn"]) > max_lsn:
                max_lsn = int(rec["lsn"])
        for ck in parsed.get("checkpoints") or []:
            if ck.get("status") == "成功":
                found.append(ck)
    if not found:
        return {
            "status": "成功",
            "redo_lsn": 0,
            "fuzzy": True,
            "source": "没有检查点，从日志号 0 起重放",
            "max_lsn": max_lsn,
        }
    found.sort(key=lambda item: item.get("lsn") or 0)
    best = found[-1]
    if int(best["redo_lsn"]) > max_lsn:
        return _fail(
            "检查点重做起点超出段内最大日志号",
            redo_lsn=int(best["redo_lsn"]),
            max_lsn=max_lsn,
            fuzzy=best.get("fuzzy"),
            lsn=best.get("lsn"),
        )
    return {
        "status": "成功",
        "redo_lsn": int(best["redo_lsn"]),
        "fuzzy": bool(best.get("fuzzy")),
        "lsn": best.get("lsn"),
        "source": "取日志号最大的检查点",
        "max_lsn": max_lsn,
    }


def _install_page(pages: dict[int, dict[str, Any]], rec: dict[str, Any], op_name: str, txn_id: int) -> dict[str, Any]:
    page_no = int(rec["page_no"])
    current = pages.get(page_no)
    if current and current.get("torn"):
        return {"ok": False, "why": "目标页已撕裂，拒绝覆盖", "page_no": page_no, "lsn": rec["lsn"]}
    if rec["rec_type"] == REC_PAGE:
        info = inspect_page_image(rec.get("payload") or b"", int(rec.get("page_size") or 0))
        if info.get("torn"):
            pages[page_no] = {
                "page_no": page_no,
                "lsn": rec["lsn"],
                "torn": True,
                "installed": False,
                "gap": info.get("gap") or 0,
                "reason": info.get("reason"),
            }
            return {"ok": False, "why": info.get("reason"), "page_no": page_no, "lsn": rec["lsn"], "torn": info}
        pages[page_no] = {
            "page_no": page_no,
            "lsn": rec["lsn"],
            "torn": False,
            "installed": True,
            "op": op_name,
            "image_lsn": info.get("half_a"),
            "txn_id": txn_id,
        }
        return {"ok": True, "page_no": page_no, "lsn": rec["lsn"], "op": op_name}
    pages[page_no] = {
        "page_no": page_no,
        "lsn": rec["lsn"],
        "torn": False,
        "installed": True,
        "op": op_name,
        "preview": (rec.get("payload") or b"")[:16].hex(),
        "txn_id": txn_id,
    }
    return {"ok": True, "page_no": page_no, "lsn": rec["lsn"], "op": op_name}


def _scan_transactions(all_recs: list[dict[str, Any]], redo: int) -> dict[int, dict[str, Any]]:
    """前向扫描重做窗口内的事务，得到每个事务的最终态与提交日志号。

    已中止的事务整笔丢弃后续写入；提交把事务定格为已提交。
    崩溃时仍停在“打开”态的事务就是未提交事务，整笔不安装。
    """
    txns: dict[int, dict[str, Any]] = {}
    for rec in all_recs:
        if not rec.get("crc_ok") or rec.get("unknown"):
            continue
        if int(rec["lsn"]) < redo:
            continue
        kind = rec["rec_type"]
        if kind not in TXN_OPS:
            continue
        txn = int(rec["txn_id"])
        slot = txns.setdefault(txn, {"state": TXN_UNSEEN, "ops": [], "commit_lsn": None})
        if kind == REC_ABORT:
            slot["state"] = TXN_ABORTED
            slot["ops"].append(rec)
            continue
        if slot["state"] == TXN_ABORTED:
            continue
        if kind == REC_BEGIN:
            slot["state"] = TXN_OPEN
            slot["ops"].append(rec)
        elif kind in DATA_OPS:
            if slot["state"] == TXN_UNSEEN:
                slot["state"] = TXN_OPEN
            slot["ops"].append(rec)
        elif kind == REC_COMMIT:
            slot["state"] = TXN_COMMITTED
            slot["commit_lsn"] = int(rec["lsn"])
            slot["ops"].append(rec)
    return txns


def _shadow_reason(txn_id: int, state: str, page_no: int) -> str:
    if state == TXN_OPEN:
        return "事务 " + str(txn_id) + " 崩溃时仍打开，页 " + str(page_no) + " 是未提交影子页，拒绝安装"
    return "事务 " + str(txn_id) + " 已中止，页 " + str(page_no) + " 是影子页，拒绝安装"


def _shadow_pages(all_recs: list[dict[str, Any]], txns: dict[int, dict[str, Any]], redo: int) -> dict[int, dict[str, Any]]:
    """重做窗口内被未提交/已中止事务碰过的页：影子页，永不安装。

    影子页不携带负载，只留日志号与拒因，避免未提交页灌入时撑大内存。
    """
    shadow: dict[int, dict[str, Any]] = {}
    for rec in all_recs:
        if not rec.get("crc_ok") or rec.get("unknown"):
            continue
        if int(rec["lsn"]) < redo:
            continue
        if rec["rec_type"] not in DATA_OPS:
            continue
        txn = int(rec["txn_id"])
        state = (txns.get(txn) or {}).get("state")
        if state not in (TXN_OPEN, TXN_ABORTED):
            continue
        page_no = int(rec["page_no"])
        row = shadow.get(page_no)
        if row is None:
            badge = PAGE_UNCOMMITTED if state == TXN_OPEN else PAGE_ABORTED
            row = {
                "page_no": page_no,
                "txn_id": txn,
                "state": badge,
                "installed": False,
                "installable": False,
                "lsn": int(rec["lsn"]),
                "op": REC_NAMES.get(rec["rec_type"], "写入"),
                "refuse_reason": _shadow_reason(txn, state, page_no),
                "lock": LOCK_NOTE,
            }
            shadow[page_no] = row
        else:
            row["lsn"] = max(int(row["lsn"]), int(rec["lsn"]))
    return shadow


def _txn_detail(txn_id: int, slot: dict[str, Any]) -> dict[str, Any]:
    state = str(slot.get("state") or TXN_UNSEEN)
    data_pages = sorted({int(rec["page_no"]) for rec in slot.get("ops") or [] if rec["rec_type"] in DATA_OPS})
    begin_lsn = None
    for rec in slot.get("ops") or []:
        if rec["rec_type"] == REC_BEGIN:
            begin_lsn = int(rec["lsn"])
            break
    if state == TXN_OPEN:
        badge = PAGE_UNCOMMITTED
        verdict = "崩溃时仍打开，整笔不安装；相关页保持未提交影子态"
        refuse = True
    elif state == TXN_ABORTED:
        badge = PAGE_ABORTED
        verdict = "已中止，整笔不安装；相关页保持影子态"
        refuse = True
    elif state == TXN_COMMITTED:
        badge = PAGE_INSTALLED
        verdict = "已提交，重做窗口内的写入可安装"
        refuse = False
    else:
        badge = TXN_UNSEEN
        verdict = "重做窗口内没有可安装写入"
        refuse = False
    return {
        "txn_id": txn_id,
        "state": state,
        "page_state": badge,
        "begin_lsn": begin_lsn,
        "commit_lsn": slot.get("commit_lsn"),
        "pages": data_pages,
        "verdict": verdict,
        "refuse": refuse,
        "lock": LOCK_NOTE,
    }


def _install_detail(pages: dict[int, dict[str, Any]], shadow: dict[int, dict[str, Any]],
                    blocked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for page_no, info in sorted(pages.items()):
        if info.get("torn"):
            continue
        rows.append({
            "page_no": page_no,
            "lsn": info.get("lsn"),
            "txn_id": info.get("txn_id"),
            "op": info.get("op"),
            "state": PAGE_INSTALLED,
            "installed": True,
            "installable": True,
            "refuse_reason": "",
            "lock": LOCK_NOTE,
        })
    for page_no, info in sorted(shadow.items()):
        rows.append({
            "page_no": page_no,
            "lsn": info.get("lsn"),
            "txn_id": info.get("txn_id"),
            "op": info.get("op"),
            "state": info.get("state"),
            "installed": False,
            "installable": False,
            "refuse_reason": info.get("refuse_reason"),
            "lock": LOCK_NOTE,
        })
    for item in blocked:
        rows.append({
            "page_no": item.get("page_no"),
            "lsn": item.get("lsn"),
            "txn_id": None,
            "op": None,
            "state": PAGE_TORN,
            "installed": False,
            "installable": False,
            "refuse_reason": item.get("why"),
            "lock": LOCK_NOTE,
        })
    rows.sort(key=lambda row: (row["page_no"] is None, row["page_no"] or 0, row["lsn"] or 0))
    return rows


def _page_ledger(pages: dict[int, dict[str, Any]], shadow: dict[int, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """页账：每张页一行，与重放主行（页映像）逐页对齐。

    已装页 private_images=1，影子页 private_images=0 且 shadow=True；
    影子页不得充当正式映像，账实以此对齐。
    """
    ledger: dict[str, dict[str, Any]] = {}
    for page_no, info in pages.items():
        if info.get("torn"):
            continue
        ledger[str(page_no)] = (int(info.get("lsn") or 0), False, int(info.get("txn_id") or 0), PAGE_INSTALLED)
    for page_no, info in shadow.items():
        ledger[str(page_no)] = (int(info.get("lsn") or 0), True, int(info.get("txn_id") or 0), info.get("state"))
    return {
        key: {
            "page_no": int(key),
            "lsn": value[0],
            "txn_id": value[2],
            "state": value[3],
            "installed": not value[1],
            "installable": not value[1],
            "private_images": 0 if value[1] else 1,
            "shadow": value[1],
        }
        for key, value in ledger.items()
    }


def replay_segments(blobs: list[bytes]) -> dict[str, Any]:
    try:
        if not blobs:
            return _fail("没有可重放的日志段", applied=[], skipped=[], blocked=[], torn_pages=[], pages={})
        parsed_list: list[dict[str, Any]] = []
        for index, blob in enumerate(blobs):
            raw = blob if isinstance(blob, (bytes, bytearray)) else b""
            parsed = parse_segment(bytes(raw))
            parsed["ordinal"] = index
            parsed_list.append(parsed)
            if parsed.get("status") == "失败" and not parsed.get("_raw_records"):
                return {
                    "status": "失败",
                    "reason": "第 " + str(index + 1) + " 段无法解析：" + str(parsed.get("reason")),
                    "applied": [],
                    "skipped": [],
                    "blocked": [],
                    "torn_pages": [],
                    "pages": {},
                    "checkpoint": None,
                    "applied_count": 0,
                    "skipped_count": 0,
                    "final_lsn": None,
                }
        seg_nos = []
        for parsed in parsed_list:
            header = parsed.get("header") or {}
            if "seg_no" in header:
                seg_nos.append(header["seg_no"])
        if seg_nos != sorted(seg_nos) or len(seg_nos) != len(set(seg_nos)):
            return _fail("日志段序号必须严格递增且不重复", seg_nos=seg_nos, applied=[], skipped=[], blocked=[], torn_pages=[], pages={})
        chosen = select_checkpoint(parsed_list)
        if chosen.get("status") != "成功":
            return {
                "status": "失败",
                "reason": chosen.get("reason"),
                "applied": [],
                "skipped": [],
                "blocked": [],
                "torn_pages": [],
                "pages": {},
                "checkpoint": chosen,
                "applied_count": 0,
                "skipped_count": 0,
                "final_lsn": None,
                "redo_lsn": chosen.get("redo_lsn"),
            }
        redo = int(chosen["redo_lsn"])
        all_recs: list[dict[str, Any]] = []
        for parsed in parsed_list:
            all_recs.extend(parsed.get("_raw_records") or [])
        all_recs.sort(key=lambda rec: int(rec["lsn"]))
        skipped: list[dict[str, Any]] = []
        txns = _scan_transactions(all_recs, redo)
        for rec in all_recs:
            if not rec.get("crc_ok") or rec.get("unknown"):
                skipped.append({"lsn": rec["lsn"], "why": "校验坏或种类未知"})
                continue
            if int(rec["lsn"]) < redo:
                skipped.append({"lsn": rec["lsn"], "why": "早于检查点重做起点"})
                continue
            kind = rec["rec_type"]
            if kind == REC_CHECKPOINT:
                skipped.append({"lsn": rec["lsn"], "why": "检查点记录本身不改页"})
                continue
            if kind not in TXN_OPS:
                skipped.append({"lsn": rec["lsn"], "why": "不参与重放"})
                continue
        shadow = _shadow_pages(all_recs, txns, redo)
        # 未提交锁：安装阶段串行；影子页不在可安装集合里，开放事务永远进不了映像。
        with _INSTALL_LOCK:
            committed = [(tid, slot) for tid, slot in txns.items() if slot["state"] == TXN_COMMITTED]
            committed.sort(key=lambda item: item[1]["commit_lsn"] or 0)
            pages: dict[int, dict[str, Any]] = {}
            applied: list[dict[str, Any]] = []
            blocked: list[dict[str, Any]] = []
            torn_pages: list[dict[str, Any]] = []
            for tid, slot in committed:
                for rec in slot["ops"]:
                    if rec["rec_type"] not in DATA_OPS:
                        continue
                    page_no = int(rec["page_no"])
                    if page_no in shadow:
                        blocked.append({
                            "lsn": rec["lsn"],
                            "page_no": page_no,
                            "why": shadow[page_no]["refuse_reason"],
                        })
                        continue
                    planted = _install_page(pages, rec, REC_NAMES.get(rec["rec_type"], "写入"), tid)
                    if planted.get("ok"):
                        applied.append({
                            "lsn": planted["lsn"],
                            "page_no": planted["page_no"],
                            "op": planted.get("op"),
                            "txn_id": tid,
                        })
                    else:
                        blocked.append({"lsn": planted.get("lsn"), "page_no": planted.get("page_no"), "why": planted.get("why")})
                        if planted.get("torn"):
                            info = dict(planted["torn"])
                            info["page_no"] = planted.get("page_no")
                            info["lsn"] = planted.get("lsn")
                            info["txn_id"] = tid
                            torn_pages.append(info)
        for tid, slot in txns.items():
            if slot["state"] == TXN_ABORTED:
                for rec in slot["ops"]:
                    skipped.append({"lsn": rec["lsn"], "why": "事务 " + str(tid) + " 已中止"})
            elif slot["state"] == TXN_OPEN:
                for rec in slot["ops"]:
                    skipped.append({"lsn": rec["lsn"], "why": "事务 " + str(tid) + " 崩溃时仍打开，不安装"})
        txn_detail = [_txn_detail(tid, slot) for tid, slot in txns.items()]
        uncommitted = [row for row in txn_detail if row["state"] == TXN_OPEN]
        body_detail = _install_detail(pages, shadow, blocked)
        ledger = _page_ledger(pages, shadow)
        window = [rec for rec in all_recs if rec.get("crc_ok") and int(rec["lsn"]) >= redo]
        gap_notes: list[str] = []
        for left, right in zip(window, window[1:]):
            if int(right["lsn"]) != int(left["lsn"]) + 1:
                gap_notes.append("缺口：日志号从 " + str(left["lsn"]) + " 跳到 " + str(right["lsn"]))
        status = "成功"
        reason_parts: list[str] = []
        if torn_pages:
            status = "撕裂"
            reason_parts.append("发现 " + str(len(torn_pages)) + " 页撕裂")
        if gap_notes:
            if status == "成功":
                status = "缺口"
            reason_parts.extend(gap_notes)
        if any(parsed.get("truncated") for parsed in parsed_list):
            if status == "成功":
                status = "截断"
            reason_parts.append("存在截断段")
        if any(parsed.get("status") == "校验坏" for parsed in parsed_list):
            if status == "成功":
                status = "校验坏"
            reason_parts.append("存在校验失败的记录")
        if uncommitted:
            if status == "成功":
                status = "未提交"
            reason_parts.append("有 " + str(len(uncommitted)) + " 笔事务崩溃时仍打开，相关页拒绝安装")
        final_lsn = max((int(item["lsn"]) for item in applied), default=redo)
        page_view = {str(k): v for k, v in pages.items()}
        result = {
            "status": status,
            "reason": "；".join(reason_parts),
            "checkpoint": chosen,
            "applied": applied,
            "skipped": skipped,
            "blocked": blocked,
            "torn_pages": torn_pages,
            "pages": page_view,
            "applied_count": len(applied),
            "skipped_count": len(skipped),
            "final_lsn": final_lsn,
            "redo_lsn": redo,
            "detail": body_detail[:REPORT_PAGE_LIMIT],
            "detail_count": len(body_detail),
            "transactions": txn_detail[:REPORT_PAGE_LIMIT],
            "uncommitted": uncommitted[:REPORT_PAGE_LIMIT],
            "uncommitted_count": len(uncommitted),
            "shadow_pages": {k: v for k, v in list(shadow.items())[:REPORT_PAGE_LIMIT]},
            "shadow_count": len(shadow),
            "primary_rows": [dict(row, replica="主") for row in body_detail[:REPORT_PAGE_LIMIT]],
            "standby_rows": [dict(row, replica="从") for row in body_detail[:REPORT_PAGE_LIMIT]],
            "primary_count": len(pages),
            "standby_count": len(pages),
            "image_count": len(pages),
            "page_ledger": ledger,
            "lock": LOCK_NOTE,
        }
        result["narrative"] = narrate(result)
        return result
    except Exception as exc:
        return _fail("重放异常：" + str(exc), applied=[], skipped=[], blocked=[], torn_pages=[], pages={})


def narrate(rep: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    ck = rep.get("checkpoint") or {}
    fuzzy = "模糊" if ck.get("fuzzy") else "锐利"
    lines.append("重做起点日志号 " + str(rep.get("redo_lsn")) + "（" + fuzzy + "检查点：" + str(ck.get("source") or "") + "）")
    if rep.get("reason"):
        lines.append("重放结论：" + str(rep.get("status")) + "，" + str(rep.get("reason")))
    else:
        lines.append("重放结论：" + str(rep.get("status")))
    for item in rep.get("applied") or []:
        lines.append("安装日志号 " + str(item.get("lsn")) + " 页 " + str(item.get("page_no")) + " " + str(item.get("op")))
    for item in rep.get("blocked") or []:
        lines.append("挡住日志号 " + str(item.get("lsn")) + " 页 " + str(item.get("page_no")) + "：" + str(item.get("why")))
    for row in rep.get("detail") or []:
        if row.get("state") in (PAGE_UNCOMMITTED, PAGE_ABORTED):
            lines.append(
                "未提交锁：页 " + str(row.get("page_no")) + " 保持" + str(row.get("state")) + "影子态，"
                + str(row.get("refuse_reason"))
            )
    if not rep.get("applied") and not rep.get("blocked") and not rep.get("shadow_count"):
        lines.append("没有页被安装")
    lines.append("复原映像停在日志号 " + str(rep.get("final_lsn")))
    return lines


def verify_restore(replay: dict[str, Any], expect_lsn: int | None) -> dict[str, Any]:
    try:
        if not isinstance(replay, dict):
            return _fail("没有重放结果可校验")
        got = replay.get("final_lsn")
        torn = replay.get("torn_pages") or []
        blocked = replay.get("blocked") or []
        status_in = str(replay.get("status") or "")
        uncommitted = replay.get("uncommitted") or []
        shadow = replay.get("shadow_pages") or {}
        problems: list[str] = []
        if status_in in {"失败", "截断", "校验坏", "缺口", "撕裂"}:
            problems.append("重放状态为" + status_in + "：" + str(replay.get("reason") or ""))
        if torn:
            problems.append("仍有 " + str(len(torn)) + " 页撕裂，不能升正")
        if blocked and status_in not in {"撕裂"}:
            problems.append("有 " + str(len(blocked)) + " 条安装被挡住")
        if uncommitted:
            problems.append("有 " + str(len(uncommitted)) + " 笔未提交事务仍开着，相关页不能当正式映像")
        for key, info in shadow.items():
            if info.get("installed"):
                problems.append("页 " + str(key) + " 是未提交影子页，却被装进复原映像")
        if expect_lsn is not None and int(got or 0) != int(expect_lsn):
            problems.append("复原日志号 " + str(got) + " 与期望 " + str(expect_lsn) + " 不符")
        if problems:
            return {
                "status": "未过",
                "reason": "；".join(problems),
                "got_lsn": got,
                "expect_lsn": expect_lsn,
                "promote_ok": False,
                "installable": False,
                "uncommitted_count": len(uncommitted),
                "shadow_count": len(shadow),
                "lock": LOCK_NOTE,
            }
        return {
            "status": "通过",
            "reason": "重放结果与期望日志号一致，撕裂页已清零，未提交页未入映像",
            "got_lsn": got,
            "expect_lsn": expect_lsn,
            "promote_ok": True,
            "installable": True,
            "uncommitted_count": 0,
            "shadow_count": len(shadow),
            "lock": LOCK_NOTE,
        }
    except Exception as exc:
        return _fail("校验异常：" + str(exc))


def replay_and_verify(blobs: list[bytes], expect_lsn: int | None = None) -> dict[str, Any]:
    replay = replay_segments(blobs)
    return {"replay": replay, "verify": verify_restore(replay, expect_lsn)}


def replay_contended(blobs: list[bytes], sides: tuple[str, ...] = ("主", "从")) -> dict[str, Any]:
    """主从两侧同时把同一开放事务送去安装。

    两侧共用 _INSTALL_LOCK 串行安装；开放事务的页是影子页，两侧都拒绝安装，
    映像计数不应因为两侧各装一遍而增加。返回两侧各自的重放结果与合并后的页账。
    """
    results: dict[str, dict[str, Any]] = {}
    for side in sides:
        # 两侧都走同一把锁，模拟争用；同一输入下映像只该数到一次。
        with _INSTALL_LOCK:
            results[side] = replay_segments(blobs)
    rebound = [r for r in results.values() if r.get("status") != "失败"]
    if not rebound:
        first = next(iter(results.values()))
        return {"status": "失败", "reason": first.get("reason"), "sides": results, "image_count": 0, "lock": LOCK_NOTE}
    main = rebound[0]
    counts = [int(r.get("image_count") or 0) for r in rebound]
    ledger = dict(main.get("page_ledger") or {})
    shared = all(bool(ledger.get(k, {}).get("shadow")) == bool(v.get("shadow"))
                 for r in rebound for k, v in (r.get("page_ledger") or {}).items())
    return {
        "status": main.get("status"),
        "reason": main.get("reason"),
        "sides": results,
        "image_count": max(counts) if counts else 0,
        "image_count_by_side": {side: int(r.get("image_count") or 0) for side, r in results.items()},
        "page_ledger": ledger,
        "shadow_count": int(main.get("shadow_count") or 0),
        "uncommitted_count": int(main.get("uncommitted_count") or 0),
        "installed_shadow": [k for k, v in ledger.items() if v.get("shadow") and v.get("installed")],
        "ledger_consistent": shared,
        "lock": LOCK_NOTE,
    }


def scenario_consistent(page_size: int = 64) -> bytes:
    image = pack_page_image(page_size, 102, 102)
    records = [
        (REC_BEGIN, 100, 1, 0, b""),
        (REC_INSERT, 101, 1, 1, b"row-a"),
        (REC_PAGE, 102, 1, 1, image),
        (REC_COMMIT, 103, 1, 0, b""),
        (REC_CHECKPOINT, 104, 0, 0, pack_checkpoint_payload(101, 1)),
        (REC_BEGIN, 105, 2, 0, b""),
        (REC_UPDATE, 106, 2, 2, b"row-b"),
        (REC_ABORT, 107, 2, 0, b""),
        (REC_BEGIN, 108, 3, 0, b""),
        (REC_INSERT, 109, 3, 3, b"row-c"),
        (REC_COMMIT, 110, 3, 0, b""),
    ]
    return build_segment(1, 100, page_size, records)


def scenario_torn(page_size: int = 64) -> bytes:
    image = pack_page_image(page_size, 50, 77)
    records = [
        (REC_CHECKPOINT, 10, 0, 0, pack_checkpoint_payload(11, 1)),
        (REC_BEGIN, 11, 9, 0, b""),
        (REC_PAGE, 12, 9, 7, image),
        (REC_COMMIT, 13, 9, 0, b""),
    ]
    return build_segment(2, 10, page_size, records)


def scenario_uncommitted(page_size: int = 64) -> bytes:
    """崩溃前只写了开始和插入、没有提交的事务，另带一笔已提交作对照。"""
    image = pack_page_image(page_size, 203, 203)
    records = [
        (REC_CHECKPOINT, 200, 0, 0, pack_checkpoint_payload(201, 0)),
        (REC_BEGIN, 201, 42, 0, b""),
        (REC_INSERT, 202, 42, 5, b"dirty-row"),
        (REC_PAGE, 203, 42, 5, image),
        (REC_BEGIN, 204, 43, 0, b""),
        (REC_INSERT, 205, 43, 6, b"clean-row"),
        (REC_COMMIT, 206, 43, 0, b""),
    ]
    return build_segment(7, 200, page_size, records)


def scenario_truncated(page_size: int = 64) -> bytes:
    records = [
        (REC_BEGIN, 1, 1, 0, b""),
        (REC_INSERT, 2, 1, 1, b"abc"),
        (REC_COMMIT, 3, 1, 0, b""),
    ]
    full = build_segment(3, 1, page_size, records)
    return full[: len(full) - 6]


def scenario_bad_crc(page_size: int = 64) -> bytes:
    records = [
        (REC_BEGIN, 1, 1, 0, b""),
        (REC_COMMIT, 2, 1, 0, b""),
    ]
    full = bytearray(build_segment(4, 1, page_size, records))
    full[-1] ^= 0x5A
    return bytes(full)


def scenario_gap(page_size: int = 64) -> bytes:
    records = [
        (REC_CHECKPOINT, 20, 0, 0, pack_checkpoint_payload(21, 0)),
        (REC_BEGIN, 21, 4, 0, b""),
        (REC_INSERT, 23, 4, 4, b"gap"),
        (REC_COMMIT, 24, 4, 0, b""),
    ]
    return build_segment(5, 20, page_size, records)


def scenario_ckpt_beyond(page_size: int = 64) -> bytes:
    records = [
        (REC_CHECKPOINT, 30, 0, 0, pack_checkpoint_payload(9999, 0)),
        (REC_BEGIN, 31, 1, 0, b""),
        (REC_COMMIT, 32, 1, 0, b""),
    ]
    return build_segment(6, 30, page_size, records)


def scenario_bad_mark() -> bytes:
    return b"XXXX" + b"\x00" * 40


def write_fixture_set(directory) -> dict[str, int]:
    from pathlib import Path
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    mapping = {
        "consistent.bin": scenario_consistent,
        "torn.bin": scenario_torn,
        "uncommitted.bin": scenario_uncommitted,
        "truncated.bin": scenario_truncated,
        "bad_crc.bin": scenario_bad_crc,
        "gap.bin": scenario_gap,
        "ckpt_beyond.bin": scenario_ckpt_beyond,
        "bad_mark.bin": scenario_bad_mark,
    }
    sizes: dict[str, int] = {}
    for name, builder in mapping.items():
        blob = builder()
        target = folder / name
        target.write_bytes(blob)
        sizes[name] = len(blob)
    return sizes
