# -*- coding: utf-8 -*-
from pathlib import Path

from services.wal_core import (
    parse_segment,
    replay_contended,
    replay_and_verify,
    replay_segments,
    scenario_bad_crc,
    scenario_bad_mark,
    scenario_ckpt_beyond,
    scenario_consistent,
    scenario_gap,
    scenario_torn,
    scenario_truncated,
    scenario_uncommitted,
    torn_view,
    verify_restore,
)


def test_consistent_replay_stops_at_109():
    blob = scenario_consistent()
    parsed = parse_segment(blob)
    assert parsed["status"] == "成功"
    assert parsed["header"]["record_count"] == 11
    assert parsed["checkpoints"][0]["redo_lsn"] == 101
    replay = replay_segments([blob])
    assert replay["status"] == "成功"
    assert replay["redo_lsn"] == 101
    assert replay["final_lsn"] == 109
    assert replay["applied_count"] == 3
    assert replay["pages"]["1"]["installed"] is True
    assert replay["pages"]["1"]["torn"] is False
    assert "2" not in replay["pages"]
    assert replay["pages"]["3"]["installed"] is True
    assert verify_restore(replay, 109)["status"] == "通过"
    assert verify_restore(replay, 1)["promote_ok"] is False


def test_torn_page_blocks_promote():
    blob = scenario_torn()
    view = torn_view(blob)
    assert view["status"] == "撕裂"
    assert view["torn_pages"][0]["page_no"] == 7
    assert view["torn_pages"][0]["gap"] == 27
    replay = replay_segments([blob])
    assert replay["status"] == "撕裂"
    assert replay["applied_count"] == 0
    verdict = verify_restore(replay, replay["final_lsn"])
    assert verdict["promote_ok"] is False


def test_truncated_bad_mark_and_crc_are_graceful():
    truncated = parse_segment(scenario_truncated())
    assert truncated["status"] == "截断"
    assert "截断" in truncated["reason"]
    marked = parse_segment(scenario_bad_mark())
    assert marked["status"] == "失败"
    assert "段头" in marked["reason"]
    empty = parse_segment(b"")
    assert empty["status"] == "失败"
    crc = replay_segments([scenario_bad_crc()])
    assert crc["status"] == "校验坏"
    beyond = replay_segments([scenario_ckpt_beyond()])
    assert beyond["status"] == "失败"
    assert "超出" in beyond["reason"]


def test_gap_and_fixture_file():
    replay = replay_segments([scenario_gap()])
    assert replay["status"] == "缺口"
    assert replay["applied_count"] == 1
    paired = replay_and_verify([scenario_gap()], 23)
    assert paired["verify"]["promote_ok"] is False
    fixture = Path(__file__).resolve().parents[1] / "backend" / "fixtures" / "consistent.bin"
    assert fixture.is_file()
    assert fixture.read_bytes() == scenario_consistent()


def test_uncommitted_page_never_installed():
    """失败测甲：未提交事务的脏页已被装进复原映像（应拦住）。"""
    blob = scenario_uncommitted()
    replay = replay_segments([blob])
    # 未提交事务 42 的页 5 不得进映像；只有已提交事务 43 的页 6 可装。
    assert replay["status"] == "未提交"
    assert replay["uncommitted_count"] == 1
    assert replay["shadow_count"] == 1
    assert replay["image_count"] == 1
    assert "5" not in replay["pages"]
    assert replay["pages"]["6"]["installed"] is True
    assert replay["page_ledger"]["5"]["installed"] is False
    assert replay["page_ledger"]["5"]["shadow"] is True
    # 重放详情标未提交拒因。
    detail = {row["page_no"]: row for row in replay["detail"]}
    assert detail[5]["state"] == "未提交"
    assert detail[5]["installed"] is False
    assert "未提交" in detail[5]["refuse_reason"]
    assert detail[6]["state"] == "已安装"


def test_dirty_page_policy_does_not_green_uncommitted():
    """失败测乙：脏页策略把未提交页对账成可升灯（应拦住）。"""
    view = torn_view(scenario_uncommitted())
    assert view["status"] == "未提交"
    assert view["installable"] is False
    assert view["installable_count"] == 0
    assert view["uncommitted_count"] == 1
    page5 = {p["page_no"]: p for p in view["page_images"]}[5]
    assert page5["state"] == "未提交"
    assert page5["installable"] is False
    assert "未提交" in page5["reason"]


def test_uncommitted_lock_holds_promote_and_verify():
    """升正放行/复原校验挂同一把未提交锁：影子页在时不得放行。"""
    replay = replay_segments([scenario_uncommitted()])
    verdict = verify_restore(replay, replay["final_lsn"])
    assert verdict["status"] == "未过"
    assert verdict["promote_ok"] is False
    assert verdict["uncommitted_count"] == 1
    assert verdict["lock"] == "未提交锁"


def test_primary_standby_contention_does_not_double_count():
    """争用失败测：主从两侧同时把同一开放事务送去安装。"""
    blob = scenario_uncommitted()
    contested = replay_contended([blob])
    assert contested["status"] == "未提交"
    # 两侧映像计数一致，且不因两侧各装一遍而增加。
    assert contested["image_count_by_side"] == {"主": 1, "从": 1}
    assert contested["image_count"] == 1
    assert contested["installed_shadow"] == []
    assert contested["ledger_consistent"] is True


def test_uncommitted_fixture_file():
    fixture = Path(__file__).resolve().parents[1] / "backend" / "fixtures" / "uncommitted.bin"
    assert fixture.is_file()
    assert fixture.read_bytes() == scenario_uncommitted()


def test_uncommitted_report_is_bounded():
    """未提交页灌入时报告有界：明细/影子页/主从行都封顶，不随记录条数膨胀。"""
    from services.wal_core import (
        REC_BEGIN, REC_INSERT, REC_PAGE, REC_CHECKPOINT, REPORT_PAGE_LIMIT,
        build_segment, pack_checkpoint_payload, pack_page_image,
    )
    page_size = 64
    image = pack_page_image(page_size, 2, 2)
    records = [(REC_CHECKPOINT, 0, 0, 0, pack_checkpoint_payload(1, 0))]
    lsn = 1
    for i in range(REPORT_PAGE_LIMIT * 3):
        records.append((REC_INSERT, lsn, 77, i + 1, b"dirty")); lsn += 1
        records.append((REC_PAGE, lsn, 77, i + 1, image)); lsn += 1
    blob = build_segment(9, 0, page_size, records)
    replay = replay_segments([blob])
    assert replay["status"] == "未提交"
    assert replay["image_count"] == 0
    assert len(replay["detail"]) <= REPORT_PAGE_LIMIT
    assert len(replay["primary_rows"]) <= REPORT_PAGE_LIMIT
    assert len(replay["standby_rows"]) <= REPORT_PAGE_LIMIT
    assert replay["detail_count"] > REPORT_PAGE_LIMIT
