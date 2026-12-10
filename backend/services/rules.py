# -*- coding: utf-8 -*-
from __future__ import annotations

RULES = [
    {'slug': 'instances', 'table': 'db_instance', 'title': '库实例册', 'hint': '先登记库实例和页宽，后面的日志段都挂在这个代号上。', 'status': '在册'},
    {'slug': 'segments', 'table': 'wal_segment', 'title': 'WAL段装载', 'hint': '段号必须递增，试档要能按 WAL1 段头读出记录。', 'status': '在册'},
    {'slug': 'checkpoints', 'table': 'wal_checkpoint', 'title': '检查点钉', 'hint': '重做起点不能超过段内最大日志号，模糊检查点允许起点之后的页只写一半。', 'status': '在册'},
    {'slug': 'torns', 'table': 'torn_page', 'title': '撕裂页探测', 'hint': '整页两半日志号不一致就保持撕裂；未提交事务碰过的页只出未提交徽，脏页策略不得谎称可升。', 'status': '在册'},
    {'slug': 'replays', 'table': 'crash_replay', 'title': '崩溃重放', 'hint': '只重放已提交且不早于重做起点的写入，打开未提交的事务整笔留下；未提交页在重放详情里标未提交拒因。', 'status': '在册'},
    {'slug': 'verifies', 'table': 'replay_verify', 'title': '复原校验', 'hint': '复原日志号要对上期望值；还有未提交影子页时校验不过，不能当正式映像。', 'status': '在册'},
    {'slug': 'promotes', 'table': 'wal_promote', 'title': '升正放行', 'hint': '未提交锁未放行时升正放行进度不得涂已重放；撕裂页、未提交页或校验未过都要停住。', 'status': '在册'},
]


def rules_bundle() -> dict:
    return {"count": len(RULES), "items": RULES}


def all_rule_entries() -> list[dict]:
    return list(RULES)
