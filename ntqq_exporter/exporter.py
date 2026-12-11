"""从解密后的 nt_msg.db 里读会话、导出记录。

表结构（QQNT 9.9.x）：

- `c2c_msg_table`    单聊
- `group_msg_table`  群聊

字段编号是固定的，含义如下：

| 字段   | 含义                          |
|--------|-------------------------------|
| 40001  | 消息 id                       |
| 40020  | 发送者 uid（`u_xxx`）         |
| 40021  | 会话对端 uid                  |
| 40027  | 群号                          |
| 40033  | 自己的 uin                    |
| 40050  | Unix 时间戳（秒）             |
| 40800  | 消息体（嵌套 protobuf）       |

读大字段要注意：主库在 QQ 运行中被写入时，部分页会坏掉，一次性
`SELECT ... 40800` 会抛 `database disk image is malformed`。稳妥做法
是**先只读小字段定位 rowid，再逐行取 40800**——坏行单独跳过，
不会连累整批。
"""

from __future__ import annotations

import csv
import datetime
import os
import sqlite3
from typing import Iterable

from .protobuf import decode_message

F_MSG_ID = 40001
F_SENDER = 40020
F_PEER = 40021
F_GROUP = 40027
F_SELF = 40033
F_TS = 40050
F_BODY = 40800

SELF_UIN_HINT = "40033"


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if value is None:
        return ""
    return str(value)


def _query(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list:
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.DatabaseError:
        return []


def list_conversations(db_path: str, kind: str = "c2c") -> list[dict]:
    """列出会话及各自的条数。

    返回 [{uid, count}]，按条数降序。`kind` 取 `c2c` 或 `group`。
    """
    table = "c2c_msg_table" if kind == "c2c" else "group_msg_table"
    peer_field = f'"{F_PEER}"' if kind == "c2c" else f'"{F_GROUP}"'

    conn = sqlite3.connect(db_path, timeout=30)
    try:
        rows = _query(
            conn,
            f'SELECT {peer_field} AS peer, COUNT(*) AS n '
            f'FROM {table} GROUP BY peer ORDER BY n DESC',
        )
    finally:
        conn.close()

    out = []
    for peer, count in rows:
        out.append({"uid": _text(peer), "count": count})
    return out


def self_uin(db_path: str) -> str | None:
    """从表里推断自己的 QQ 号。"""
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        rows = _query(
            conn,
            f'SELECT "{F_SELF}", COUNT(*) AS n FROM c2c_msg_table '
            f'GROUP BY "{F_SELF}" ORDER BY n DESC LIMIT 1',
        )
    finally:
        conn.close()
    if rows and rows[0][0]:
        return _text(rows[0][0])
    return None


def iter_messages(db_path: str, peer_uid: str, kind: str = "c2c",
                  limit: int | None = None) -> Iterable[dict]:
    """逐条产出某个会话的消息。

    分两步读：先拿小字段（快、稳），再逐行取消息体（坏行跳过）。
    """
    table = "c2c_msg_table" if kind == "c2c" else "group_msg_table"
    peer_field = f'"{F_PEER}"' if kind == "c2c" else f'"{F_GROUP}"'

    conn = sqlite3.connect(db_path, timeout=30)
    try:
        meta = _query(
            conn,
            f'SELECT rowid, "{F_MSG_ID}", "{F_SENDER}", "{F_PEER}", '
            f'"{F_TS}" FROM {table}',
        )

        selected = [m for m in meta if _text(m[3]) == peer_uid or _text(m[2]) == peer_uid]
        if limit:
            selected = selected[:limit]

        for rowid, msg_id, sender, peer, ts in selected:
            blob = None
            try:
                fetched = conn.execute(
                    f'SELECT "{F_BODY}" FROM {table} WHERE rowid = ?', (rowid,)
                ).fetchone()
                blob = fetched[0] if fetched else None
            except sqlite3.DatabaseError:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = sqlite3.connect(db_path, timeout=30)

            decoded = decode_message(blob)
            when = None
            if ts:
                try:
                    when = datetime.datetime.fromtimestamp(ts)
                except (OverflowError, OSError, ValueError):
                    when = None

            yield {
                "msg_id": msg_id,
                "sender_uid": _text(sender),
                "peer_uid": _text(peer),
                "direction": "self" if _text(sender) != peer_uid else "peer",
                "timestamp": when,
                "type": decoded["type"],
                "kind": decoded["kind"],
                "text": decoded["text"],
                "nickname": decoded["nickname"],
            }
    finally:
        conn.close()


def export_conversation(db_path: str, peer_uid: str, out_csv: str,
                        kind: str = "c2c", limit: int | None = None) -> dict:
    """把单个会话导出成 CSV（UTF-8 BOM，Excel 可直接打开）。"""
    records = list(iter_messages(db_path, peer_uid, kind=kind, limit=limit))
    records = [r for r in records if r["timestamp"]]
    records.sort(key=lambda r: r["timestamp"])

    os.makedirs(os.path.dirname(os.path.abspath(out_csv)) or ".", exist_ok=True)

    with open(out_csv, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["时间", "方向", "类型", "内容"])
        for r in records:
            writer.writerow([
                r["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                "我" if r["direction"] == "self" else "对方",
                r["kind"],
                r["text"],
            ])

    return {
        "peer_uid": peer_uid,
        "records": len(records),
        "path": os.path.abspath(out_csv),
        "first": records[0]["timestamp"].isoformat() if records else None,
        "last": records[-1]["timestamp"].isoformat() if records else None,
    }
