"""腾讯 NTQQ 消息体的 protobuf 解析。

NTQQ 把每条消息编码成嵌套 protobuf 放在 `40800` 字段里。外层是
`field 40800 (length-delimited)`，内层是一组 `4xxxx` 编号的字段。

内层字段对照（实测 QQNT 9.9.x）：

| 字段   | 含义                                  |
|--------|---------------------------------------|
| 45002  | 消息类型                              |
| 45101  | 文本正文（类型 1）                     |
| 45503  | 引用/卡片载荷                          |
| 47703  | 发送者 uid                            |
| 47704  | 发送者 uid（备用位）                   |
| 47705  | 群昵称 / 备注                          |
| 47706  | 昵称                                   |
| 47713  | 系统消息文本（戳一戳等）               |
| 49155  | 消息时间戳                             |

消息类型 45002：

| 值 | 含义            |
|----|-----------------|
| 1  | 纯文本          |
| 2  | 引用 / @        |
| 3  | JSON 卡片       |
| 5  | 文件            |
| 6  | 表情            |
| 7  | 图片            |
| 8  | 系统消息        |
| 9  | 表情            |
| 10 | 小程序          |
| 14 | 群通知          |
| 16 | 合并转发        |

不依赖 protobuf 运行时，纯手写 varint 解析——因为 NTQQ 用的是
"字段编号即语义"的自定义 schema，不需要 .proto 文件。
"""

from __future__ import annotations

from typing import Any

# 字段编号
F_TYPE = 45002
F_TEXT = 45101
F_REF = 45503
F_SENDER = 47703
F_SENDER2 = 47704
F_GROUP_NICK = 47705
F_NICK = 47706
F_SYS_TEXT = 47713
F_TIMESTAMP = 49155

TYPE_LABELS = {
    1: "text",
    2: "quote",
    3: "card",
    5: "file",
    6: "emoji",
    7: "image",
    8: "system",
    9: "emoji",
    10: "miniapp",
    14: "notice",
    16: "forward",
}


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("unexpected end of buffer")


def parse_fields(buf: bytes, max_field: int = 200000) -> dict[int, list[Any]] | None:
    """把一段字节按 protobuf 线格式拆成 {字段号: [值, ...]}。

    解析失败返回 None（调用方据此跳过这条消息，而不是抛异常中断整批）。
    """
    if not buf:
        return None

    out: dict[int, list[Any]] = {}
    pos = 0
    size = len(buf)

    while pos < size:
        try:
            key, pos = _read_varint(buf, pos)
        except ValueError:
            return None

        field = key >> 3
        wire = key & 0x07
        if field == 0 or field > max_field:
            return None

        if wire == 0:  # varint
            try:
                value, pos = _read_varint(buf, pos)
            except ValueError:
                return None
            out.setdefault(field, []).append(value)

        elif wire == 2:  # length-delimited
            try:
                length, pos = _read_varint(buf, pos)
            except ValueError:
                return None
            if length < 0 or pos + length > size:
                return None
            out.setdefault(field, []).append(buf[pos:pos + length])
            pos += length

        elif wire == 1:  # 64-bit
            if pos + 8 > size:
                return None
            out.setdefault(field, []).append(buf[pos:pos + 8])
            pos += 8

        elif wire == 5:  # 32-bit
            if pos + 4 > size:
                return None
            out.setdefault(field, []).append(buf[pos:pos + 4])
            pos += 4

        else:  # 3/4 (group) 在 QQ 的消息体里不出现
            return None

    return out


def _as_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if value is None:
        return ""
    return str(value)


def _first_text(fields: dict[int, list[Any]], key: int) -> str:
    values = fields.get(key)
    if not values:
        return ""
    return _as_text(values[0]).strip()


_OPAQUE_PREFIXES = ("/1", "Eh", "eJ", "H4sI", "Cg")


def _looks_like_text(value: str) -> bool:
    """判断一个字段是不是真的人类可读文本。

    `45503` 这类引用载荷经常是文件 id（`/1234567890-...`）或 base64 串，
    直接当正文会污染导出结果，需要挡掉。
    """
    if not value:
        return False
    if value.startswith(_OPAQUE_PREFIXES):
        return False

    stripped = value.strip()
    if len(stripped) >= 32 and " " not in stripped:
        # 长且无空格的串，基本是 base64 / hex / 文件 id
        alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        if all(ch in alphabet for ch in stripped):
            return False

    printable = sum(1 for ch in value if ch.isprintable())
    return printable >= len(value) * 0.9


def decode_message(blob: bytes | None) -> dict[str, Any]:
    """把一条 `40800` 消息体解成结构化字典。

    返回键：type（类型编号）、kind（类型名）、text（正文）、sender_uid、
    nickname、timestamp。任何一层解析失败都返回空结果，不抛异常。
    """
    empty = {"type": None, "kind": "", "text": "", "sender_uid": "", "nickname": "", "timestamp": None}
    if not blob:
        return empty

    outer = parse_fields(blob)
    if not outer or 40800 not in outer:
        return empty

    inner = parse_fields(outer[40800][0])
    if not inner:
        return empty

    mtype = inner.get(F_TYPE, [None])[0]

    if mtype == 1:
        text = _first_text(inner, F_TEXT)
    elif mtype == 2:
        text = _first_text(inner, F_TEXT)
        if not text:
            ref = _first_text(inner, F_REF)
            text = ref if _looks_like_text(ref) else "[引用]"
    elif mtype == 3:
        ref = _first_text(inner, F_REF)
        text = ref[:200] if _looks_like_text(ref) else "[卡片]"
    elif mtype == 5:
        text = "[文件]"
    elif mtype in (6, 9):
        text = "[表情]"
    elif mtype == 7:
        text = "[图片]"
    elif mtype == 8:
        sys_text = _first_text(inner, F_SYS_TEXT)
        text = "[系统] " + sys_text if sys_text else "[系统消息]"
    elif mtype == 10:
        text = "[小程序]"
    elif mtype == 14:
        text = "[群通知] " + _first_text(inner, F_REF)[:120]
    elif mtype == 16:
        text = "[合并转发]"
    else:
        text = _first_text(inner, F_TEXT) or _first_text(inner, F_SYS_TEXT)

    sender = _first_text(inner, F_SENDER) or _first_text(inner, F_SENDER2)
    nickname = _first_text(inner, F_GROUP_NICK) or _first_text(inner, F_NICK)

    ts = inner.get(F_TIMESTAMP, [None])[0]

    return {
        "type": mtype,
        "kind": TYPE_LABELS.get(mtype, "other" if mtype is not None else ""),
        "text": text,
        "sender_uid": sender,
        "nickname": nickname,
        "timestamp": ts,
    }
