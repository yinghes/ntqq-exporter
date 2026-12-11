"""NTQQ / PCQQ 聊天记录导出工具。

只针对本机自己账号的本地数据库，不做任何网络请求，不改动 QQ 安装文件。
"""

__version__ = "0.2.0"

from .protobuf import decode_message, parse_fields
from .decrypt import decrypt_database, derive_key, probe_key
from .exporter import export_conversation, list_conversations
from .pe import PE

__all__ = [
    "decode_message",
    "parse_fields",
    "decrypt_database",
    "derive_key",
    "probe_key",
    "export_conversation",
    "list_conversations",
    "PE",
]
