"""腾讯 NTQQ 的 SQLCipher 变体解密。

NTQQ 的 `nt_msg.db` 是改造过的 SQLCipher：

- 文件头魔数是 `SQLite header 3`，不是标准的 `SQLite format 3`
- 文件开头有 1024 字节的私有头，真正的 SQLite 页从 1024 开始
- 页大小 4096，每页尾部保留 48 字节放 IV(16) + HMAC(20) + 12 字节填充
- 第 1 页的前 16 字节是 salt（覆盖了标准 SQLite 页 1 的头部位置）
- 加密算法 AES-256-CBC，IV 取自每页尾部

**关键点：输出文件的 `reserved` 字段（页 1 偏移 20）必须设为 48。**
设成 0 会让 SQLite 把每页尾部的 IV/HMAC 区当成真实内容，
读大字段（消息正文 BLOB）时报 `database disk image is malformed`。
这是本实现与多数早期脚本的主要差异。

已知限制：
- 只处理主库文件，不解密 WAL。库在 QQ 运行中被持续写入时，
  最新几条记录可能还在 WAL 里，表现为少量坏页（实测约 0.16%）。
- 要拿到完整数据，最好先在 QQ 内停止收发、或直接用已 checkpoint 的库。
"""

from __future__ import annotations

import os
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PAGE_SIZE = 4096
EXT_HEADER = 1024
SALT_SIZE = 16
RESERVED = 48
IV_SIZE = 16

NTQQ_MAGIC = b"SQLite header 3\x00"
SQLITE_MAGIC = b"SQLite format 3\x00"


def read_salt(db_path: str) -> bytes:
    """取库的 salt（页 1 偏移 1024 开始的 16 字节），用于匹配密钥。"""
    with open(db_path, "rb") as fh:
        fh.seek(EXT_HEADER)
        return fh.read(SALT_SIZE)


def decrypt_database(src: str, dst: str, key: bytes, progress=None) -> dict:
    """把加密库解成明文 SQLite。

    key 是 32 字节 AES 密钥（由 frida 钩 `sqlite3_key` 得到）。
    返回统计信息；不抛异常给调用方处理 IO，但解密本身失败会抛 ValueError。
    """
    if len(key) not in (16, 24, 32):
        raise ValueError(f"key length must be 16/24/32, got {len(key)}")

    with open(src, "rb") as fh:
        data = fh.read()

    if len(data) <= EXT_HEADER:
        raise ValueError("file too small to be a NTQQ database")

    body = data[EXT_HEADER:]
    total_pages = len(body) // PAGE_SIZE
    if total_pages == 0:
        raise ValueError("no complete page found")

    out = bytearray()
    tail_pad = b"\x00" * RESERVED

    for page_no in range(1, total_pages + 1):
        offset = (page_no - 1) * PAGE_SIZE
        raw = body[offset:offset + PAGE_SIZE]
        if len(raw) < PAGE_SIZE:
            break

        skip = SALT_SIZE if page_no == 1 else 0
        chunk = raw[skip:]
        cipher_text = chunk[:len(chunk) - RESERVED]
        iv = chunk[len(chunk) - RESERVED:len(chunk) - RESERVED + IV_SIZE]

        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        plain = decryptor.update(cipher_text) + decryptor.finalize()

        if page_no == 1:
            page = bytearray(SQLITE_MAGIC) + plain
            page[16:18] = struct.pack(">H", PAGE_SIZE)
            page[20] = RESERVED            # ← 必须为 48，见模块说明
            page = bytes(page[:PAGE_SIZE])
            out.extend(page + b"\x00" * (PAGE_SIZE - len(page)))
        else:
            out.extend(plain + tail_pad[:PAGE_SIZE - len(plain)])

        if progress and page_no % 50000 == 0:
            progress(page_no, total_pages)

    with open(dst, "wb") as fh:
        fh.write(out)

    return {
        "src": src,
        "dst": dst,
        "pages": total_pages,
        "bytes": len(out),
        "key_bits": len(key) * 8,
    }


def is_encrypted(path: str) -> bool:
    """判断一个文件是不是 NTQQ 加密库（而不是明文 SQLite）。"""
    with open(path, "rb") as fh:
        head = fh.read(16)
    return head == NTQQ_MAGIC


def scan_databases(db_dir: str) -> list[dict]:
    """列出一个目录下所有加密库，附带各自的 salt 与文件大小。"""
    found = []
    if not os.path.isdir(db_dir):
        return found
    for name in sorted(os.listdir(db_dir)):
        if not name.lower().endswith(".db"):
            continue
        path = os.path.join(db_dir, name)
        try:
            with open(path, "rb") as fh:
                if fh.read(16) != NTQQ_MAGIC:
                    continue
        except OSError:
            continue
        try:
            salt = read_salt(path)
        except OSError:
            continue
        found.append({
            "name": name,
            "path": path,
            "size": os.path.getsize(path),
            "salt": salt.hex(),
        })
    return found
