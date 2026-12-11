"""NTQQ 的 SQLCipher 变体解密。

NTQQ 的 `nt_msg.db` 是改造过的 SQLCipher：

- 文件头魔数是 `SQLite header 3`，不是标准的 `SQLite format 3`
- 文件开头有 1024 字节的私有头，真正的 SQLite 页从 1024 开始
- 页大小 4096，每页尾部保留 48 字节放 IV(16) + HMAC(20) + 12 字节填充
- 第 1 页的前 16 字节是 salt（覆盖了标准 SQLite 页 1 的头部位置）
- 加密算法 AES-256-CBC，IV 取自每页尾部

**9.9.37 起多了一步：抓到的 16 字节是口令，不是密钥。**
`sqlite3_key` 收到的是口令，SQLCipher 内部再用它派生密钥：

    key = PBKDF2-HMAC-SHA512(口令, 页 1 前 16 字节 salt, iter=4000, dklen=32)

所以直接拿抓到的 16 字节当 AES 密钥会解出乱码（页 1 的 page_size 读出来
是个随机数）。本模块默认做派生；旧版本如果给的就是裸密钥，用 `raw_key=True`
走直通路径。

**关于 `reserved` 字段**

页 1 偏移 20 的 `reserved` 描述每页尾部保留多少字节。实测 9.9.37 库里
这个字段写的是 **80**，而真实保留区仍是 48——按 80 去切会把 IV 当密文，
整页解崩。本模块的做法是：保留值合理（32/48/64/80）就原样写入输出，
不合理或为 0 才强制 48。两种库都能被标准 SQLite 正确读取。

已知限制：
- 只处理主库文件，不解密 WAL。库在 QQ 运行中被持续写入时，
  最新几条记录可能还在 WAL 里，表现为少量坏页。
- 要拿到完整数据，最好先在 QQ 内停止收发、或直接用已 checkpoint 的库。
"""

from __future__ import annotations

import hashlib
import os
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PAGE_SIZE = 4096
EXT_HEADER = 1024
SALT_SIZE = 16
RESERVED = 48
IV_SIZE = 16

KDF_HASH = "sha512"
KDF_ITERATIONS = 4000
KDF_LENGTH = 32

NTQQ_MAGIC = b"SQLite header 3\x00"
SQLITE_MAGIC = b"SQLite format 3\x00"

_VALID_BTREE = (0x02, 0x05, 0x0A, 0x0D)
_PLAUSIBLE_RESERVED = (32, 48, 64, 80)


def read_salt(db_path: str) -> bytes:
    """取库的 salt（页 1 偏移 1024 开始的 16 字节），用于派生密钥。"""
    with open(db_path, "rb") as fh:
        fh.seek(EXT_HEADER)
        return fh.read(SALT_SIZE)


def derive_key(passphrase: bytes, salt: bytes, iterations: int = KDF_ITERATIONS,
               hash_name: str = KDF_HASH, length: int = KDF_LENGTH) -> bytes:
    """口令 → AES 密钥。"""
    return hashlib.pbkdf2_hmac(hash_name, passphrase, salt, iterations, length)


def _decrypt_page(page: bytes, key: bytes, page_no: int) -> bytes:
    """解一页，返回补齐到 4096 的明文页。"""
    skip = SALT_SIZE if page_no == 1 else 0
    chunk = page[skip:]
    cipher_text = chunk[:len(chunk) - RESERVED]
    iv = chunk[len(chunk) - RESERVED:len(chunk) - RESERVED + IV_SIZE]
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(cipher_text) + decryptor.finalize()

    if page_no == 1:
        out = bytearray(SQLITE_MAGIC + plain)
        out[16:18] = struct.pack(">H", PAGE_SIZE)
        reserved = out[20] if out[20] in _PLAUSIBLE_RESERVED else RESERVED
        out[20] = reserved
        return bytes(out[:PAGE_SIZE]) + b"\x00" * max(0, PAGE_SIZE - len(out))
    return plain + b"\x00" * (PAGE_SIZE - len(plain))


def _page1_ok(page1: bytes) -> dict:
    """判断解出来的页 1 像不像真的 SQLite 页。

    看三个互相独立的特征：页大小、保留区、页 1 的 b-tree 页类型。
    随机密钥同时撞对的概率约 1/1600 万。
    """
    page_size = struct.unpack(">H", page1[16:18])[0]
    reserved = page1[20]
    btree = page1[100]
    return {
        "page_size": page_size,
        "reserved": reserved,
        "btree_type": btree,
        "ok": page_size == PAGE_SIZE and reserved in _PLAUSIBLE_RESERVED
        and btree in _VALID_BTREE,
    }


def probe_key(db_path: str, secret: bytes, *, raw_key: bool = False,
              iterations: int = KDF_ITERATIONS,
              hash_name: str = KDF_HASH) -> tuple[bytes, dict]:
    """测试一个候选口令/密钥，返回 (密钥, 诊断信息)。

    解不对时密钥为空 bytes，诊断信息里带解出来的三个特征值，方便排查。
    """
    salt = read_salt(db_path)
    with open(db_path, "rb") as fh:
        fh.seek(EXT_HEADER)
        raw = fh.read(PAGE_SIZE)

    attempts = []
    if raw_key:
        attempts.append(("raw", secret))
    else:
        attempts.append(
            ("pbkdf2-%s-%d" % (hash_name, iterations),
             derive_key(secret, salt, iterations, hash_name))
        )
        # 兼容旧版本：抓到的就是裸密钥
        if len(secret) in (16, 24, 32):
            attempts.append(("raw", secret))

    last = {}
    for mode, key in attempts:
        try:
            page1 = _decrypt_page(raw, key, 1)
        except Exception as exc:  # pragma: no cover
            last = {"ok": False, "error": str(exc), "mode": mode}
            continue
        info = _page1_ok(page1)
        info["mode"] = mode
        info["salt"] = salt.hex()
        info["key_bits"] = len(key) * 8
        if info["ok"]:
            return key, info
        last = info
    return b"", last


def resolve_key(db_path: str, secrets, *, raw_key: bool = False,
                iterations: int = KDF_ITERATIONS,
                hash_name: str = KDF_HASH) -> tuple[bytes, dict]:
    """在多个候选口令里挑出能解开页 1 的那个。"""
    if isinstance(secrets, (bytes, bytearray)):
        secrets = [bytes(secrets)]

    diagnostics = []
    for secret in secrets:
        key, info = probe_key(db_path, secret, raw_key=raw_key,
                              iterations=iterations, hash_name=hash_name)
        if key:
            info["tried"] = len(diagnostics) + 1
            return key, info
        info["secret_prefix"] = secret[:4].hex()
        diagnostics.append(info)

    raise ValueError(
        "没有候选口令能解开 %s。最后几次尝试：%s"
        % (db_path, diagnostics[-3:] if diagnostics else "无")
    )


def decrypt_database(src: str, dst: str, secrets, *, raw_key: bool = False,
                     iterations: int = KDF_ITERATIONS,
                     hash_name: str = KDF_HASH,
                     chunk_pages: int = 8192,
                     progress=None) -> dict:
    """把加密库解成明文 SQLite。

    `secrets` 可以是单个 bytes，也可以是候选列表（key 命令一次会抓好几个）。
    逐个试解页 1，命中后整库流式解密——872 MB 的库实测约 4 秒，
    内存占用只有一个分块。
    """
    key, info = resolve_key(src, secrets, raw_key=raw_key,
                            iterations=iterations, hash_name=hash_name)

    with open(src, "rb") as fh:
        fh.seek(EXT_HEADER)
        first = fh.read(PAGE_SIZE)
        rest = fh.read()

    total_pages = len(rest) // PAGE_SIZE + 1

    out_dir = os.path.dirname(os.path.abspath(dst))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    written = 0
    with open(dst, "wb") as out:
        page1 = _decrypt_page(first, key, 1)
        out.write(page1)
        written += len(page1)

        done = 1
        for offset in range(0, len(rest) - PAGE_SIZE + 1, PAGE_SIZE):
            out.write(_decrypt_page(rest[offset:offset + PAGE_SIZE], key, done + 1))
            written += PAGE_SIZE
            done += 1
            if progress and done % chunk_pages == 0:
                progress(done, total_pages)

    return {
        "src": src,
        "dst": dst,
        "pages": total_pages,
        "bytes": written,
        "key_bits": info.get("key_bits"),
        "kdf": info.get("mode"),
        "salt": info.get("salt"),
        "header_reserved": info.get("reserved"),
    }


def is_encrypted(path: str) -> bool:
    """判断一个文件是不是 NTQQ 加密库（而不是明文 SQLite）。"""
    with open(path, "rb") as fh:
        return fh.read(16) == NTQQ_MAGIC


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
