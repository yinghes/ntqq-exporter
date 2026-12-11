"""旧版 PCQQ（QQ 9.7 及更早）的数据库与导出文件处理。

旧版 QQ 的市场份额已经不大，但它的 `.bak` 导出文件是拿到历史记录
最省事的途径：在消息管理器里右键好友 → 导出消息记录，得到一个
加密的 SQLite（页大小 1024，保留区 32 字节，魔数同样是
`SQLite header 3`）。

解密思路和 NTQQ 不同——这里的加密细节没有公开的完整实现，
所以直接借 QQ 进程自己的 sqlite3 引擎：

1. 复制一份加密文件
2. 在 QQ 进程里 `sqlite3_open` 打开副本
3. `sqlite3_key` 喂入抓到的密钥
4. `sqlite3_rekey` 把密钥改成空 → 文件变为明文
5. 关闭，去掉开头的 1024 字节私有头

密钥同样靠钩 `sqlite3_key` 得到，而且**每个文件一把**：
`Registry2.0.db` 的密钥开不了 `Msg3.0.db`，导出文件的密钥又是另一把。
所以正确做法是挂上钩子后，在 QQ 里**重新导出一次**，抓那把专属密钥。

消息体是 TLV，正文长这样：

   01 <len1:2> 01 <len2:2> <len2 字节 UTF-16LE 文本>

其中 len1 = len2 + 3。按这个规律就能把每条消息的文字取出来。
"""

from __future__ import annotations

import json
import shutil
import struct
import time

# 旧版 QQ KernelUtil.dll 里的函数特征码（9.7.x 实测每个都精确命中 1 次）
PATTERNS = {
    "key": "55 8b ec 56 6b 75 10 11 83 7d 10 10 74 0d 68 17 02 00 00 e8",
    "name": "55 8B EC FF 75 0C FF 75 08 E8 B8 D1 02 00 59 59 85",
    "open": "558BEC6A006A06FF750CFF7508E8E0130200",
    "rekey": "558BEC837D1010740D682F020000E8",
    "close": "55 8B EC 56 8B 75 08 85 F6 74 6D 56 E87C 3E 01 00",
}

REKEY_SCRIPT = r"""
const ku = Module.load('KernelUtil.dll');

function findOne(pattern) {
    pattern = pattern.replaceAll("##", "").replaceAll(" ", "").toLowerCase()
        .replace(/\s/g, '').replace(/(.{2})/g, "$1 ");
    const hits = Memory.scanSync(ku.base, ku.size, pattern);
    if (hits.length !== 1) throw new Error('pattern hits=' + hits.length);
    return hits[0].address;
}

const fOpen  = findOne("%OPEN%");
const fKey   = findOne("%KEY%");
const fRekey = findOne("%REKEY%");
const fClose = findOne("%CLOSE%");

const cOpen  = new NativeFunction(fOpen,  'int', ['pointer', 'pointer']);
const cKey   = new NativeFunction(fKey,   'int', ['pointer', 'pointer', 'int']);
const cRekey = new NativeFunction(fRekey, 'int', ['pointer', 'pointer', 'int']);
const cClose = new NativeFunction(fClose, 'int', ['pointer', 'int']);

const KEY_HEX = "%KEYHEX%";
const nKey = KEY_HEX.length / 2;
const pw = Memory.alloc(nKey);
const zeros = Memory.alloc(nKey);
zeros.writeByteArray(Array(nKey).fill(0));
for (var i = 0; i < nKey; i++) {
    pw.add(i).writeU8(parseInt(KEY_HEX.substr(i * 2, 2), 16));
}

const handleSlot = Memory.alloc(256);
const pathStr = Memory.allocUtf8String("%PATH%");

var result = { nKey: nKey, open: cOpen(pathStr, handleSlot) };
if (result.open === 0) {
    var handle = handleSlot.readPointer();
    result.key = cKey(handle, pw, nKey);
    result.rekey = cRekey(handle, zeros, nKey);
    result.close = cClose(handle, 0);
}
send(result);
"""


def rekey_to_plain(db_path: str, key_hex: str, pid: int | None = None,
                   timeout: int = 120) -> dict:
    """在 QQ 进程内把副本的密钥改成空，产出明文库。

    调用前请先自行复制一份目标文件——这个函数会直接覆写 `db_path`。
    """
    try:
        import frida
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("需要 frida：pip install frida") from exc

    if pid is None:
        from .frida_hook import find_main_process
        pid = find_main_process()
    if pid is None:
        raise RuntimeError("没找到 QQ 进程")

    code = REKEY_SCRIPT
    for name, pattern in PATTERNS.items():
        code = code.replace("%" + name.upper() + "%", pattern)
    code = code.replace("%KEYHEX%", key_hex)
    code = code.replace("%PATH%", db_path.replace("\\", "\\\\"))

    device = frida.get_local_device()
    session = device.attach(pid)
    script = session.create_script(code)

    captured: list[dict] = []
    script.on("message", lambda m, d: captured.append(m))
    script.load()

    deadline = time.time() + timeout
    while time.time() < deadline and not captured:
        time.sleep(1)

    try:
        session.detach()
    except Exception:
        pass

    if not captured:
        raise RuntimeError("没有返回结果，可能超时或特征码不匹配")

    message = captured[0]
    if message.get("type") == "error":
        raise RuntimeError(message.get("description") or "脚本执行失败")
    return message.get("payload", {})


def prepare_bak(src: str, work_copy: str) -> str:
    """复制一份导出文件用于解密，返回副本路径。"""
    shutil.copyfile(src, work_copy)
    return work_copy


def strip_private_header(path: str) -> bool:
    """去掉开头的 1024 字节私有头，让 SQLite 能直接打开。

    返回是否做了剥离（若已是标准 SQLite 则返回 False）。
    """
    with open(path, "rb") as fh:
        head = fh.read(1024 + 16)
    if head[:15] == b"SQLite format 3":
        return False
    if len(head) < 1024 + 16 or head[1024:1039] != b"SQLite format 3":
        return False

    with open(path, "rb") as fh:
        fh.seek(1024)
        payload = fh.read()
    with open(path, "wb") as fh:
        fh.write(payload)
    return True


def extract_text(blob: bytes | None) -> str:
    """从旧版消息体的 TLV 里取出正文（UTF-16LE）。"""
    if not blob or len(blob) < 24 or not blob.startswith(b"MSG"):
        return ""

    size = len(blob)
    for i in range(16, size - 8):
        if blob[i] != 0x01:
            continue
        len1 = blob[i + 1] | (blob[i + 2] << 8)
        if blob[i + 3] != 0x01:
            continue
        len2 = blob[i + 4] | (blob[i + 5] << 8)
        if len2 == 0 or len2 % 2 or len1 != len2 + 3:
            continue
        if i + 6 + len2 > size:
            continue
        try:
            text = blob[i + 6:i + 6 + len2].decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        text = text.replace("\x00", "").strip()
        if text:
            return text
    return ""


def message_kind(blob: bytes | None) -> str:
    """粗略判断旧版消息类型，用于给图片/表情这类记录打标记。"""
    if not blob:
        return "unknown"
    lowered = blob.lower()
    if b"dysres" in lowered or b".png" in lowered or b".jpg" in lowered:
        return "image"
    if b"expression" in lowered or b"emoji" in lowered:
        return "emoji"
    return "text"
