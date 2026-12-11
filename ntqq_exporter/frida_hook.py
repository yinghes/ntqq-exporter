"""通过 Frida 从运行中的 QQ 进程取出数据库密钥。

原理：NTQQ 把密钥交给 `sqlite3_key(db, pkey, nkey)`，这个函数在
`KernelUtil.dll` 里。钩住它，读出第二个参数就是明文密钥。

三个实操要点：

1. **必须挂主进程**：QQ.exe 有多个进程（Electron 的 GPU / 渲染 / 网络），
   只有加载了 `wrapper.node` 的那个才持有数据库句柄。
2. **64 位 Python 可以挂 32 位 QQ**：frida 会自动拉起对应的 helper 进程，
   不需要另装 32 位解释器。
3. **密钥只在开库时出现一次**：QQ 登录后就把库打开了，之后再挂钩子抓不到。
   所以要么在登录瞬间挂（spawn 方式，可能被安全模块掐断），
   要么让 QQ 重新打开一次库——最可靠的办法是在 QQ 里"导出聊天记录"，
   导出动作会打开目标文件并调用同样的密钥函数。

已知不适用的场景：
- 用 `frida.spawn` 拉起 QQ 再挂钩，会在加载阶段被 QQ 的安全模块终止
  （表现为连接被重置），实测成功率很低，不建议作为默认路径。
- 退出登录再重新登录不一定重新打开消息库；重启进程才行。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

# KernelUtil.dll 中 sqlite3_key 的特征码。
# 不同 QQ 版本可能位移，但这段字节在 9.7 ~ 9.9 系列都稳定。
KEY_FUNC_PATTERN = "55 8b ec 56 6b 75 10 11 83 7d 10 10 74 0d 68 17 02 00 00 e8"
NAME_FUNC_PATTERN = "55 8B EC FF 75 0C FF 75 08 E8 B8 D1 02 00 59 59 85"

HOOK_SCRIPT = r"""
const ku = Module.load('KernelUtil.dll');

function findOne(pattern) {
    pattern = pattern.replaceAll("##", "").replaceAll(" ", "").toLowerCase()
        .replace(/\s/g, '').replace(/(.{2})/g, "$1 ");
    const hits = Memory.scanSync(ku.base, ku.size, pattern);
    if (hits.length !== 1) {
        throw new Error('pattern hits=' + hits.length);
    }
    return hits[0].address;
}

function toHex(buf) {
    const bytes = new Uint8Array(buf);
    const parts = [];
    for (let i = 0; i < bytes.length; i++) {
        parts.push(('00' + bytes[i].toString(16)).slice(-2));
    }
    return parts.join('');
}

const keyFunc = findOne("%KEY%");
const nameFunc = findOne("%NAME%");
const getName = new NativeFunction(nameFunc, 'pointer', ['pointer', 'pointer']);

send({ready: true});

Interceptor.attach(keyFunc, {
    onEnter: function (args) {
        try {
            const dbPath = getName(args[0], ptr(0)).readUtf8String();
            const nKey = args[2].toInt32();
            send({
                db: dbPath,
                file: dbPath.split('\\').pop(),
                nKey: nKey,
                key: nKey > 0 ? toHex(args[1].readByteArray(nKey)) : ''
            });
        } catch (e) {
            send({err: e.message});
        }
    }
});
"""


@dataclass
class CapturedKey:
    db_path: str
    file_name: str
    n_key: int
    key_hex: str

    @property
    def key_bytes(self) -> bytes:
        return bytes.fromhex(self.key_hex)


def _frida():
    try:
        import frida
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("需要 frida：pip install frida") from exc
    return frida


def list_qq_processes() -> list[int]:
    """列出所有 QQ.exe 进程号。"""
    frida = _frida()
    device = frida.get_local_device()
    return [p.pid for p in device.enumerate_processes() if p.name.lower() == "qq.exe"]


def find_main_process() -> int | None:
    """找出加载了 wrapper.node 的那个 QQ 进程（主进程）。"""
    frida = _frida()
    device = frida.get_local_device()
    pids = list_qq_processes()
    if not pids:
        return None

    for pid in pids:
        try:
            session = device.attach(pid)
        except Exception:
            continue
        try:
            script = session.create_script(
                "send(Process.enumerateModules().map(m => m.name.toLowerCase()));"
            )
            names: list[str] = []
            script.on("message", lambda m, d: names.extend(m.get("payload") or []))
            script.load()
            time.sleep(0.6)
        finally:
            try:
                session.detach()
            except Exception:
                pass
        if any("wrapper.node" in n for n in names):
            return pid

    return pids[0]


def capture_keys(
    pid: int | None = None,
    wait_seconds: int = 180,
    match_file: str | None = None,
    on_event=None,
) -> list[CapturedKey]:
    """挂上钩子等待开库，返回抓到的密钥。

    `match_file` 可以只等某个文件名，比如 `nt_msg.db` 或导出的 `.bak`；
    不传则收集期间出现的所有密钥。
    需要有 QQ 正在运行，并且在等待窗口内触发一次开库动作。
    """
    frida = _frida()

    if pid is None:
        pid = find_main_process()
        if pid is None:
            raise RuntimeError("没找到 QQ 进程，请先登录 QQ")

    device = frida.get_local_device()
    session = device.attach(pid)

    script_code = (
        HOOK_SCRIPT
        .replace("%KEY%", KEY_FUNC_PATTERN)
        .replace("%NAME%", NAME_FUNC_PATTERN)
    )
    script = session.create_script(script_code)

    results: list[CapturedKey] = []

    def handle(message, data):
        if message.get("type") != "send":
            return
        payload = message.get("payload")
        if not isinstance(payload, dict):
            return
        if payload.get("ready"):
            if on_event:
                on_event("ready", payload)
            return
        if payload.get("err"):
            if on_event:
                on_event("error", payload)
            return

        captured = CapturedKey(
            db_path=payload.get("db", ""),
            file_name=payload.get("file", ""),
            n_key=payload.get("nKey", 0),
            key_hex=payload.get("key", ""),
        )
        if not captured.key_hex:
            return
        if match_file and match_file.lower() not in captured.file_name.lower():
            return
        if any(r.file_name == captured.file_name and r.key_hex == captured.key_hex for r in results):
            return
        results.append(captured)
        if on_event:
            on_event("key", captured)

    script.on("message", handle)
    script.load()

    deadline = time.time() + wait_seconds
    try:
        while time.time() < deadline:
            if results and (match_file or True):
                break
            time.sleep(1)
    finally:
        try:
            session.detach()
        except Exception:
            pass

    return results


def capture_keys_json(pid: int | None = None, wait_seconds: int = 180,
                      match_file: str | None = None) -> str:
    """`capture_keys` 的便捷封装，返回 JSON 字符串。"""
    keys = capture_keys(pid=pid, wait_seconds=wait_seconds, match_file=match_file)
    return json.dumps(
        [{"file": k.file_name, "path": k.db_path, "nKey": k.n_key, "key": k.key_hex} for k in keys],
        ensure_ascii=False,
        indent=2,
    )
