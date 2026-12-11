"""通过 Frida 从运行中的 QQ 进程取出数据库口令。

原理：NTQQ 把口令交给 `sqlite3_key(db, pkey, nkey)`，而这个调用被腾讯
包了一层，函数名分别是 `nt_sqlite3_key` / `nt_sqlite3_key_v2`。
钩住它们，读参数就是明文口令。

**为什么要按字符串锚定，而不是写死特征码**

9.9.37 起旧的 20 字节特征码在 `wrapper.node` 里已经 0 命中（腾讯换了实现），
而 `wrapper.node` 只导出 66 个 C++ 符号，`sqlite3_key` 不在导出表里。
现在的位置靠三步定位，不依赖机器码常量：

1. 在 `.rdata` 找日志串 `nt_sqlite3_key_v2: db=%p zDb=%s`
2. 在 `.text` 找引用它的 `lea rdx,[rip+disp]`
3. 从引用处往回跳过 `0xCC` 填充，得到函数起点

这样只要腾讯不改日志文案，跨版本就能自己找到。

三个实操要点：

1. **必须挂主进程**：QQ.exe 有多个进程（Electron 的 GPU / 渲染 / 网络），
   只有加载了 `wrapper.node` 的那个才持有数据库句柄。
2. **口令只在开库时出现**：挂晚了抓不到。9.9.37 实测钩上之后不用手动
   触发也会命中（QQ 会周期性重开库），但保险起见仍建议在 QQ 里打开一次
   消息管理器。
3. **抓到的多半是口令，不是 AES 密钥**：16 字节口令要经过
   PBKDF2-HMAC-SHA512(iter=4000) 派生才能当 AES-256 密钥用。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from .locate import find_install_dir, find_versions, find_wrapper_node
from .pe import PE

# 定位锚点：腾讯自己的日志文案。改文案会让定位失效，但比机器码稳定得多。
KEY_LOG_V2 = b"nt_sqlite3_key_v2: db=%p zDb=%s\x00"
KEY_LOG_V1 = b"nt_sqlite3_key: db=%p\x00"


@dataclass
class KeySpec:
    """一个待挂钩的密钥函数。"""

    label: str          # key_v2 / key_v1
    rva: int            # 函数在模块内的偏移
    nargs: int          # 参数个数
    arg_key: int        # 口令指针是第几个参数（0 基）
    arg_nkey: int       # 口令长度是第几个参数
    arg_dbname: int | None = None   # zDbName，仅 _v2 有

    def to_js(self) -> str:
        return (
            "{label: '%s', rva: 0x%X, key: %d, nkey: %d, dbname: %s}"
            % (self.label, self.rva, self.arg_key, self.arg_nkey,
               "null" if self.arg_dbname is None else self.arg_dbname)
        )


@dataclass
class CapturedKey:
    db_ptr: str
    db_name: str
    n_key: int
    key_hex: str
    source: str = ""

    @property
    def key_bytes(self) -> bytes:
        return bytes.fromhex(self.key_hex)


def locate_key_functions(wrapper_path: str | None = None) -> list[KeySpec]:
    """在 `wrapper.node` 里定位两个密钥函数。

    找不到时抛 RuntimeError，并在信息里带上 QQ 版本，方便判断是不是
    又改了实现。
    """
    if wrapper_path is None:
        install = find_install_dir()
        if not install:
            raise RuntimeError("没找到 QQ 安装目录，请用 --wrapper 指定 wrapper.node")
        wrapper_path = find_wrapper_node(install)
        if not wrapper_path:
            raise RuntimeError(f"在 {install} 下没找到 wrapper.node")

    pe = PE(wrapper_path)

    # 锚点 → (标签, 参数个数, 口令下标, 长度下标, zDb 下标)
    plans = [
        (KEY_LOG_V2, "key_v2", 4, 2, 3, 1),
        (KEY_LOG_V1, "key_v1", 3, 1, 2, None),
    ]

    specs: list[KeySpec] = []
    for needle, label, nargs, arg_key, arg_nkey, arg_dbname in plans:
        string_rvas = pe.find_rva(needle)
        if not string_rvas:
            continue
        found = None
        for rva in string_rvas:
            for ref in pe.refs_to(rva):
                start = pe.function_start(ref)
                if start is not None:
                    found = start
                    break
            if found is not None:
                break
        if found is None:
            continue
        specs.append(KeySpec(label, found, nargs, arg_key, arg_nkey, arg_dbname))

    if not specs:
        install = find_install_dir()
        versions = find_versions(install)[:3] if install else []
        raise RuntimeError(
            "在 wrapper.node 里没定位到 nt_sqlite3_key(_v2)。"
            f"文件：{wrapper_path}；QQ 版本：{versions or '未知'}。"
            "腾讯可能又改了日志文案，需要重新找锚点。"
        )
    return specs


HOOK_SCRIPT = r"""
const mod = Process.findModuleByName('wrapper.node');
if (!mod) {
    send({err: 'wrapper.node 未加载'});
} else {
    send({ready: true, base: mod.base.toString(), size: mod.size});

    const specs = [%SPECS%];

    function toHex(buf) {
        const b = new Uint8Array(buf), out = [];
        for (let i = 0; i < b.length; i++) out.push(('0' + b[i].toString(16)).slice(-2));
        return out.join('');
    }

    specs.forEach(function (s) {
        const addr = mod.base.add(s.rva);
        try {
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    try {
                        const nKey = args[s.nkey].toInt32();
                        let dbName = '';
                        if (s.dbname !== null) {
                            try { dbName = args[s.dbname].readUtf8String(); } catch (e) {}
                        }
                        send({
                            fn: s.label,
                            db: args[0].toString(),
                            dbname: dbName,
                            nKey: nKey,
                            key: (nKey > 0 && nKey <= 128)
                                ? toHex(args[s.key].readByteArray(nKey)) : ''
                        });
                    } catch (e) { send({err: s.label + ': ' + e.message}); }
                }
            });
            send({hooked: s.label, addr: addr.toString()});
        } catch (e) {
            send({err: s.label + ' 挂钩失败: ' + e.message});
        }
    });
}
"""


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
                "send(Process.enumerateModules()"
                ".filter(m => m.name.toLowerCase().indexOf('wrapper') >= 0)"
                ".map(m => m.name));"
            )
            names: list[str] = []
            script.on("message", lambda m, d: names.extend(m.get("payload") or []))
            script.load()
            time.sleep(0.5)
        finally:
            try:
                session.detach()
            except Exception:
                pass
        if names:
            return pid

    return pids[0]


def capture_keys(
    pid: int | None = None,
    wait_seconds: int = 180,
    on_event=None,
    wrapper_path: str | None = None,
) -> list[CapturedKey]:
    """挂上钩子等待开库，返回抓到的口令。

    需要有 QQ 正在运行，并且在等待窗口内触发一次开库动作
    （9.9.37 实测不触发也会命中，旧版本可能需要打开消息管理器）。
    """
    frida = _frida()
    specs = locate_key_functions(wrapper_path)

    if pid is None:
        pid = find_main_process()
        if pid is None:
            raise RuntimeError("没找到 QQ 进程，请先登录 QQ")

    device = frida.get_local_device()
    session = device.attach(pid)

    script = session.create_script(
        HOOK_SCRIPT.replace("%SPECS%", ", ".join(s.to_js() for s in specs))
    )
    results: list[CapturedKey] = []

    def handle(message, data):
        if message.get("type") != "send":
            return
        payload = message.get("payload")
        if not isinstance(payload, dict):
            return
        if payload.get("ready") or payload.get("hooked") or payload.get("err"):
            if on_event:
                on_event(
                    "ready" if payload.get("ready") else
                    "hooked" if payload.get("hooked") else "error",
                    payload,
                )
            return

        captured = CapturedKey(
            db_ptr=payload.get("db", ""),
            db_name=payload.get("dbname", ""),
            n_key=payload.get("nKey", 0),
            key_hex=payload.get("key", ""),
            source=payload.get("fn", ""),
        )
        if not captured.key_hex:
            return
        if any(r.key_hex == captured.key_hex for r in results):
            return
        results.append(captured)
        if on_event:
            on_event("key", captured)

    script.on("message", handle)
    script.load()

    deadline = time.time() + wait_seconds
    try:
        while time.time() < deadline and not results:
            time.sleep(1)
    finally:
        try:
            session.detach()
        except Exception:
            pass

    return results


def capture_keys_json(pid: int | None = None, wait_seconds: int = 180,
                      wrapper_path: str | None = None) -> str:
    """`capture_keys` 的便捷封装，返回 JSON 字符串。"""
    keys = capture_keys(pid=pid, wait_seconds=wait_seconds,
                        wrapper_path=wrapper_path)
    return json.dumps(
        [{"db": k.db_ptr, "dbName": k.db_name, "nKey": k.n_key,
          "key": k.key_hex, "source": k.source} for k in keys],
        ensure_ascii=False,
        indent=2,
    )
