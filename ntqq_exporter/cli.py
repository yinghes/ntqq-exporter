"""命令行入口。

典型用法：

    # 1. 看本机有什么
    python -m ntqq_exporter locate

    # 2. 抓口令（需要 QQ 在线）
    python -m ntqq_exporter key --wait 120 --out keys.json

    # 3. 解密主库（口令 → 密钥的派生在这一步做）
    python -m ntqq_exporter decrypt --key keys.json --out decrypted.db

    # 4. 看会话
    python -m ntqq_exporter list --db decrypted.db

    # 5. 导出某个会话
    python -m ntqq_exporter export --db decrypted.db --peer u_xxxx --out chat.csv
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .decrypt import (
    KDF_HASH,
    KDF_ITERATIONS,
    decrypt_database,
    is_encrypted,
    probe_key,
    read_salt,
    scan_databases,
)
from .exporter import export_conversation, list_conversations, self_uin
from .locate import (
    data_root,
    find_install_dir,
    find_versions,
    find_wrapper_node,
    global_db_dir,
    list_accounts,
)


def _json(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def cmd_locate(args) -> int:
    install = find_install_dir()
    accounts = list_accounts()

    info = {
        "install_dir": install,
        "versions": find_versions(install) if install else [],
        "wrapper_node": find_wrapper_node(install) if install else None,
        "data_root": str(data_root()),
        "global_db_dir": str(global_db_dir()),
        "accounts": accounts,
    }

    if accounts:
        db_dir = accounts[0]["db_dir"]
        info["databases_in_first_account"] = [
            {"name": d["name"], "size": d["size"], "salt": d["salt"]}
            for d in scan_databases(db_dir)
        ]

    _json(info)
    return 0


def cmd_key(args) -> int:
    from .frida_hook import capture_keys, locate_key_functions

    if args.show_targets:
        specs = locate_key_functions(args.wrapper)
        _json([{"label": s.label, "rva": hex(s.rva), "args": s.nargs} for s in specs])
        return 0

    try:
        keys = capture_keys(
            wait_seconds=args.wait,
            wrapper_path=args.wrapper,
            on_event=lambda kind, payload: print(f"[{kind}] {payload}", file=sys.stderr),
        )
    except RuntimeError as exc:
        print(f"失败：{exc}", file=sys.stderr)
        return 1

    if not keys:
        print("没抓到口令。常见原因：\n"
              "  · QQ 已经把库打开了，钩子挂晚了\n"
              "  · 等待期间没有触发开库动作\n"
              "建议：保持钩子运行，然后在 QQ 里打开消息管理器或导出一份聊天记录。",
              file=sys.stderr)
        return 2

    payload = [
        {"db": k.db_ptr, "dbName": k.db_name, "nKey": k.n_key,
         "key": k.key_hex, "source": k.source}
        for k in keys
    ]
    _json(payload)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print(f"已写入 {args.out}", file=sys.stderr)
    return 0


def _load_secrets(key_arg: str) -> list[bytes]:
    """密钥来源：64/32 位十六进制串，或 key 命令输出的 JSON（单条或列表）。"""
    candidate = key_arg.strip()
    if len(candidate) in (32, 64) and all(c in "0123456789abcdefABCDEF" for c in candidate):
        return [bytes.fromhex(candidate)]

    with open(key_arg, encoding="utf-8") as fh:
        data = json.load(fh)

    entries = data if isinstance(data, list) else [data]
    secrets = []
    for entry in entries:
        value = entry if isinstance(entry, str) else entry.get("key")
        if not value:
            continue
        try:
            secrets.append(bytes.fromhex(value))
        except ValueError:
            continue
    return secrets


def _pick_db(explicit: str | None) -> str | None:
    """没指定时取最大的那个 nt_msg.db——多账号下通常就是当前在用的账号。"""
    if explicit:
        return explicit
    accounts = [a for a in list_accounts() if a.get("has_msg_db")]
    if not accounts:
        return None
    accounts.sort(key=lambda a: os.path.getsize(a["msg_db"]), reverse=True)
    return accounts[0]["msg_db"]


def cmd_decrypt(args) -> int:
    src = _pick_db(args.db)
    if not src:
        print("找不到 nt_msg.db，请用 --db 指定", file=sys.stderr)
        return 1
    if not is_encrypted(src):
        print(f"{src} 不是加密库（可能已经是明文）", file=sys.stderr)
        return 1

    secrets = _load_secrets(args.key)
    if not secrets:
        print("密钥文件里没有可用的 key 字段", file=sys.stderr)
        return 1

    out = args.out or os.path.splitext(src)[0] + "_plain.db"
    print(f"源文件 {src}\nsalt {read_salt(src).hex()}\n候选口令 {len(secrets)} 个",
          file=sys.stderr)

    started = time.time()
    try:
        stats = decrypt_database(
            src, out, secrets,
            raw_key=args.raw_key,
            iterations=args.iter,
            hash_name=args.hash,
            progress=lambda done, total: print(f"  {done}/{total}", file=sys.stderr),
        )
    except ValueError as exc:
        print(f"解密失败：{exc}", file=sys.stderr)
        print("提示：如果这是 9.7~9.9 的老库，试试 --raw-key；"
              "如果是新版本，确认 key 命令是在开库动作之前挂上的。", file=sys.stderr)
        return 2

    stats["seconds"] = round(time.time() - started, 2)
    _json(stats)
    return 0


def cmd_probe(args) -> int:
    """只解页 1 做校验，不写整库。排查密钥问题时用。"""
    src = _pick_db(args.db)
    if not src:
        print("找不到 nt_msg.db，请用 --db 指定", file=sys.stderr)
        return 1

    secrets = _load_secrets(args.key)
    for secret in secrets:
        key, info = probe_key(src, secret, raw_key=args.raw_key,
                              iterations=args.iter, hash_name=args.hash)
        info["secret_prefix"] = secret[:4].hex()
        info["matched"] = bool(key)
        _json(info)
    return 0


def cmd_list(args) -> int:
    peer_info = list_conversations(args.db, kind=args.kind)
    uin = self_uin(args.db) if args.kind == "c2c" else None

    _json({
        "self_uin": uin,
        "total": sum(p["count"] for p in peer_info),
        "conversations": peer_info[: args.limit],
    })
    return 0


def cmd_export(args) -> int:
    result = export_conversation(
        args.db, args.peer, args.out, kind=args.kind, limit=args.limit
    )
    _json(result)
    return 0


def cmd_bak(args) -> int:
    from .pcqq import prepare_bak, rekey_to_plain, strip_private_header

    src = args.file
    work = args.work or os.path.splitext(src)[0] + "_copy.db"
    prepare_bak(src, work)
    print(f"副本 {work}", file=sys.stderr)

    result = rekey_to_plain(work, args.key, pid=args.pid)
    _json(result)

    if result.get("rekey") != 0:
        print("rekey 未成功：密钥不对，或该文件不是这个 QQ 版本导出的",
              file=sys.stderr)
        return 2

    if strip_private_header(work):
        print("已剥离 1024 字节私有头", file=sys.stderr)

    print(f"明文库 {work}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ntqq_exporter",
        description="导出本机 NTQQ / 旧版 PCQQ 的聊天记录（仅限自己的账号）",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("locate", help="查看 QQ 安装目录与数据库位置")
    p.set_defaults(func=cmd_locate)

    p = sub.add_parser("key", help="从运行中的 QQ 进程抓数据库口令")
    p.add_argument("--wait", type=int, default=180, help="等待秒数，默认 180")
    p.add_argument("--out", help="把结果写到 JSON 文件")
    p.add_argument("--wrapper", help="手动指定 wrapper.node 路径")
    p.add_argument("--show-targets", action="store_true",
                   help="只打印定位到的函数地址，不挂钩")
    p.set_defaults(func=cmd_key)

    p = sub.add_parser("decrypt", help="解密 nt_msg.db")
    p.add_argument("--db", help="加密库路径，默认自动找第一个账号的 nt_msg.db")
    p.add_argument("--key", required=True,
                   help="十六进制口令/密钥，或 key 命令输出的 JSON 路径")
    p.add_argument("--out", help="输出路径")
    p.add_argument("--raw-key", action="store_true",
                   help="把输入当作裸 AES 密钥，不做 PBKDF2 派生（老版本用）")
    p.add_argument("--iter", type=int, default=KDF_ITERATIONS,
                   help=f"PBKDF2 迭代次数，默认 {KDF_ITERATIONS}")
    p.add_argument("--hash", default=KDF_HASH,
                   choices=("sha1", "sha256", "sha512"),
                   help=f"PBKDF2 摘要算法，默认 {KDF_HASH}")
    p.set_defaults(func=cmd_decrypt)

    p = sub.add_parser("probe", help="只校验页 1，判断口令对不对")
    p.add_argument("--db", help="加密库路径")
    p.add_argument("--key", required=True, help="口令/密钥或 JSON 路径")
    p.add_argument("--raw-key", action="store_true")
    p.add_argument("--iter", type=int, default=KDF_ITERATIONS)
    p.add_argument("--hash", default=KDF_HASH, choices=("sha1", "sha256", "sha512"))
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("list", help="列出会话")
    p.add_argument("--db", required=True, help="已解密库路径")
    p.add_argument("--kind", choices=("c2c", "group"), default="c2c")
    p.add_argument("--limit", type=int, default=30)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("export", help="导出单个会话为 CSV")
    p.add_argument("--db", required=True, help="已解密库路径")
    p.add_argument("--peer", required=True, help="会话 uid（用 list 命令查）")
    p.add_argument("--out", required=True, help="输出 CSV 路径")
    p.add_argument("--kind", choices=("c2c", "group"), default="c2c")
    p.add_argument("--limit", type=int)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("bak", help="解密旧版 QQ 的 .bak 导出文件")
    p.add_argument("--file", required=True, help=".bak 路径")
    p.add_argument("--key", required=True, help="该系统文件的密钥（hex）")
    p.add_argument("--work", help="工作副本路径")
    p.add_argument("--pid", type=int, help="指定 QQ 进程号")
    p.set_defaults(func=cmd_bak)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
