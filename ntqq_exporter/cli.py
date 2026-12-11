"""命令行入口。

典型用法：

    # 1. 看本机有什么
    python -m ntqq_exporter locate

    # 2. 抓密钥（需要 QQ 在线，并在等待期间触发一次开库）
    python -m ntqq_exporter key --wait 180

    # 3. 解密主库
    python -m ntqq_exporter decrypt --key <hex> --out decrypted.db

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

from . import __version__
from .decrypt import decrypt_database, read_salt, scan_databases, is_encrypted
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
    from .frida_hook import capture_keys

    try:
        keys = capture_keys(
            wait_seconds=args.wait,
            match_file=args.file,
            on_event=lambda kind, payload: print(f"[{kind}] {payload}", file=sys.stderr),
        )
    except RuntimeError as exc:
        print(f"失败：{exc}", file=sys.stderr)
        return 1

    if not keys:
        print("没抓到密钥。常见原因：\n"
              "  · QQ 已经把库打开了，钩子挂晚了\n"
              "  · 等待期间没有触发开库动作\n"
              "建议：保持钩子运行，然后在 QQ 里打开消息管理器或导出一份聊天记录。",
              file=sys.stderr)
        return 2

    payload = [
        {"file": k.file_name, "path": k.db_path, "nKey": k.n_key, "key": k.key_hex}
        for k in keys
    ]
    _json(payload)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print(f"已写入 {args.out}", file=sys.stderr)
    return 0


def cmd_decrypt(args) -> int:
    src = args.db or _pick_msg_db()
    if not src:
        print("找不到 nt_msg.db，请用 --db 指定", file=sys.stderr)
        return 1
    if not is_encrypted(src):
        print(f"{src} 不是加密库（可能已经是明文）", file=sys.stderr)
        return 1

    key_path = args.key
    if len(key_path) == 64:
        key_hex = key_path
    else:
        try:
            with open(key_path, encoding="utf-8") as fh:
                data = json.load(fh)
            first = data[0] if isinstance(data, list) else data
            key_hex = first["key"]
        except Exception as exc:
            print(f"读密钥文件失败：{exc}", file=sys.stderr)
            return 1

    key = bytes.fromhex(key_hex)
    salt = read_salt(src)
    print(f"源文件 {src}\nsalt {salt.hex()}\n密钥 {len(key)} 字节", file=sys.stderr)

    out = args.out or os.path.splitext(src)[0] + "_plain.db"
    stats = decrypt_database(
        src, out, key,
        progress=lambda done, total: print(f"  {done}/{total}", file=sys.stderr),
    )
    _json({**stats, "salt": salt.hex()})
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


def _pick_msg_db() -> str | None:
    accounts = list_accounts()
    for acc in accounts:
        if acc.get("has_msg_db"):
            return acc["msg_db"]
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ntqq_exporter",
        description="导出本机 NTQQ / 旧版 PCQQ 的聊天记录（仅限自己的账号）",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("locate", help="查看 QQ 安装目录与数据库位置")
    p.set_defaults(func=cmd_locate)

    p = sub.add_parser("key", help="从运行中的 QQ 进程抓取数据库密钥")
    p.add_argument("--wait", type=int, default=180, help="等待秒数，默认 180")
    p.add_argument("--file", help="只等某个文件名，如 nt_msg.db")
    p.add_argument("--out", help="把结果写到 JSON 文件")
    p.set_defaults(func=cmd_key)

    p = sub.add_parser("decrypt", help="解密 nt_msg.db")
    p.add_argument("--db", help="加密库路径，默认自动找第一个账号的 nt_msg.db")
    p.add_argument("--key", required=True, help="64 位十六进制密钥，或 key 命令输出的 JSON 路径")
    p.add_argument("--out", help="输出路径")
    p.set_defaults(func=cmd_decrypt)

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
