"""定位 NTQQ 的安装目录与数据目录。

NTQQ（QQ 9.9.x）有几个反直觉的地方，值得写进代码：

1. 启动器 `QQ.exe` 的文件版本号永远停在出厂的版本，真正的程序在
   `versions/<版本号>/resources/app` 下，判断版本要看目录名。
2. 安装路径不一定是默认位置，常见的有 `C:\\QQNT`、`Program Files\\Tencent\\QQNT`、
   `AppData\\Local\\Programs\\Tencent\\QQNT`。
3. 数据库在 `Documents\\Tencent Files\\<QQ号>\\nt_qq\\nt_db\\nt_msg.db`。
"""

from __future__ import annotations

import os
import winreg
from pathlib import Path

QQ_EXE_NAMES = ("QQ.exe",)

INSTALL_CANDIDATES = (
    r"C:\QQNT",
    r"C:\Program Files\Tencent\QQNT",
    r"C:\Program Files (x86)\Tencent\QQNT",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs\Tencent\QQNT"),
    os.path.expandvars(r"%LOCALAPPDATA%\Tencent\QQNT"),
)


def find_install_dir() -> str | None:
    """按常见路径 + 注册表卸载项找 QQ 安装目录。"""
    for candidate in INSTALL_CANDIDATES:
        if candidate and os.path.isfile(os.path.join(candidate, "QQ.exe")):
            return candidate

    for hive, path in (
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\QQNT"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Tencent\QQNT"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Tencent\QQNT"),
    ):
        try:
            with winreg.OpenKey(hive, path) as key:
                for value_name in ("InstallPath", "Install Dir", "Path"):
                    try:
                        value, _ = winreg.QueryValueEx(key, value_name)
                    except OSError:
                        continue
                    if value and os.path.isfile(os.path.join(value, "QQ.exe")):
                        return value
        except OSError:
            continue

    return None


def find_versions(install_dir: str) -> list[str]:
    """列出 `versions` 下的版本目录，按名字降序（新的在前）。"""
    version_dir = os.path.join(install_dir, "versions")
    if not os.path.isdir(version_dir):
        return []
    names = [
        name for name in os.listdir(version_dir)
        if os.path.isdir(os.path.join(version_dir, name))
    ]
    return sorted(names, reverse=True)


def find_wrapper_node(install_dir: str, version: str | None = None) -> str | None:
    """定位 `wrapper.node` —— 密钥所在的模块就在这个文件里映射进进程。

    只有加载了 wrapper.node 的 QQ.exe 才是主进程，钩子必须挂在它上面。
    """
    versions = [version] if version else find_versions(install_dir)
    for name in versions:
        if not name:
            continue
        candidate = Path(install_dir) / "versions" / name / "resources" / "app" / "wrapper.node"
        if candidate.is_file():
            return str(candidate)
    return None


def data_root() -> Path:
    """`Documents\\Tencent Files`。"""
    return Path(os.path.expanduser("~")) / "Documents" / "Tencent Files"


def list_accounts() -> list[dict]:
    """列出本机所有带 nt_qq 数据目录的 QQ 号。"""
    accounts = []
    root = data_root()
    if not root.is_dir():
        return accounts

    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or not entry.name.isdigit():
            continue
        db_dir = entry / "nt_qq" / "nt_db"
        if db_dir.is_dir():
            accounts.append({
                "uin": entry.name,
                "db_dir": str(db_dir),
                "msg_db": str(db_dir / "nt_msg.db"),
                "has_msg_db": (db_dir / "nt_msg.db").is_file(),
            })
    return accounts


def global_db_dir() -> Path:
    """`nt_qq\\global\\nt_db`，登录态、设置这类全局库在这里。"""
    return data_root() / "nt_qq" / "global" / "nt_db"
