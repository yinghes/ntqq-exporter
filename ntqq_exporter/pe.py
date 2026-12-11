"""极简 PE 解析。

只做本项目需要的三件事：节表映射、字节扫描、rip-relative 引用定位。
`wrapper.node` 有一百多兆，纯 Python 逐字节遍历太慢，所以全部基于
`bytes.find` 的前缀筛选，实际扫描在 C 层完成。

之所以要自己解析 PE：`sqlite3_key` 静态链进 `wrapper.node`，不在导出表里
（本版只导出 66 个 C++ 符号），只能靠代码扫描找函数。
"""

from __future__ import annotations

import bisect
import struct

# x64 上 lea/mov 用 rip-relative 寻址时的前缀：REX + opcode + ModRM
_RIP_PREFIXES = [
    bytes((rex, opcode, modrm))
    for rex in (0x48, 0x4C, 0x49)
    for opcode in (0x8D, 0x8B)
    for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D)
]

_PE32 = 0x10B
_PE32_PLUS = 0x20B


class PE:
    """只读的 PE 映像。"""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()

        d = self.data
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"{path} 不是 PE 文件")

        nsec = struct.unpack_from("<H", d, e_lfanew + 6)[0]
        size_opt = struct.unpack_from("<H", d, e_lfanew + 20)[0]
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        self.is_64 = magic == _PE32_PLUS
        if magic not in (_PE32, _PE32_PLUS):
            raise ValueError(f"未知的可选头 magic：{magic:#x}")

        self.image_base = struct.unpack_from(
            "<Q" if self.is_64 else "<I", d, opt + 24
        )[0]

        self.sections: list[tuple[str, int, int, int, int]] = []
        so = opt + size_opt
        for i in range(nsec):
            name = d[so + i * 40: so + i * 40 + 8].rstrip(b"\x00").decode("latin1")
            vsize, va, rsize, rawptr = struct.unpack_from("<IIII", d, so + i * 40 + 8)
            self.sections.append((name, va, vsize, rawptr, rsize))

        self._starts: list[int] | None = None
        self._ends: list[int] | None = None

    # ── 地址换算 ───────────────────────────────────────────────
    def off2rva(self, off: int) -> int | None:
        for _name, va, vsize, rawptr, rsize in self.sections:
            if rawptr <= off < rawptr + rsize:
                return va + (off - rawptr)
        return None

    def rva2off(self, rva: int) -> int | None:
        for _name, va, vsize, rawptr, rsize in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return rawptr + (rva - va)
        return None

    def section_of(self, rva: int) -> str | None:
        for name, va, vsize, _rawptr, rsize in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return name
        return None

    def text(self) -> tuple[int, bytes]:
        """返回 (.text 的 RVA, 内容)。"""
        for name, va, _vsize, rawptr, rsize in self.sections:
            if name == ".text":
                return va, self.data[rawptr:rawptr + rsize]
        raise ValueError("找不到 .text 节")

    # ── 扫描 ──────────────────────────────────────────────────
    def find(self, needle: bytes) -> list[int]:
        """返回所有命中的文件偏移。"""
        hits, i = [], 0
        while True:
            j = self.data.find(needle, i)
            if j < 0:
                return hits
            hits.append(j)
            i = j + 1

    def find_rva(self, needle: bytes) -> list[int]:
        return [r for r in (self.off2rva(o) for o in self.find(needle)) if r is not None]

    def refs_to(self, rva: int) -> list[int]:
        """找出所有 rip-relative 引用该地址的指令地址（返回指令起始 RVA）。

        匹配不到时返回空列表。注意只覆盖 lea/mov 两类常见形式，
        足以定位编译器生成的字符串引用。
        """
        text_rva, body = self.text()
        seen = set()
        for prefix in _RIP_PREFIXES:
            i = 0
            while True:
                p = body.find(prefix, i)
                if p < 0:
                    break
                i = p + 1
                if p + 7 > len(body):
                    continue
                disp = struct.unpack_from("<i", body, p + 3)[0]
                if text_rva + p + 7 + disp == rva:
                    seen.add(text_rva + p)
        return sorted(seen)

    # ── 函数边界 ──────────────────────────────────────────────
    def _unwind_table(self) -> tuple[list[int], list[int]]:
        """解析 `.pdata`，返回 (所有函数起始 RVA, 对应结束 RVA)，按起始排序。

        x64 的异常处理要求每个函数在 `.pdata` 里登记 RUNTIME_FUNCTION
        (BeginAddress, EndAddress, UnwindInfo)。这是编译器写进去的权威边界，
        比"往回找 0xCC 填充"可靠——实测 9.9.37 里 `nt_sqlite3_key` 和
        `nt_sqlite3_key_v2` 是紧挨着的，中间一个填充字节都没有。
        """
        if self._starts is not None:
            return self._starts, self._ends

        starts, ends = [], []
        for name, _va, _vsize, rawptr, rsize in self.sections:
            if name != ".pdata":
                continue
            body = self.data[rawptr:rawptr + rsize]
            for i in range(len(body) // 12):
                begin, end, _unwind = struct.unpack_from("<III", body, i * 12)
                if begin:
                    starts.append(begin)
                    ends.append(end)
            break

        pairs = sorted(zip(starts, ends))
        self._starts = [p[0] for p in pairs]
        self._ends = [p[1] for p in pairs]
        return self._starts, self._ends

    def function_start(self, rva: int, max_back: int = 0x1000) -> int | None:
        """给定函数体内的任意地址，返回函数起始 RVA。"""
        starts, ends = self._unwind_table()
        if starts:
            i = bisect.bisect_right(starts, rva) - 1
            if i >= 0 and starts[i] <= rva < ends[i]:
                return starts[i]

        return self._scan_back_prologue(rva, max_back)

    def _scan_back_prologue(self, rva: int, max_back: int) -> int | None:
        """`.pdata` 缺失时的退路：往回跳过 `0xCC` 填充。"""
        off = self.rva2off(rva)
        if off is None:
            return None

        d = self.data
        lo = max(0, off - max_back)
        i = off - 1
        while i > lo:
            if d[i] == 0xCC and d[i + 1] != 0xCC:
                cand = self.off2rva(i + 1)
                if cand is not None and cand < rva and self._plausible_start(cand):
                    return cand
            i -= 1
        return None

    def _plausible_start(self, rva: int) -> bool:
        off = self.rva2off(rva)
        if off is None or off >= len(self.data):
            return False
        b = self.data[off]
        if b == 0xCC:
            return False
        # x64 常见序言：push rbx/rbp/rsi/rdi、sub rsp、REX 前缀、jmp 桩
        return b in (0x40, 0x41, 0x44, 0x48, 0x4C, 0x53, 0x55, 0x56, 0x57, 0xE9)
