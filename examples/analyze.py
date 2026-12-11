"""读导出的 CSV，出几个基础统计。

用法：
    python examples/analyze.py chat.csv
"""

import csv
import collections
import datetime
import statistics
import sys


def load(path):
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            stamp = row.get("时间", "")
            text = (row.get("内容") or "").strip()
            if not stamp or not text or text.startswith("["):
                continue
            try:
                when = datetime.datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            rows.append({
                "when": when,
                "who": row.get("方向", ""),
                "text": text,
            })
    return rows


def main(path):
    rows = load(path)
    if not rows:
        print("没有可用记录（可能全是图片/表情）")
        return

    rows.sort(key=lambda r: r["when"])
    days = collections.Counter(r["when"].date() for r in rows)
    per_day = sorted(days.values())

    print(f"记录数      {len(rows):,}")
    print(f"时间范围    {rows[0]['when']:%Y-%m-%d} → {rows[-1]['when']:%Y-%m-%d}")
    print(f"有记录天数  {len(days)}")
    print(f"日均        {len(rows) / len(days):.1f} 条")
    print(f"中位数      {statistics.median(per_day):.0f} 条/天")
    print(f"单日最高    {max(per_day)} 条（{days.most_common(1)[0][0]}）")

    mine = sum(1 for r in rows if r["who"] == "我")
    print(f"发言分布    我 {mine / len(rows) * 100:.1f}% / 对方 {(len(rows) - mine) / len(rows) * 100:.1f}%")

    print("\n按月：")
    by_month = collections.Counter(r["when"].strftime("%Y-%m") for r in rows)
    for month in sorted(by_month):
        bar = "▇" * max(1, round(by_month[month] / max(by_month.values()) * 30))
        print(f"  {month}  {by_month[month]:>6,}  {bar}")

    print("\n小时分布（前 6）：")
    by_hour = collections.Counter(r["when"].hour for r in rows)
    for hour, count in by_hour.most_common(6):
        print(f"  {hour:02d} 点  {count:>6,}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(1)
    main(sys.argv[1])
