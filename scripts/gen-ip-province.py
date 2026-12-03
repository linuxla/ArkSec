#!/usr/bin/env python3
"""把 ip2region 的 IPv4 归属源数据压成"只含省份"的紧凑表。

用法:
    python scripts/gen-ip-province.py <ipv4_source.txt> <out.tsv.gz>

输入行格式（ip2region v4）:
    1.0.1.0|1.0.3.255|中国|福建省|福州市|中国电信|CN

输出（gzip 压缩的 TSV，每行一个已合并的网段）:
    起始IP(整数)\t结束IP(整数)\t省份简称

设计取舍:
  * 只要省级，不要城市/运营商 —— 企业资产地图的粒度就是省，级别越细文件越大、
    而且容易被误读成"精确到城市"。
  * 相邻同省网段合并，显著压小体积。
  * 省份统一成简称（广东 / 内蒙古），与 assets.icp 的 ProvinceOfICP 口径一致，
    避免地图上出现"广东省"与"广东"两个点。
"""

import gzip
import sys

# 省级行政区全称 -> 简称。显式列举，不做正则截断：
# "内蒙古自治区" 截断会变成 "内蒙古自治" 这类错误。
PROVINCE_SHORT = {
    "北京市": "北京", "天津市": "天津", "上海市": "上海", "重庆市": "重庆",
    "河北省": "河北", "河南省": "河南", "云南省": "云南", "辽宁省": "辽宁",
    "黑龙江省": "黑龙江", "湖南省": "湖南", "安徽省": "安徽", "山东省": "山东",
    "新疆维吾尔自治区": "新疆", "江苏省": "江苏", "浙江省": "浙江", "江西省": "江西",
    "湖北省": "湖北", "广西壮族自治区": "广西", "甘肃省": "甘肃", "山西省": "山西",
    "内蒙古自治区": "内蒙古", "陕西省": "陕西", "吉林省": "吉林", "福建省": "福建",
    "贵州省": "贵州", "广东省": "广东", "青海省": "青海", "西藏自治区": "西藏",
    "四川省": "四川", "宁夏回族自治区": "宁夏", "海南省": "海南",
    # 港/澳/台统一带"中国"前缀，避免地图与清单里出现孤立的地名标签。
    "台湾省": "中国台湾", "香港特别行政区": "中国香港", "澳门特别行政区": "中国澳门",
}
# 已经写成简称的直接放行。
SHORT_NAMES = set(PROVINCE_SHORT.values())


def ip_to_int(s: str) -> int:
    a, b, c, d = (int(x) for x in s.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def normalize_province(raw: str) -> str:
    raw = raw.strip()
    if not raw or raw in ("0", "Reserved", "-"):
        return ""
    if raw in PROVINCE_SHORT:
        return PROVINCE_SHORT[raw]
    if raw in SHORT_NAMES:
        return raw
    # 源数据偶尔出现 "福建省 " 带空白或别名，去空白后再试一次。
    trimmed = raw.rstrip("省市区县")
    return trimmed if trimmed in SHORT_NAMES else ""


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]

    ranges = []  # (start, end, province)
    skipped = 0
    with open(src, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("|")
            if len(parts) < 4 or parts[-1] != "CN":
                continue
            prov = normalize_province(parts[3])
            if not prov:
                skipped += 1
                continue
            try:
                ranges.append((ip_to_int(parts[0]), ip_to_int(parts[1]), prov))
            except ValueError:
                skipped += 1

    ranges.sort(key=lambda r: r[0])

    merged = []
    for start, end, prov in ranges:
        if merged and merged[-1][2] == prov and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end, prov])

    with gzip.open(dst, "wt", encoding="utf-8", newline="\n") as out:
        out.write("# ip-province: start\tend\tprovince (generated, do not edit)\n")
        for start, end, prov in merged:
            out.write(f"{start}\t{end}\t{prov}\n")

    print(f"in_ranges={len(ranges)} merged={len(merged)} skipped={skipped} -> {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
