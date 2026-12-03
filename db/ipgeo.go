package db

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// =====================================================================
// IP → 省级归属（离线，内嵌数据）
//
// 地图视图的痛点：纯 IP 资产既没有 ICP 备案号，也没有 extra.geo，只能落进
// "未定位"，而企业资产里 IP 往往比域名还多。这里内嵌一张只含省份的 IPv4
// 归属表（由 scripts/gen-ip-province.py 从 ip2region 的公开源数据生成），
// 让 IP 资产也能落到省，同时把来源如实标成 ipdb（而不是伪装成精确坐标）。
//
// 三个必须守住的边界：
//  1. 只到省级，不假装知道城市或经纬度；地图气泡的坐标来自省界 GeoJSON，
//     不是这个 IP 的真实位置。
//  2. 查不到就是 ""，由调用方计入"未定位"，绝不兜底成某个省。
//  3. 数据可以整体替换：设 ARTEX_IP_PROVINCE_FILE 指向新的 TSV/TSV.GZ 即可，
//     不必重新编译。
// =====================================================================

//go:embed data/ip-province.tsv.gz
var embeddedIPProvince []byte

// ipProvinceRange 是一个闭区间网段及其省份简称。
type ipProvinceRange struct {
	start    uint32
	end      uint32
	province string
}

// ipProvinceTable 按 start 升序排列且互不重叠，查询走二分。
type ipProvinceTable struct {
	ranges []ipProvinceRange
}

var (
	ipProvinceOnce   sync.Once
	ipProvinceLoaded *ipProvinceTable
	ipProvinceErr    error
)

// IPProvinceEnv 是覆盖内嵌数据的文件路径（.tsv 或 .tsv.gz）。
const IPProvinceEnv = "ARTEX_IP_PROVINCE_FILE"

// WarmIPProvince 预加载归属表并返回网段数；启动时调用一次可以把
// "解压 + 解析"的成本从首个请求挪到启动阶段。
func WarmIPProvince() int {
	t := loadIPProvince()
	if t == nil {
		return 0
	}
	return len(t.ranges)
}

// IPProvinceError 返回加载期的错误，便于启动日志如实提示"用的是兜底空表"。
func IPProvinceError() error {
	loadIPProvince()
	return ipProvinceErr
}

func loadIPProvince() *ipProvinceTable {
	ipProvinceOnce.Do(func() {
		if path := strings.TrimSpace(os.Getenv(IPProvinceEnv)); path != "" {
			f, err := os.Open(path)
			if err != nil {
				ipProvinceErr = fmt.Errorf("打开 %s 失败: %w", path, err)
			} else {
				defer f.Close()
				ipProvinceLoaded, ipProvinceErr = parseIPProvince(f)
			}
			if ipProvinceErr == nil {
				return
			}
			// 外部文件坏了就退回内嵌表，宁可少报省级归属也不能让汇总接口 500。
		}
		ipProvinceLoaded, ipProvinceErr = parseIPProvince(bytes.NewReader(embeddedIPProvince))
	})
	return ipProvinceLoaded
}

// parseIPProvince 读取 "start\tend\tprovince" 行，容忍 # 注释与 gzip 压缩。
func parseIPProvince(r io.Reader) (*ipProvinceTable, error) {
	br := bufio.NewReaderSize(r, 1<<16)

	if magic, err := br.Peek(2); err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, zerr := gzip.NewReader(br)
		if zerr != nil {
			return nil, fmt.Errorf("解压 IP 归属表失败: %w", zerr)
		}
		defer zr.Close()
		br = bufio.NewReaderSize(zr, 1<<16)
	}

	t := &ipProvinceTable{}
	line := 0
	for {
		raw, err := br.ReadString('\n')
		if len(raw) > 0 {
			line++
			s := strings.TrimRight(raw, "\r\n")
			if s == "" || strings.HasPrefix(s, "#") {
				if err != nil {
					break
				}
				continue
			}
			parts := strings.Split(s, "\t")
			if len(parts) < 3 {
				if err != nil {
					break
				}
				continue
			}
			start, serr := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 32)
			if serr != nil {
				return nil, fmt.Errorf("第 %d 行起始 IP 非法: %w", line, serr)
			}
			end, eerr := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
			if eerr != nil {
				return nil, fmt.Errorf("第 %d 行结束 IP 非法: %w", line, eerr)
			}
			province := strings.TrimSpace(parts[2])
			if start > end || province == "" {
				return nil, fmt.Errorf("第 %d 行网段或省份非法: %q", line, s)
			}
			t.ranges = append(t.ranges, ipProvinceRange{
				start:    uint32(start),
				end:      uint32(end),
				province: province,
			})
		}
		if err != nil {
			break
		}
	}
	if len(t.ranges) == 0 {
		return nil, fmt.Errorf("IP 归属表为空")
	}
	sort.Slice(t.ranges, func(i, j int) bool { return t.ranges[i].start < t.ranges[j].start })
	return t, nil
}

// lookup 返回 IP 所属省份简称，未收录或非 IPv4 返回 ""。
func (t *ipProvinceTable) lookup(ip string) string {
	if t == nil {
		return ""
	}
	v, ok := ipv4ToUint32(ip)
	if !ok {
		return ""
	}
	// 找最后一个 start <= v 的网段。
	i := sort.Search(len(t.ranges), func(i int) bool { return t.ranges[i].start > v }) - 1
	if i < 0 {
		return ""
	}
	if v <= t.ranges[i].end {
		return t.ranges[i].province
	}
	return ""
}

// ipv4ToUint32 只接受点分十进制 IPv4；IPv6（含 v4-mapped）一律视为不可查，
// 因为内嵌表只覆盖 IPv4 —— 宁可报"未定位"也不跨协议族猜。
func ipv4ToUint32(ip string) (uint32, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return 0, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

// ProvinceOfIP 是给汇总逻辑用的查询入口；测试可以替换 ipProvinceLookup
// 注入固定表，避免依赖真实数据。
func ProvinceOfIP(ip string) string {
	return ipProvinceLookup(ip)
}

var ipProvinceLookup = func(ip string) string {
	return loadIPProvince().lookup(ip)
}
