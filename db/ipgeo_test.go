package db

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

// 本文件锁住 db/ipgeo.go 的口径：解析容错、二分边界、非 IPv4 拒绝，
// 以及它在地图聚合里的接入优先级。

func TestParseIPProvinceAndLookup(t *testing.T) {
	src := strings.Join([]string{
		"# ip-province: start\tend\tprovince",
		"16777472\t16778239\t福建",
		"16779264\t16781311\t广东",
		"",
		"16842752\t16843263\t北京", // 1.1.0.0 - 1.1.1.255
	}, "\r\n") + "\r\n"

	tbl, err := parseIPProvince(strings.NewReader(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(tbl.ranges) != 3 {
		t.Fatalf("ranges = %d, want 3", len(tbl.ranges))
	}

	cases := []struct{ ip, want string }{
		{"1.0.1.0", "福建"},   // 网段起点
		{"1.0.3.255", "福建"}, // 网段终点（闭区间）
		{"1.0.4.0", ""},     // 落在空洞里
		{"1.0.8.0", "广东"},
		{"1.0.15.255", "广东"},
		{"0.255.255.255", ""}, // 早于第一条
		{"1.1.0.0", "北京"},
		{"1.1.1.255", "北京"},
		{"1.1.2.0", ""}, // 晚于最后一条
	}
	for _, c := range cases {
		if got := tbl.lookup(c.ip); got != c.want {
			t.Errorf("lookup(%s) = %q, want %q", c.ip, got, c.want)
		}
	}
}

func TestParseIPProvinceRejectsBadRows(t *testing.T) {
	for _, src := range []string{
		"16777472\t16778239\n",     // 缺省份列
		"16778239\t16777472\t福建\n", // 起点大于终点
		"abc\t16777472\t福建\n",      // 非数字
		"# 只有注释\n",                 // 空表
	} {
		if _, err := parseIPProvince(strings.NewReader(src)); err == nil {
			t.Errorf("应报错但通过了: %q", src)
		}
	}
}

func TestParseIPProvinceAcceptsGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte("16777472\t16778239\t福建\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	tbl, err := parseIPProvince(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("parse gz: %v", err)
	}
	if got := tbl.lookup("1.0.2.1"); got != "福建" {
		t.Errorf("lookup = %q, want 福建", got)
	}
}

// 内嵌表必须真的可用，否则地图会静默退化成"全部未定位"。
func TestEmbeddedIPProvinceTable(t *testing.T) {
	if n := WarmIPProvince(); n < 10000 {
		t.Fatalf("内嵌网段数 = %d，明显小于预期（数据文件没被打进二进制？）", n)
	}
	if err := IPProvinceError(); err != nil {
		t.Fatalf("加载内嵌表失败: %v", err)
	}
	// 这两个网段来自 ip2region 的公开源数据，用于验证"表真的读进来了"。
	if got := ProvinceOfIP("1.0.2.5"); got != "福建" {
		t.Errorf("ProvinceOfIP(1.0.2.5) = %q, want 福建", got)
	}
	if got := ProvinceOfIP("1.0.9.9"); got != "广东" {
		t.Errorf("ProvinceOfIP(1.0.9.9) = %q, want 广东", got)
	}
}

func TestProvinceOfIPRejectsNonIPv4(t *testing.T) {
	for _, ip := range []string{"", "  ", "localhost", "1.0.2", "256.0.0.1", "::1", "2001:db8::1", "1.0.2.5:80"} {
		if got := ProvinceOfIP(ip); got != "" {
			t.Errorf("ProvinceOfIP(%q) = %q, want 空（不可查）", ip, got)
		}
	}
	// v4-mapped 本质就是 IPv4，允许查。
	if got := ProvinceOfIP("::ffff:1.0.2.5"); got != "福建" {
		t.Errorf("v4-mapped 应可查, got %q", got)
	}
}

func TestBuildCompanyGeoUsesIPDB(t *testing.T) {
	orig := ipProvinceLookup
	ipProvinceLookup = func(ip string) string {
		switch ip {
		case "1.2.3.4":
			return "广东"
		case "5.6.7.8":
			return "北京"
		}
		return ""
	}
	t.Cleanup(func() { ipProvinceLookup = orig })

	assets := []*Asset{
		{ID: 1, Type: "ip", IP: "1.2.3.4"}, // 纯 IP，靠归属库定位
		{ID: 2, Type: "subdomain", Domain: "n.com", RecordType: "A", RecordValue: []string{"5.6.7.8"}},
		{ID: 3, Type: "service", IP: "1.2.3.4", URL: "http://1.2.3.4:8080/"}, // host 就是 IP
		{ID: 4, Type: "subdomain", Domain: "c.com", RecordType: "CNAME", RecordValue: []string{"1.2.3.4"}},
		{ID: 5, Type: "ip", IP: "9.9.9.9"}, // 库外地址 → 未定位
	}

	geo := buildCompanyGeo(assets, nil)
	if geo.Precision != "ipdb" {
		t.Errorf("precision = %q, want ipdb（全是归属库命中）", geo.Precision)
	}
	if geo.Located != 3 || geo.Unlocated != 2 {
		t.Errorf("located/unlocated = %d/%d, want 3/2（CNAME 与库外 IP 不定位）", geo.Located, geo.Unlocated)
	}

	byProvince := map[string]*GeoPoint{}
	for i := range geo.Points {
		byProvince[geo.Points[i].Province] = &geo.Points[i]
	}
	gd := byProvince["广东"]
	if gd == nil || gd.Count != 2 || gd.Sources["ipdb"] != 2 {
		t.Errorf("广东应聚合 2 条且来源全为 ipdb, got %+v", gd)
	}
	if bj := byProvince["北京"]; bj == nil || bj.Sources["ipdb"] != 1 {
		t.Errorf("北京应聚合 1 条 ipdb, got %+v", bj)
	}
}

// ICP 备案的优先级必须高于 IP 归属库：备案是法定的归属声明，
// 而 IP 段会被转租、CDN 也会改写解析结果。
func TestGeoPreferenceICPOverIPDB(t *testing.T) {
	orig := ipProvinceLookup
	ipProvinceLookup = func(string) string { return "北京" }
	t.Cleanup(func() { ipProvinceLookup = orig })

	assets := []*Asset{
		{ID: 1, Type: "root_domain", Domain: "gd.com", ICP: "粤ICP备1号"},
		{ID: 2, Type: "subdomain", Domain: "a.gd.com", RootDomain: "gd.com",
			RecordType: "A", RecordValue: []string{"9.9.9.9"}},
	}
	geo := buildCompanyGeo(assets, nil)
	for _, p := range geo.Points {
		if p.Province == "北京" {
			t.Fatalf("有备案的资产不应被 IP 归属库改写: %+v", p)
		}
	}
	if geo.Precision != "icp" {
		t.Errorf("precision = %q, want icp", geo.Precision)
	}
}
