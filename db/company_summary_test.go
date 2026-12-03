package db

import (
	"strings"
	"testing"
)

// 本文件只测 company_summary.go 里的纯函数（不碰数据库），用于锁住
// 「备案省份解析 / 拓扑层级 / 暴露面维度 / 地理聚合」这四块口径。

func intPtr(v int) *int { return &v }

func TestProvinceOfICP(t *testing.T) {
	cases := map[string]string{
		"京ICP备12345678号-1": "北京",
		"粤ICP备2023000000号": "广东",
		"沪ICP证000000号":     "上海",
		"苏ICP备00000000号":   "江苏",
		"内蒙古ICP备00000000号": "内蒙古",
		"":                 "",
		"备案中":              "",
	}
	for icp, want := range cases {
		if got := ProvinceOfICP(icp); got != want {
			t.Errorf("ProvinceOfICP(%q) = %q, want %q", icp, got, want)
		}
	}
}

func TestBuildCompanyGraphLinks(t *testing.T) {
	company := &Company{ID: 9, Name: "示例科技"}
	assets := []*Asset{
		{ID: 1, Type: "root_domain", Domain: "example.com", ICP: "京ICP备1号"},
		{ID: 2, Type: "subdomain", Domain: "api.example.com", RootDomain: "example.com",
			RecordType: "A", RecordValue: []string{"1.2.3.4"}},
		{ID: 3, Type: "ip", IP: "1.2.3.4", CSegment: "1.2.3.0/24"},
		{ID: 4, Type: "service", Domain: "api.example.com", Port: intPtr(443), URL: "https://api.example.com/"},
		{ID: 5, Type: "endpoint", URL: "https://api.example.com/v1/users", Method: "GET"},
	}

	g := buildCompanyGraph(company, assets, nil, nil)
	if len(g.Nodes) != 6 { // company + 5 assets
		t.Fatalf("nodes = %d, want 6", len(g.Nodes))
	}

	hasEdge := func(src, dst, rel string) bool {
		for _, e := range g.Edges {
			if e.Src == src && e.Dst == dst && e.Rel == rel {
				return true
			}
		}
		return false
	}

	if !hasEdge("a:1", "c:9", "contains") {
		t.Error("根域名应挂在企业下")
	}
	if !hasEdge("a:2", "a:1", "contains") {
		t.Error("子域名应挂在根域名下")
	}
	if !hasEdge("a:2", "a:3", "resolves") {
		t.Error("A 记录应产生子域名→IP 的解析边")
	}
	if !hasEdge("a:4", "a:2", "contains") {
		t.Error("服务应挂在同名子域名下")
	}
	if !hasEdge("a:5", "a:4", "contains") {
		t.Error("接口应挂在同 host:port 的服务下")
	}

	// depth 决定前端分层列：company=0 … endpoint=4
	for _, n := range g.Nodes {
		if n.Kind == "endpoint" && n.Depth != 4 {
			t.Errorf("endpoint depth = %d, want 4", n.Depth)
		}
	}
}

func TestBuildCompanyExposureDimensions(t *testing.T) {
	assets := []*Asset{
		{ID: 1, Type: "root_domain", Domain: "noicp.com"}, // 无备案
		{ID: 2, Type: "ip", IP: "9.9.9.9",
			OpenPorts:    []map[string]any{{"port": float64(6379), "service": "redis"}},
			BoundDomains: []string{"a.com", "b.com", "c.com", "d.com", "e.com", "f.com"}},
		{ID: 3, Type: "service", Domain: "noicp.com", Port: intPtr(8080),
			URL: "http://noicp.com:8080/", Technologies: []string{"Apache Shiro"},
			Auth: []map[string]any{{"type": "form"}}},
		{ID: 4, Type: "endpoint", URL: "https://noicp.com/api/admin/users", Method: "DELETE"},
	}

	dims, tags := buildCompanyExposure(assets)
	got := map[string]bool{}
	for _, d := range dims {
		got[d.Key] = true
		if d.Count == 0 {
			t.Errorf("维度 %s 命中数不应为 0", d.Key)
		}
		if d.Title == "" || d.Hint == "" || d.Level == "" {
			t.Errorf("维度 %s 缺少标题/说明/等级", d.Key)
		}
	}
	for _, want := range []string{
		"no_icp", "admin_port", "shared_hosting", "nonstandard_http",
		"risky_fingerprint", "auth_surface", "write_endpoint",
	} {
		if !got[want] {
			t.Errorf("缺少暴露面维度 %s（got %v）", want, got)
		}
	}
	if len(tags[2]) == 0 || len(tags[4]) == 0 {
		t.Error("命中的资产应带上维度标签，供拓扑与地图着色")
	}
}

func TestBuildCompanyGeoInheritance(t *testing.T) {
	assets := []*Asset{
		{ID: 1, Type: "root_domain", Domain: "gd.com", ICP: "粤ICP备1号"},
		{ID: 2, Type: "subdomain", Domain: "a.gd.com", RootDomain: "gd.com"},
		{ID: 3, Type: "service", Domain: "a.gd.com", URL: "https://a.gd.com/"},
		{ID: 4, Type: "ip", IP: "8.8.8.8"}, // 无坐标 → 未定位
		{ID: 5, Type: "app", AppName: "App", AppICP: "京ICP备2号"},
		{ID: 6, Type: "ip", IP: "1.1.1.1", Extra: map[string]any{
			"geo": map[string]any{"province": "浙江", "lat": 30.2, "lng": 120.1},
		}},
	}

	geo := buildCompanyGeo(assets, nil)
	if geo.Total != 6 {
		t.Fatalf("total = %d, want 6", geo.Total)
	}
	if geo.Unlocated != 1 {
		t.Errorf("unlocated = %d, want 1（只有没有信号的 8.8.8.8）", geo.Unlocated)
	}
	if geo.Located != 5 {
		t.Errorf("located = %d, want 5", geo.Located)
	}
	if geo.Precision != "mixed" {
		t.Errorf("precision = %q, want mixed（同时用了 geo 与 icp）", geo.Precision)
	}

	byProvince := map[string]int{}
	for _, p := range geo.Points {
		byProvince[p.Province] = p.Count
	}
	if byProvince["广东"] != 3 {
		t.Errorf("广东 = %d, want 3（根域+子域+服务继承）", byProvince["广东"])
	}
	if byProvince["北京"] != 1 {
		t.Errorf("北京 = %d, want 1", byProvince["北京"])
	}
	if byProvince["浙江"] != 1 {
		t.Errorf("浙江 = %d, want 1（来自 extra.geo）", byProvince["浙江"])
	}
}

func TestCompanyNodeLabelFallsBack(t *testing.T) {
	if got := companyNodeLabel(&Asset{ID: 7, Type: "ip", IP: "1.2.3.4"}); got != "1.2.3.4" {
		t.Errorf("label = %q, want ip", got)
	}
	if got := companyNodeLabel(&Asset{ID: 7, Type: "service", URL: "https://x/"}); !strings.Contains(got, "x") {
		t.Errorf("label = %q, want url", got)
	}
	if got := companyNodeLabel(&Asset{ID: 7, Type: "endpoint"}); got != "7" {
		t.Errorf("label = %q, want id fallback", got)
	}
}
