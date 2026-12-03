package db

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// =====================================================================
// 企业资产全景汇总（GET /api/companies/{id}/asset-summary）
//
// 一个企业名下的资产天然是"关系型"的：根域名 → 子域名 → IP/C 段 → 服务 → 端点，
// 应用则是挂在企业下的旁支。本文件把这层关系一次性算好，供前端三视图消费：
//
//	清单  CompanyAssetSummary.Assets    —— 全字段明细（按类型分组由前端完成）
//	拓扑  CompanyAssetSummary.Graph     —— 企业为根的包含/解析关系图
//	地图  CompanyAssetSummary.Geo       —— 按省级归属聚合的点位
//	暴露面 CompanyAssetSummary.Exposure —— 从关系与字段派生的风险维度
//
// 定位信号说明（重要）：IP 资产本身不带经纬度。因此地图的省级归属按以下优先级
// 取值，并在 Precision 里如实标注来源：
//
//	1. assets.extra.geo{province|lat|lng}  —— 外部导入/后续富化写入的精确点位
//	2. ICP 备案号首字（京/沪/粤…）          —— 域名与应用级兜底
//	3. IP 归属库（db/ipgeo.go，离线内嵌）   —— 纯 IP 资产的兜底，只到省级
//	4. 都取不到 → 计入 Unlocated，不伪造坐标
//
// 子域名/服务/端点自身通常没有备案号，按 root_domain 继承，这是 ICP 备案的真实语义；
// 若连备案都没有，再用解析出的 IP 查归属库（第 3 级）。
// =====================================================================

// companySummaryDefaultLimit 是明细返回的默认上限；超出部分只计数不传明细。
const companySummaryDefaultLimit = 5000

// companySummaryMaxLimit 防止一次拉全库把 JSON 撑爆。
const companySummaryMaxLimit = 20000

// CompanyAssetSummary is the full roll-up payload for one company.
type CompanyAssetSummary struct {
	Company   *CompanyWithScope   `json:"company"`
	Counts    map[string]int      `json:"counts"`
	Total     int                 `json:"total"`
	Assets    []*Asset            `json:"assets"`
	Truncated bool                `json:"truncated"`
	Graph     *CompanyAssetGraph  `json:"graph"`
	Geo       *CompanyGeo         `json:"geo"`
	Exposure  []ExposureDimension `json:"exposure"`
}

// CompanyAssetGraph is the company-rooted asset topology.
type CompanyAssetGraph struct {
	Nodes []CompanyGraphNode `json:"nodes"`
	Edges []CompanyGraphEdge `json:"edges"`
}

// CompanyGraphNode is one asset (or the company itself) in the topology.
type CompanyGraphNode struct {
	Key        string   `json:"key"`
	Kind       string   `json:"kind"` // company|root_domain|subdomain|ip|app|service|endpoint
	Label      string   `json:"label"`
	AssetID    int64    `json:"asset_id,omitempty"`
	Depth      int      `json:"depth"` // 0=company … 4=endpoint，前端按层布局
	ChildCount int      `json:"child_count"`
	Risk       string   `json:"risk,omitempty"` // high|medium|low
	Tags       []string `json:"tags,omitempty"` // 命中的暴露面维度 key
	Domain     string   `json:"domain,omitempty"`
	RootDomain string   `json:"root_domain,omitempty"`
	IP         string   `json:"ip,omitempty"`
	Port       int      `json:"port,omitempty"`
	URL        string   `json:"url,omitempty"`
	AppName    string   `json:"app_name,omitempty"`
	PageTitle  string   `json:"page_title,omitempty"`
	StatusCode int      `json:"status_code,omitempty"`
	Province   string   `json:"province,omitempty"`
}

// CompanyGraphEdge is a directed relation between two topology nodes.
// rel: contains（包含）| resolves（域名解析到 IP）
type CompanyGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

// GeoPoint aggregates the assets that share one province.
type GeoPoint struct {
	Province string         `json:"province"`
	Count    int            `json:"count"`
	Types    map[string]int `json:"types"`
	Sources  map[string]int `json:"sources"` // geo | icp | ipdb
	Risk     int            `json:"risk"`    // 该省命中暴露面的资产数
	Lat      float64        `json:"lat,omitempty"`
	Lng      float64        `json:"lng,omitempty"`
	AssetIDs []int64        `json:"asset_ids"`
}

// CompanyGeo is the map view payload.
type CompanyGeo struct {
	Points       []GeoPoint `json:"points"`
	Located      int        `json:"located"`
	Unlocated    int        `json:"unlocated"`
	UnlocatedIDs []int64    `json:"unlocated_ids"`
	Precision    string     `json:"precision"` // geo | icp | ipdb | mixed | none
	Total        int        `json:"total"`
}

// ExposureItem is one concrete asset behind an exposure dimension.
type ExposureItem struct {
	Label   string `json:"label"`
	AssetID int64  `json:"asset_id,omitempty"`
	Type    string `json:"type,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// ExposureDimension is one ranked facet of the attack surface.
type ExposureDimension struct {
	Key   string         `json:"key"`
	Title string         `json:"title"`
	Level string         `json:"level"` // high|medium|low
	Count int            `json:"count"`
	Total int            `json:"total"` // 分母：该维度评估的资产范围
	Hint  string         `json:"hint"`
	Items []ExposureItem `json:"items"`
}

// BuildCompanySummary assembles the roll-up for one company. limit<=0 uses the
// default; rows beyond it set Truncated but still count in Counts/Exposure/Geo.
func (s *AssetStore) BuildCompanySummary(companyID int64, limit int) (*CompanyAssetSummary, error) {
	if companyID <= 0 {
		return nil, fmt.Errorf("invalid company id")
	}
	if limit <= 0 || limit > companySummaryMaxLimit {
		limit = companySummaryDefaultLimit
	}

	cs := s.company
	if cs == nil {
		return nil, fmt.Errorf("company store unavailable")
	}
	company, err := cs.GetCompany(companyID)
	if err != nil {
		return nil, err
	}
	if company == nil {
		return nil, ErrCompanyNotFound
	}
	scope, err := cs.GetScope(companyID)
	if err != nil {
		return nil, err
	}

	counts, total, err := s.companyAssetCounts(companyID)
	if err != nil {
		return nil, err
	}

	// 多取一条用于判断是否被截断。
	assets, err := s.QueryByCompany(companyID, "", limit+1, 0)
	if err != nil {
		return nil, err
	}
	truncated := len(assets) > limit
	if truncated {
		assets = assets[:limit]
	}
	// nil slice 会被序列化成 JSON null 而不是 []，前端对它做 for...of 会直接
	// TypeError 崩整页（点击企业名白屏就是这个原因）。这里归一成空数组。
	if assets == nil {
		assets = []*Asset{}
	}

	sum := &CompanyAssetSummary{
		Company:   &CompanyWithScope{Company: *company, Scope: scope, AssetCount: total},
		Counts:    counts,
		Total:     total,
		Assets:    assets,
		Truncated: truncated,
	}

	// 暴露面先算：它产出 assetID → 维度 key 的映射，拓扑与地图都要用来着色。
	dims, tags := buildCompanyExposure(assets)
	sum.Exposure = dims
	geo := buildCompanyGeo(assets, tags)
	sum.Geo = geo
	sum.Graph = buildCompanyGraph(company, assets, tags, geo)
	return sum, nil
}

// companyAssetCounts returns per-type counts and the total for one company.
func (s *AssetStore) companyAssetCounts(companyID int64) (map[string]int, int, error) {
	rows, err := s.db.Query(
		`SELECT type, count(*) FROM assets WHERE company_id = $1 GROUP BY type`, companyID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	counts := map[string]int{
		"root_domain": 0, "subdomain": 0, "ip": 0, "app": 0, "service": 0, "endpoint": 0,
	}
	total := 0
	for rows.Next() {
		var typ string
		var n int
		if err := rows.Scan(&typ, &n); err != nil {
			return nil, 0, err
		}
		counts[typ] = n
		total += n
	}
	return counts, total, rows.Err()
}

// ---------------------------------------------------------------------
// 拓扑
// ---------------------------------------------------------------------

var companyGraphDepth = map[string]int{
	"company":     0,
	"root_domain": 1,
	"app":         1,
	"subdomain":   2,
	"ip":          2,
	"service":     3,
	"endpoint":    4,
}

// buildCompanyGraph lays every asset under the company root and derives the
// containment / resolution edges. Unresolved parents fall back to the company
// node so nothing floats outside the tree.
func buildCompanyGraph(c *Company, assets []*Asset, tags map[int64][]string, geo *CompanyGeo) *CompanyAssetGraph {
	g := &CompanyAssetGraph{Nodes: []CompanyGraphNode{}, Edges: []CompanyGraphEdge{}}
	if c == nil {
		return g
	}

	rootKey := companyKey(c.ID)
	provinceOf := map[int64]string{}
	if geo != nil {
		for _, p := range geo.Points {
			for _, id := range p.AssetIDs {
				provinceOf[id] = p.Province
			}
		}
	}

	byKey := map[string]*CompanyGraphNode{}
	add := func(n CompanyGraphNode) *CompanyGraphNode {
		if existing, ok := byKey[n.Key]; ok {
			return existing
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	add(CompanyGraphNode{
		Key:   rootKey,
		Kind:  "company",
		Label: c.Name,
		Depth: 0,
	})

	rootByDomain := map[string]string{}
	subByDomain := map[string]string{}
	ipByAddr := map[string]string{}
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}

	for _, a := range assets {
		if a == nil {
			continue
		}
		node := CompanyGraphNode{
			Key:        assetKey(a.ID),
			Kind:       a.Type,
			Label:      companyNodeLabel(a),
			AssetID:    a.ID,
			Depth:      companyGraphDepth[a.Type],
			Domain:     a.Domain,
			RootDomain: a.RootDomain,
			IP:         a.IP,
			URL:        a.URL,
			AppName:    a.AppName,
			PageTitle:  a.PageTitle,
			Province:   provinceOf[a.ID],
		}
		if a.Port != nil {
			node.Port = *a.Port
		}
		if a.StatusCode != nil {
			node.StatusCode = *a.StatusCode
		}
		if t, ok := tags[a.ID]; ok && len(t) > 0 {
			node.Tags = t
			node.Risk = highestRisk(t)
		}
		add(node)

		switch a.Type {
		case "root_domain":
			if a.Domain != "" {
				rootByDomain[strings.ToLower(a.Domain)] = node.Key
			}
		case "subdomain":
			if a.Domain != "" {
				subByDomain[strings.ToLower(a.Domain)] = node.Key
			}
		case "ip":
			if a.IP != "" {
				ipByAddr[a.IP] = node.Key
			}
		case "service":
			host, port := assetHostPort(a)
			if host != "" {
				svcByHost[host] = node.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = node.Key
			}
		}
	}

	link := func(child, parent, rel string) {
		if child == "" || parent == "" || child == parent {
			return
		}
		p, ok := byKey[parent]
		if !ok {
			return
		}
		g.Edges = append(g.Edges, CompanyGraphEdge{Src: child, Dst: parent, Rel: rel})
		p.ChildCount++
	}
	// firstOf 返回第一个存在的候选父节点；self 用于排除"服务把自己当父节点"这类自环。
	firstOf := func(self string, keys ...string) string {
		for _, k := range keys {
			if k == "" || k == self {
				continue
			}
			if _, ok := byKey[k]; ok {
				return k
			}
		}
		return ""
	}

	for _, a := range assets {
		if a == nil {
			continue
		}
		key := assetKey(a.ID)
		switch a.Type {
		case "root_domain":
			link(key, rootKey, "contains")
		case "subdomain":
			link(key, firstOf(key, rootByDomain[strings.ToLower(a.RootDomain)], rootKey), "contains")
			// 解析关系：A/AAAA 记录值里出现本企业已知的 IP，就补一条 resolves 边。
			for _, v := range a.RecordValue {
				if ipKey, ok := ipByAddr[strings.TrimSpace(v)]; ok {
					link(key, ipKey, "resolves")
				}
			}
		case "ip", "app":
			link(key, rootKey, "contains")
		case "service":
			host, port := assetHostPort(a)
			link(key, firstOf(key,
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], ipByAddr[host], ipByAddr[a.IP],
				rootByDomain[strings.ToLower(a.RootDomain)], rootKey,
			), "contains")
		case "endpoint":
			host, port := assetHostPort(a)
			link(key, firstOf(key,
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], subByDomain[strings.ToLower(a.Domain)],
				ipByAddr[host], ipByAddr[a.IP],
				rootByDomain[strings.ToLower(a.RootDomain)], rootKey,
			), "contains")
		}
	}

	return g
}

// companyNodeLabel picks the label the topology renders for one asset.
func companyNodeLabel(a *Asset) string {
	switch a.Type {
	case "service", "endpoint":
		if a.URL != "" {
			return a.URL
		}
	case "app":
		if a.AppName != "" {
			return a.AppName
		}
	}
	for _, v := range []string{a.Domain, a.IP, a.AppName, a.RootDomain, a.URL} {
		if v != "" {
			return v
		}
	}
	return strconv.FormatInt(a.ID, 10)
}

// assetHostPort resolves the (host, port) a service/endpoint hangs off.
func assetHostPort(a *Asset) (string, int) {
	host := strings.ToLower(a.Domain)
	port := 0
	if a.Port != nil {
		port = *a.Port
	}
	if host == "" && a.URL != "" {
		h, p, _ := parseURL(normalizeURL(a.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = a.IP
	}
	return host, port
}

func highestRisk(keys []string) string {
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	best, bestKey := 0, ""
	for _, k := range keys {
		if r, ok := rank[exposureLevels[k]]; ok && r > best {
			best, bestKey = r, exposureLevels[k]
		}
	}
	return bestKey
}

// ---------------------------------------------------------------------
// 地理聚合
// ---------------------------------------------------------------------

// icpProvincePrefix 是 ICP 备案号首字（省级简称）到省名的映射。
var icpProvincePrefix = map[string]string{
	"京": "北京", "津": "天津", "沪": "上海", "渝": "重庆",
	"冀": "河北", "豫": "河南", "云": "云南", "辽": "辽宁",
	"黑": "黑龙江", "湘": "湖南", "皖": "安徽", "鲁": "山东",
	"新": "新疆", "苏": "江苏", "浙": "浙江", "赣": "江西",
	"鄂": "湖北", "桂": "广西", "甘": "甘肃", "晋": "山西",
	"蒙": "内蒙古", "陕": "陕西", "吉": "吉林", "闽": "福建",
	"贵": "贵州", "粤": "广东", "青": "青海", "藏": "西藏",
	"川": "四川", "宁": "宁夏", "琼": "海南",
}

// provinceNames 用于把 ICP 里直接写全称的情况也识别出来。
var provinceNames = []string{
	"北京", "天津", "上海", "重庆", "河北", "河南", "云南", "辽宁", "黑龙江",
	"湖南", "安徽", "山东", "新疆", "江苏", "浙江", "江西", "湖北", "广西",
	"甘肃", "山西", "内蒙古", "陕西", "吉林", "福建", "贵州", "广东", "青海",
	"西藏", "四川", "宁夏", "海南",
}

// ProvinceOfICP extracts the province a filing number belongs to. It returns ""
// for empty or unrecognizable values rather than guessing.
func ProvinceOfICP(icp string) string {
	s := strings.TrimSpace(icp)
	if s == "" {
		return ""
	}
	for _, r := range s {
		if p, ok := icpProvincePrefix[string(r)]; ok {
			return p
		}
		break // 只看首字，避免把正文里的省份读进来
	}
	for _, p := range provinceNames {
		if strings.Contains(s, p) {
			return p
		}
	}
	return ""
}

// assetGeoPoint reads an externally supplied coordinate from assets.extra.geo.
// The shape accepted is {"province":"广东","lat":23.1,"lng":113.3} (any subset).
func assetGeoPoint(a *Asset) (province string, lat, lng float64, ok bool) {
	if a == nil || a.Extra == nil {
		return "", 0, 0, false
	}
	raw, found := a.Extra["geo"]
	if !found {
		return "", 0, 0, false
	}
	m, isMap := raw.(map[string]any)
	if !isMap {
		return "", 0, 0, false
	}
	if v, has := m["province"]; has {
		if s, isStr := v.(string); isStr {
			province = strings.TrimSpace(s)
		}
	}
	lat = anyFloat(m["lat"])
	lng = anyFloat(m["lng"])
	if province == "" && (lat != 0 || lng != 0) {
		province = "未知"
	}
	return province, lat, lng, province != ""
}

func anyFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f
	}
	return 0
}

// buildCompanyGeo aggregates assets by province. Subdomains, services and
// endpoints inherit their root domain's filing region.
func buildCompanyGeo(assets []*Asset, tags map[int64][]string) *CompanyGeo {
	out := &CompanyGeo{
		Points:       []GeoPoint{},
		UnlocatedIDs: []int64{},
		Precision:    "none",
		Total:        len(assets),
	}

	rootProvince := map[string]string{}
	for _, a := range assets {
		if a == nil || a.Type != "root_domain" {
			continue
		}
		if p := ProvinceOfICP(a.ICP); p != "" {
			rootProvince[strings.ToLower(a.Domain)] = p
		}
	}

	byProvince := map[string]*GeoPoint{}
	geoHits, icpHits, ipdbHits := 0, 0, 0

	addPoint := func(province string, a *Asset, source string) {
		if province == "" {
			out.Unlocated++
			if len(out.UnlocatedIDs) < 500 {
				out.UnlocatedIDs = append(out.UnlocatedIDs, a.ID)
			}
			return
		}
		p, ok := byProvince[province]
		if !ok {
			p = &GeoPoint{
				Province: province,
				Types:    map[string]int{},
				Sources:  map[string]int{},
				AssetIDs: []int64{},
			}
			byProvince[province] = p
		}
		p.Count++
		p.Types[a.Type]++
		p.Sources[source]++
		if len(tags[a.ID]) > 0 {
			p.Risk++
		}
		if len(p.AssetIDs) < 2000 {
			p.AssetIDs = append(p.AssetIDs, a.ID)
		}
		if source == "geo" {
			geoHits++
		} else if source == "ipdb" {
			ipdbHits++
		} else {
			icpHits++
		}
	}

	for _, a := range assets {
		if a == nil {
			continue
		}
		if province, lat, lng, ok := assetGeoPoint(a); ok {
			addPoint(province, a, "geo")
			if p := byProvince[province]; p != nil && p.Lat == 0 && p.Lng == 0 {
				p.Lat, p.Lng = lat, lng
			}
			continue
		}
		switch a.Type {
		case "root_domain", "subdomain":
			if p := ProvinceOfICP(a.ICP); p != "" {
				addPoint(p, a, "icp")
				continue
			}
			if p := rootProvince[strings.ToLower(a.RootDomain)]; p != "" {
				addPoint(p, a, "icp")
				continue
			}
			// 既无备案也无可继承的根域名：退回解析记录的地址归属。
			if p := provinceOfRecords(a); p != "" {
				addPoint(p, a, "ipdb")
				continue
			}
		case "app":
			if p := ProvinceOfICP(a.AppICP); p != "" {
				addPoint(p, a, "icp")
				continue
			}
			if p := ProvinceOfICP(a.ICP); p != "" {
				addPoint(p, a, "icp")
				continue
			}
		case "ip":
			// 纯 IP 资产唯一的定位信号就是它自己的地址。
			if p := ProvinceOfIP(a.IP); p != "" {
				addPoint(p, a, "ipdb")
				continue
			}
		case "service", "endpoint":
			host := strings.ToLower(a.Domain)
			if host == "" && a.URL != "" {
				host, _, _ = parseURL(normalizeURL(a.URL))
			}
			if p := rootProvince[strings.ToLower(a.RootDomain)]; p != "" {
				addPoint(p, a, "icp")
				continue
			}
			if prov := provinceByHostSuffix(host, rootProvince); prov != "" {
				addPoint(prov, a, "icp")
				continue
			}
			if p := provinceOfHostIP(host, a.IP); p != "" {
				addPoint(p, a, "ipdb")
				continue
			}
		}
		// 没有任何可用信号：落进"未定位"，不伪造坐标。
		addPoint("", a, "")
	}

	for _, p := range byProvince {
		out.Points = append(out.Points, *p)
	}
	sort.Slice(out.Points, func(i, j int) bool {
		if out.Points[i].Count != out.Points[j].Count {
			return out.Points[i].Count > out.Points[j].Count
		}
		return out.Points[i].Province < out.Points[j].Province
	})
	out.Located = out.Total - out.Unlocated

	switch {
	case geoHits > 0 && icpHits > 0, geoHits > 0 && ipdbHits > 0, icpHits > 0 && ipdbHits > 0:
		out.Precision = "mixed"
	case geoHits > 0:
		out.Precision = "geo"
	case icpHits > 0:
		out.Precision = "icp"
	case ipdbHits > 0:
		out.Precision = "ipdb"
	}
	return out
}

// provinceOfRecords 取子域名解析记录里第一个可归属的地址。
// 只有 A/AAAA 记录才是地址，CNAME/MX/TXT 拿去查归属库只会得到噪声。
func provinceOfRecords(a *Asset) string {
	if a == nil {
		return ""
	}
	switch strings.ToUpper(strings.TrimSpace(a.RecordType)) {
	case "", "A", "AAAA":
	default:
		return ""
	}
	for _, v := range a.RecordValue {
		for _, part := range strings.Split(v, ",") {
			if p := ProvinceOfIP(strings.TrimSpace(part)); p != "" {
				return p
			}
		}
	}
	return ""
}

// provinceOfHostIP 在 host 本身是 IP、或资产自带已解析 IP 时查归属库。
func provinceOfHostIP(host, ip string) string {
	if p := ProvinceOfIP(host); p != "" {
		return p
	}
	return ProvinceOfIP(ip)
}

// ---------------------------------------------------------------------
// 暴露面
// ---------------------------------------------------------------------

// exposureLevels 是维度 key → 风险等级，highestRisk 与前端配色共用这一口径。
var exposureLevels = map[string]string{
	"admin_port":        "high",
	"risky_fingerprint": "high",
	"no_icp":            "medium",
	"nonstandard_http":  "medium",
	"auth_surface":      "medium",
	"write_endpoint":    "medium",
	"shared_hosting":    "medium",
	"server_error":      "low",
	"seg_concentration": "low",
	"app_no_web":        "low",
}

var exposureTitles = map[string]string{
	"admin_port":        "管理/数据端口直接暴露",
	"risky_fingerprint": "高危组件指纹",
	"no_icp":            "未备案域名/应用",
	"nonstandard_http":  "非标准端口承载 HTTP",
	"auth_surface":      "认证入口可达",
	"write_endpoint":    "写操作接口暴露",
	"shared_hosting":    "单 IP 承载多域名（共享托管）",
	"server_error":      "5xx 异常响应",
	"seg_concentration": "C 段资产集中",
	"app_no_web":        "移动应用无对应 Web 资产",
}

var exposureHints = map[string]string{
	"admin_port":        "SSH/数据库/Redis 等管理面若对公网开放，凭据一旦弱口令即可直接接管，是暴露面里优先级最高的一类。",
	"risky_fingerprint": "指纹命中历史上高危的中间件/框架/CMS/OA，需核对版本与已知漏洞（含未授权访问）。",
	"no_icp":            "无备案号往往意味着资产归属不清，可能是遗忘的影子资产或第三方托管，处置责任难以落实。",
	"nonstandard_http":  "HTTP 跑在 80/443 之外，容易绕过只覆盖标准端口的防护与监控策略。",
	"auth_surface":      "存在登录/鉴权入口，是弱口令、认证绕过与暴力破解的着力点，建议纳入凭据治理。",
	"write_endpoint":    "写方法（PUT/DELETE/PATCH）或敏感路径端点，一旦鉴权缺失可直接造成数据篡改。",
	"shared_hosting":    "大量域名共享同一 IP，任一站点被拿下后横向到同主机其他站点的成本极低。",
	"server_error":      "5xx 可能暴露堆栈、调试页或内部路径，也是服务不稳定的信号。",
	"seg_concentration": "同一 /24 段集中过多资产，边界一旦被打穿，段内横向移动面很大。",
	"app_no_web":        "移动端存在独立入口但无对应 Web 资产，容易成为只做 Web 防护时的盲区。",
}

var adminPorts = map[int]string{
	22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 1521: "Oracle",
	2375: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
	5900: "VNC", 5985: "WinRM", 6379: "Redis", 9200: "Elasticsearch",
	9300: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 2181: "ZooKeeper",
}

var riskyTechKeywords = []string{
	"weblogic", "struts", "shiro", "fastjson", "thinkphp", "spring boot", "actuator",
	"jenkins", "nacos", "phpmyadmin", "solr", "druid", "jolokia", "tomcat", "jboss",
	"seeyon", "tongda", "weaver", "ecology", "泛微", "致远", "通达", "用友", "金蝶",
	"hadoop", "grafana", "zabbix", "kong", "apisix",
}

var writeMethodSet = map[string]bool{"PUT": true, "DELETE": true, "PATCH": true}

var sensitivePathHints = []string{
	"admin", "manage", "console", "config", "upload", "debug", "actuator", "internal",
}

// provinceByHostSuffix matches a host against known root domains so
// a.b.example.com inherits example.com's filing region.
func provinceByHostSuffix(host string, rootProvince map[string]string) string {
	if host == "" {
		return ""
	}
	for root, prov := range rootProvince {
		if root != "" && (host == root || strings.HasSuffix(host, "."+root)) {
			return prov
		}
	}
	return ""
}

// buildCompanyExposure derives the attack-surface facets and returns both the
// ranked dimensions and an assetID → dimension keys map for graph/map coloring.
func buildCompanyExposure(assets []*Asset) ([]ExposureDimension, map[int64][]string) {
	tags := map[int64][]string{}
	addTag := func(a *Asset, key string) {
		if a == nil {
			return
		}
		for _, existing := range tags[a.ID] {
			if existing == key {
				return
			}
		}
		tags[a.ID] = append(tags[a.ID], key)
	}

	const maxItems = 30
	items := map[string][]ExposureItem{}
	totals := map[string]int{}
	emit := func(key string, a *Asset, detail string) {
		addTag(a, key)
		if a == nil {
			return
		}
		if len(items[key]) >= maxItems {
			return
		}
		items[key] = append(items[key], ExposureItem{
			Label:   companyNodeLabel(a),
			AssetID: a.ID,
			Type:    a.Type,
			Detail:  detail,
		})
	}

	var (
		domainAssets, appAssets int
		addrAssets              int
		cSegCount               = map[string]int{}
		cSegSample              = map[string]*Asset{}
	)

	for _, a := range assets {
		if a == nil {
			continue
		}
		switch a.Type {
		case "root_domain":
			domainAssets++
			if strings.TrimSpace(a.ICP) == "" {
				emit("no_icp", a, "根域名无 ICP 备案号")
			}
		case "subdomain":
			domainAssets++
			if strings.TrimSpace(a.ICP) == "" && strings.TrimSpace(a.RootDomain) == "" {
				emit("no_icp", a, "子域名无归属根域名与备案号")
			}
		case "app":
			appAssets++
			if strings.TrimSpace(a.AppICP) == "" {
				emit("no_icp", a, "应用未登记 ICP 备案")
			}
		case "ip":
			addrAssets++
			for _, raw := range a.OpenPorts {
				port := anyInt(raw["port"])
				if port == 0 {
					continue
				}
				if svc, ok := adminPorts[port]; ok {
					name := svc
					if s, has := raw["service"].(string); has && s != "" {
						name = s
					}
					emit("admin_port", a, fmt.Sprintf("%s:%d %s", a.IP, port, name))
				}
			}
			if n := len(a.BoundDomains); n >= 5 {
				emit("shared_hosting", a, fmt.Sprintf("绑定 %d 个域名", n))
			}
			if seg := strings.TrimSpace(a.CSegment); seg != "" {
				cSegCount[seg]++
				if cSegSample[seg] == nil {
					cSegSample[seg] = a
				}
			}
		case "service":
			if a.Port != nil && *a.Port != 80 && *a.Port != 443 && *a.Port != 0 {
				emit("nonstandard_http", a, fmt.Sprintf("端口 %d", *a.Port))
			}
			if len(a.Auth) > 0 {
				emit("auth_surface", a, fmt.Sprintf("%d 个认证入口", len(a.Auth)))
			}
			for _, tech := range a.Technologies {
				if hit := matchRiskyTech(tech); hit {
					emit("risky_fingerprint", a, "指纹："+tech)
					break
				}
			}
			if a.StatusCode != nil && *a.StatusCode >= 500 {
				emit("server_error", a, fmt.Sprintf("HTTP %d", *a.StatusCode))
			}
		case "endpoint":
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if writeMethodSet[method] {
				emit("write_endpoint", a, method+" "+shortPath(a.URL))
			} else if hitSensitivePath(a.URL) {
				emit("write_endpoint", a, "敏感路径 "+shortPath(a.URL))
			}
			if a.StatusCode != nil && *a.StatusCode >= 500 {
				emit("server_error", a, fmt.Sprintf("HTTP %d", *a.StatusCode))
			}
		}
	}

	// 分母口径：no_icp 针对域名+应用，端口类针对有地址的资产，其余按全量。
	totals["no_icp"] = domainAssets + appAssets
	totals["admin_port"] = addrAssets
	totals["shared_hosting"] = addrAssets
	totals["seg_concentration"] = addrAssets
	totals["nonstandard_http"] = countByType(assets, "service")
	totals["auth_surface"] = countByType(assets, "service")
	totals["risky_fingerprint"] = countByType(assets, "service")
	totals["server_error"] = countByType(assets, "service") + countByType(assets, "endpoint")
	totals["write_endpoint"] = countByType(assets, "endpoint")
	totals["app_no_web"] = appAssets

	// C 段集中：同一 /24 超过 10 个资产才提示，样本只取第一个资产做代表。
	for seg, n := range cSegCount {
		if n >= 10 {
			emit("seg_concentration", cSegSample[seg], fmt.Sprintf("%s 承载 %d 个资产", seg, n))
		}
	}
	// 移动端盲区：有应用但完全没有域名侧资产。
	if appAssets > 0 && domainAssets == 0 {
		for _, a := range assets {
			if a != nil && a.Type == "app" {
				emit("app_no_web", a, "企业下无任何域名资产")
				break
			}
		}
	}

	// 按"等级 → 命中数"排序，高等级优先，前端直接顺序渲染。
	order := []string{
		"admin_port", "risky_fingerprint", "no_icp", "nonstandard_http",
		"auth_surface", "write_endpoint", "shared_hosting", "server_error",
		"seg_concentration", "app_no_web",
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	out := make([]ExposureDimension, 0, len(order))
	for _, key := range order {
		it := items[key]
		if len(it) == 0 {
			continue
		}
		out = append(out, ExposureDimension{
			Key:   key,
			Title: exposureTitles[key],
			Level: exposureLevels[key],
			Count: len(it),
			Total: totals[key],
			Hint:  exposureHints[key],
			Items: it,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Level != out[j].Level {
			return rank[out[i].Level] < rank[out[j].Level]
		}
		return out[i].Count > out[j].Count
	})
	return out, tags
}

func countByType(assets []*Asset, typ string) int {
	n := 0
	for _, a := range assets {
		if a != nil && a.Type == typ {
			n++
		}
	}
	return n
}

func matchRiskyTech(tech string) bool {
	t := strings.ToLower(strings.TrimSpace(tech))
	if t == "" {
		return false
	}
	for _, kw := range riskyTechKeywords {
		if strings.Contains(t, kw) {
			return true
		}
	}
	return false
}

func hitSensitivePath(rawURL string) bool {
	p := strings.ToLower(shortPath(rawURL))
	if p == "" {
		return false
	}
	for _, kw := range sensitivePathHints {
		if strings.Contains(p, kw) {
			return true
		}
	}
	return false
}

func shortPath(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u := rawURL
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if i := strings.Index(u, "/"); i >= 0 {
		return u[i:]
	}
	return u
}

func anyInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	}
	return 0
}
