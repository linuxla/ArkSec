package javadeps

// PURL renders the Package URL (purl) for the coordinate — the matching key
// used by the OSV CVE data source (docs/SCA能力建设实施方案.md).
//
// 返回空串表示坐标不足以构成可信 purl：缺 group（平铺仓库 jar 身份存疑）、
// 缺 version（声明未解析）或缺 artifact。诚实化原则：宁可空缺也不猜测，
// 调用方（SCA 匹配引擎）必须跳过空 purl，绝不构造半截坐标去撞漏洞库。
//
// 形态：pkg:maven/<group>/<artifact>@<version>，classifier 进 qualifier
// （OSV Maven 匹配只看 group:artifact:version，classifier 不参与）。
func (g GAV) PURL() string {
	if g.Group == "" || g.Artifact == "" || g.Version == "" {
		return ""
	}
	p := "pkg:maven/" + g.Group + "/" + g.Artifact + "@" + g.Version
	if g.Classifier != "" {
		p += "?classifier=" + g.Classifier
	}
	return p
}

// MavenCoordinate renders "group:artifact" — the package name shape OSV uses
// for Maven ecosystem entries (affected[].package.name).
func (g GAV) MavenCoordinate() string {
	if g.Group == "" {
		return g.Artifact
	}
	return g.Group + ":" + g.Artifact
}
