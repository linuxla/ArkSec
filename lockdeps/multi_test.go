package lockdeps

import (
	"testing"
)

// ---- NuGet packages.config ----

func TestParsePackagesConfig(t *testing.T) {
	xmlData := []byte(`<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net45" />
  <package id="MailKit" version="2.15.3" targetFramework="net45" />
</packages>`)
	deps, err := ParsePackagesConfig(xmlData, "packages.config")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("want 2 deps, got %d", len(deps))
	}
	d := deps[0]
	if d.Name != "Newtonsoft.Json" || d.Version != "13.0.1" || !d.Trusted || !d.Resolved {
		t.Errorf("dep0: %+v", d)
	}
	if p := d.PURL(); p != "pkg:nuget/Newtonsoft.Json@13.0.1" {
		t.Errorf("purl: %q", p)
	}
}

func TestParsePackagesConfigGBK(t *testing.T) {
	// GBK 编码声明（中文注释存在但坐标 ASCII）：剥 encoding 标注后应可解析。
	xmlData := []byte(`<?xml version="1.0" encoding="gb2312"?>
<!-- 中文字符串常量占位：密钥校验与文件路径说明 -->
<packages><package id="AntiXSS" version="4.5.2" /></packages>`)
	deps, err := ParsePackagesConfig(xmlData, "packages.config")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "AntiXSS" {
		t.Errorf("deps: %+v", deps)
	}
}

// ---- csproj PackageReference ----

func TestParseCSProj(t *testing.T) {
	csproj := []byte(`<?xml version="1.0" encoding="utf-8"?>
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Serilog"
        Version="2.12.0" />
    <PackageReference Include="CentralManaged" />
  </ItemGroup>
</Project>`)
	deps, err := ParseCSProj(csproj, "a.csproj")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 3 {
		t.Fatalf("want 3, got %d: %+v", len(deps), deps)
	}
	if deps[0].Name != "Newtonsoft.Json" || deps[0].Version != "13.0.1" || deps[0].Trusted {
		t.Errorf("dep0: %+v", deps[0])
	}
	if deps[1].Version != "2.12.0" {
		t.Errorf("跨行属性未匹配: %+v", deps[1])
	}
	if deps[2].Resolved || deps[2].Version != "" {
		t.Errorf("无版本引用应 Resolved=false: %+v", deps[2])
	}
}

// ---- composer.lock / composer.json ----

func TestParseComposerLock(t *testing.T) {
	data := []byte(`{"packages":[{"name":"symfony/console","version":"v5.4.11"}],
"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.25"}]}`)
	deps, err := ParseComposerLock(data, "composer.lock")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("want 2, got %d", len(deps))
	}
	if deps[0].Name != "symfony/console" || deps[0].Version != "5.4.11" || !deps[0].Trusted || deps[0].Dev {
		t.Errorf("dep0: %+v", deps[0])
	}
	if p := deps[0].PURL(); p != "pkg:packagist/symfony/console@5.4.11" {
		t.Errorf("purl: %q", p)
	}
	if !deps[1].Dev {
		t.Errorf("packages-dev 应标 Dev: %+v", deps[1])
	}
}

func TestParseComposerJSON(t *testing.T) {
	data := []byte(`{"require":{"php":">=8.0","monolog/monolog":"^2.5","vendor/exact":"1.2.3","ext-json":"*"}}`)
	deps, err := ParseComposerJSON(data, "composer.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	byName := map[string]*Dep{}
	for _, d := range deps {
		byName[d.Name] = d
	}
	if m, ok := byName["monolog/monolog"]; !ok || m.Resolved || m.Trusted {
		t.Errorf("范围声明应 Resolved=false: %+v", m)
	}
	if m, ok := byName["vendor/exact"]; !ok || m.Version != "1.2.3" || !m.Resolved {
		t.Errorf("精确约束应锁定: %+v", m)
	}
	if _, ok := byName["php"]; ok {
		t.Errorf("平台依赖应跳过")
	}
	if _, ok := byName["ext-json"]; ok {
		t.Errorf("ext 依赖应跳过")
	}
}

// ---- Gemfile.lock ----

func TestParseGemfileLock(t *testing.T) {
	data := []byte(`GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.0.4)
    rack (2.2.7)
    rack-test (2.1.0)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  rack

BUNDLED WITH
   2.3.24
`)
	deps, err := ParseGemfileLock(data, "Gemfile.lock")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(deps) != 3 {
		t.Fatalf("want 3 (specs 区), got %d: %+v", len(deps), deps)
	}
	if deps[0].Name != "actionpack" || deps[0].Version != "7.0.4" || !deps[0].Trusted {
		t.Errorf("dep0: %+v", deps[0])
	}
	if p := deps[0].PURL(); p != "pkg:rubygems/actionpack@7.0.4" {
		t.Errorf("purl: %q", p)
	}
}
