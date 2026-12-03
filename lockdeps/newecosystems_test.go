package lockdeps

import (
	"testing"
)

func TestParseCargoLock(t *testing.T) {
	data := []byte(`[[package]]
name = "serde"
version = "1.0.152"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "myapp"
version = "0.1.0"

[[package]]
name = "gitdep"
version = "0.2.0"
source = "git+https://github.com/x/y#abc"
`)
	deps, err := ParseCargoLock(data, "Cargo.lock")
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 1 || deps[0].Name != "serde" || deps[0].Version != "1.0.152" {
		t.Fatalf("Cargo.lock 应只收 registry 包 serde，得到 %+v", deps)
	}
	if !deps[0].Trusted || !deps[0].Resolved || deps[0].Ecosystem != EcoCargo {
		t.Fatalf("serde 应 Trusted+Resolved+cargo: %+v", deps[0])
	}
	if got := deps[0].PURL(); got != "pkg:cargo/serde@1.0.152" {
		t.Fatalf("cargo PURL=%q", got)
	}
}

func TestParsePubspecLock(t *testing.T) {
	data := []byte(`packages:
  http:
    dependency: "direct main"
    description:
      name: http
    source: hosted
    version: "0.13.3"
  mypkg:
    dependency: "direct main"
    source: path
    version: "0.0.1"
  sdkgdep:
    source: sdk
    version: "2.0.0"
`)
	deps, err := ParsePubspecLock(data, "pubspec.lock")
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 1 || deps[0].Name != "http" || deps[0].Version != "0.13.3" {
		t.Fatalf("pubspec.lock 应只收 hosted http，得到 %+v", deps)
	}
	if got := deps[0].PURL(); got != "pkg:pub/http@0.13.3" {
		t.Fatalf("pub PURL=%q", got)
	}
}

func TestParseMixLock(t *testing.T) {
	data := []byte(`%{
  "phoenix": {:hex, :phoenix, "1.6.0", "aaa", [:mix], [], "hexpm", "bbb"},
  "decimal": {:hex, :decimal, "2.0.0", "ccc", [:mix], [], "hexpm", "ddd"},
}
`)
	deps, err := ParseMixLock(data, "mix.lock")
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 2 {
		t.Fatalf("mix.lock 应有 2 条，得到 %+v", deps)
	}
	if deps[0].Name != "phoenix" || deps[0].Version != "1.6.0" ||
		deps[0].Ecosystem != EcoHex || !deps[0].Trusted {
		t.Fatalf("phoenix 解析错: %+v", deps[0])
	}
	if got := deps[0].PURL(); got != "pkg:hex/phoenix@1.6.0" {
		t.Fatalf("hex PURL=%q", got)
	}
}

func TestParseGradle(t *testing.T) {
	groovy := []byte(`dependencies {
    implementation 'org.springframework:spring-core:5.3.10'
    implementation("com.google.guava:guava:31.0-jre")
    implementation group: 'org.apache.commons', name: 'commons-lang3', version: '3.12.0'
    implementation "com.foo:bar:$ver"
}
`)
	deps, err := ParseGradle(groovy, "build.gradle")
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 3 {
		t.Fatalf("build.gradle 应有 3 条（跳过插值行），得到 %+v", deps)
	}
	found := map[string]*Dep{}
	for _, d := range deps {
		found[d.Group+":"+d.Name] = d
	}
	sc := found["org.springframework:spring-core"]
	if sc == nil || sc.Version != "5.3.10" || sc.Trusted || !sc.Resolved {
		t.Fatalf("spring-core 解析错: %+v", sc)
	}
	if got := sc.PURL(); got != "pkg:maven/org.springframework/spring-core@5.3.10" {
		t.Fatalf("maven PURL=%q", got)
	}
	if found["org.apache.commons:commons-lang3"] == nil {
		t.Fatal("map 形式未解析")
	}

	sbt := []byte(`libraryDependencies += "org.scala-lang" % "scala-library" % "2.13.8"
libraryDependencies += "org.typelevel" %% "cats-core" % "2.6.1"
`)
	sdeps, err := ParseGradle(sbt, "build.sbt")
	if err != nil {
		t.Fatal(err)
	}
	if len(sdeps) != 2 || sdeps[0].Ecosystem != EcoMaven || sdeps[0].Group != "org.scala-lang" {
		t.Fatalf("build.sbt 解析错: %+v", sdeps)
	}
}

func TestParseCpanfileAndBoxJSON(t *testing.T) {
	cp := []byte(`requires 'Mojolicious', '9.20';
requires 'DBI', '>= 1.64';
recommends 'JSON::PP', '4.05';
`)
	cdeps, err := ParseCpanfile(cp, "cpanfile")
	if err != nil {
		t.Fatal(err)
	}
	if len(cdeps) != 2 || cdeps[0].Name != "Mojolicious" || cdeps[0].Ecosystem != EcoPerl {
		t.Fatalf("cpanfile 解析错: %+v", cdeps)
	}

	bj := []byte(`{"dependencies":{"coldbox":"6.5.0","cborm":"user/cborm@3.1.0"}}`)
	bdeps, err := ParseBoxJSON(bj, "box.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(bdeps) != 2 || bdeps[0].Ecosystem != EcoCFML {
		t.Fatalf("box.json 解析错: %+v", bdeps)
	}
}
