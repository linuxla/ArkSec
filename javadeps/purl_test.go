package javadeps

import "testing"

func TestGAVPURL(t *testing.T) {
	cases := []struct {
		gav  GAV
		want string
	}{
		{GAV{Group: "org.apache.logging.log4j", Artifact: "log4j-core", Version: "2.14.1"},
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{GAV{Group: "org.apache.commons", Artifact: "commons-text", Version: "1.8"},
			"pkg:maven/org.apache.commons/commons-text@1.8"},
		{GAV{Group: "org.apache.logging.log4j", Artifact: "log4j-core", Version: "2.17.1"},
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"},
		{GAV{Group: "com.example", Artifact: "x", Version: "1.0", Classifier: "tests"},
			"pkg:maven/com.example/x@1.0?classifier=tests"},
		// 诚实化：坐标残缺一律空串，绝不构造半截 purl。
		{GAV{Group: "", Artifact: "flat", Version: "1.0"}, ""},
		{GAV{Group: "g", Artifact: "a", Version: ""}, ""},
		{GAV{Group: "g", Artifact: "", Version: "1.0"}, ""},
	}
	for _, tc := range cases {
		if got := tc.gav.PURL(); got != tc.want {
			t.Errorf("PURL(%v) = %q, want %q", tc.gav, got, tc.want)
		}
	}
}

func TestGAVMavenCoordinate(t *testing.T) {
	g := GAV{Group: "org.example", Artifact: "lib"}
	if got := g.MavenCoordinate(); got != "org.example:lib" {
		t.Errorf("MavenCoordinate = %q", got)
	}
}
