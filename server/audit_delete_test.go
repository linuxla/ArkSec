package server

import (
	"path/filepath"
	"testing"
)

// TestAuditCodeDirGuard 任务目录路径守卫：仅允许 audit-code/<正整数> 单层，
// id<=0 或任何形式的路径逃逸必须被拦截（防止误删其他任务目录）。
func TestAuditCodeDirGuard(t *testing.T) {
	sep := string(filepath.Separator)
	dataDir := sep + "data"
	root := filepath.Join(dataDir, "audit-code")

	dir, err := auditCodeDir(dataDir, 23)
	if err != nil {
		t.Fatalf("正常 id 不应报错: %v", err)
	}
	if dir != filepath.Join(root, "23") {
		t.Fatalf("路径不符: got=%s want=%s", dir, filepath.Join(root, "23"))
	}
	if filepath.Dir(dir) != root {
		t.Fatalf("结果必须恰为 audit-code 下一层: %s", dir)
	}

	for _, bad := range []int64{0, -1, -23} {
		if _, err := auditCodeDir(dataDir, bad); err == nil {
			t.Fatalf("id=%d 应被守卫拦截", bad)
		}
	}

	// dataDir 本身含 .. 时，Clean 归一后守卫仍应成立且指向同一根
	dir2, err := auditCodeDir(dataDir+sep+"other"+sep+"..", 7)
	if err != nil || dir2 != filepath.Join(root, "7") {
		t.Fatalf("dataDir 含 .. 应被 Clean 归一: dir=%s err=%v", dir2, err)
	}
}
