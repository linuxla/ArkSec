package server

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// makeZip 在 dir 下构建一个测试 zip：条目由 (name, content) 对描述，content 为
// nil 表示目录条目。
func makeZip(t *testing.T, dir string, entries map[string]*string) string {
	t.Helper()
	p := filepath.Join(dir, "pkg.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range entries {
		if content == nil {
			_, _ = zw.Create(name)
			continue
		}
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(*content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSafeEntryPath(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		entry string
		ok    bool
	}{
		{"src/main.go", true},
		{"src/inner/Util.java", true},
		{"../escape.txt", false},
		{"a/../../escape.txt", false},
		{"/abs/path.txt", false},
		{"C:/win/path.txt", false},
		{"..", false},
		{"", false},
		{"src/./ok.py", true},
	}
	for _, c := range cases {
		dst, err := safeEntryPath(root, c.entry)
		if c.ok && err != nil {
			t.Errorf("entry %q should pass, got %v", c.entry, err)
		}
		if !c.ok && err == nil {
			t.Errorf("entry %q should be rejected, got dst=%s", c.entry, dst)
		}
		if c.ok && !strings.HasPrefix(dst, filepath.Clean(root)+string(os.PathSeparator)) {
			t.Errorf("entry %q escaped root: %s", c.entry, dst)
		}
	}
}

func TestExtractZipRejectsZipSlip(t *testing.T) {
	dir := t.TempDir()
	evil := "../pwned.txt"
	p := makeZip(t, dir, map[string]*string{"../pwned.txt": &evil})
	_, _, err := extractZip(p, filepath.Join(dir, "src"))
	if err == nil || !strings.Contains(err.Error(), "穿越") {
		t.Fatalf("zip-slip entry should be rejected, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned.txt")); err == nil {
		t.Fatal("file escaped extraction root")
	}
}

func TestExtractZipNormal(t *testing.T) {
	dir := t.TempDir()
	hi := "hello"
	p := makeZip(t, dir, map[string]*string{
		"src/main.go":     &hi,
		"src/lib/util.go": &hi,
		"docs/":           nil,
	})
	src := filepath.Join(dir, "src")
	files, bytes, err := extractZip(p, src)
	if err != nil {
		t.Fatalf("normal zip should extract: %v", err)
	}
	if files != 2 || bytes != 10 {
		t.Fatalf("files=%d bytes=%d, want 2/10", files, bytes)
	}
	for _, rel := range []string{"src/main.go", "src/lib/util.go"} {
		if _, err := os.Stat(filepath.Join(src, rel)); err != nil {
			t.Errorf("missing extracted file %s", rel)
		}
	}
}

func TestExtractTarGzRejectsSlipAndSymlink(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pkg.tar.gz")
	f, _ := os.Create(p)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "../evil.txt", Typeflag: tar.TypeReg, Size: 2})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()
	_, _, err := extractTarGz(p, filepath.Join(dir, "src"))
	if err == nil || !strings.Contains(err.Error(), "穿越") {
		t.Fatalf("tar-slip entry should be rejected, got err=%v", err)
	}
}

func TestIsAllowedArchive(t *testing.T) {
	for _, ok := range []string{"a.zip", "A.ZIP", "b.tar.gz", "c.tgz"} {
		if !isAllowedArchive(ok) {
			t.Errorf("%s should be allowed", ok)
		}
	}
	for _, bad := range []string{"a.rar", "b.exe", "c", "d.zip.exe", ".zip"} {
		if isAllowedArchive(bad) {
			t.Errorf("%s should be rejected", bad)
		}
	}
}

// symlinkAvailable Windows 无特权环境 os.Symlink 可能失败，跳过依赖真实链接的用例。
func symlinkAvailable(t *testing.T) {
	t.Helper()
	if err := os.Symlink("target", filepath.Join(t.TempDir(), "l")); err != nil {
		t.Skipf("os.Symlink unavailable: %v", err)
	}
}

func TestSymlinkTargetInRoot(t *testing.T) {
	root := string(filepath.Separator) == "/" && "/r" == "/r" // 占位避免误用
	_ = root
	// 单跳（路径上无真实符号链接）纯字符串解析，跨平台可跑。
	// root=/r, dst=/r/a/b/link
	ok := []string{"../../c.txt", "c.txt", "../c.txt", "sub/deep/f.txt"}
	for _, tgt := range ok {
		if !symlinkTargetInRoot("/r", "/r/a/b/link", tgt) {
			t.Errorf("target %q should resolve inside root", tgt)
		}
	}
	bad := []string{"", "../../../../etc/passwd", "/etc/passwd", "../../.."}
	for _, tgt := range bad {
		if symlinkTargetInRoot("/r", "/r/a/b/link", tgt) {
			t.Errorf("target %q should resolve outside root", tgt)
		}
	}
}

func TestExtractZipSymlinksSafe(t *testing.T) {
	symlinkAvailable(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	p := filepath.Join(dir, "pkg.zip")
	zf, _ := os.Create(p)
	zw := zip.NewWriter(zf)
	// 条目顺序模拟 jekyll gem：test fixtures 里的根内符号链接 + 逃逸链接。
	mkEntry := func(name string, mode os.FileMode, content string) {
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		h.SetMode(mode)
		w, _ := zw.CreateHeader(h)
		_, _ = w.Write([]byte(content))
	}
	mkEntry("test/fixtures/_symlink", os.ModeSymlink|0o777, "../_data/theme") // 根内相对链接
	mkEntry("test/fixtures/escape_abs", os.ModeSymlink|0o777, "/etc/passwd")  // 绝对目标
	mkEntry("test/fixtures/escape_rel", os.ModeSymlink|0o777, "../../../../out") // 相对穿越
	mkEntry("README.md", 0o644, "hello jekyll")
	_ = zw.Close()
	_ = zf.Close()

	files, _, err := extractZip(p, src)
	if err != nil {
		t.Fatalf("zip with symlinks should extract (skip out-of-root), got err=%v", err)
	}
	if files != 2 {
		t.Fatalf("files=%d, want 2（根内链接 + 普通文件；被跳过的越界链接不计数）", files)
	}
	// 根内链接已创建且指向根内。
	if fi, err := os.Lstat(filepath.Join(src, "test/fixtures/_symlink")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("in-root symlink missing or wrong type: %v", err)
	} else {
		tgt, _ := os.Readlink(filepath.Join(src, "test/fixtures/_symlink"))
		if !symlinkTargetInRoot(src, filepath.Join(src, "test/fixtures/_symlink"), tgt) {
			t.Errorf("in-root symlink should stay in root, got %q", tgt)
		}
	}
	// 逃逸链接未创建。
	for _, rel := range []string{"test/fixtures/escape_abs", "test/fixtures/escape_rel"} {
		if _, err := os.Lstat(filepath.Join(src, rel)); err == nil {
			t.Errorf("escaping symlink %q must not be created", rel)
		}
	}
	// 普通文件照常落盘。
	if b, err := os.ReadFile(filepath.Join(src, "README.md")); err != nil || string(b) != "hello jekyll" {
		t.Errorf("regular file after symlinks broken: %v", err)
	}
}

func TestExtractZipChainedSymlinkNoEscape(t *testing.T) {
	symlinkAvailable(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	p := filepath.Join(dir, "pkg.zip")
	zf, _ := os.Create(p)
	zw := zip.NewWriter(zf)
	mkEntry := func(name string, mode os.FileMode, content string) {
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		h.SetMode(mode)
		w, _ := zw.CreateHeader(h)
		_, _ = w.Write([]byte(content))
	}
	// 链式：b -> a（悬空放行），随后 a 被以逃逸链接形式出现 → 该条目被跳过，
	// b 保持悬空而非间接逃逸。
	mkEntry("b", os.ModeSymlink|0o777, "a")
	mkEntry("a", os.ModeSymlink|0o777, "../../../outside")
	_ = zw.Close()
	_ = zf.Close()
	if _, _, err := extractZip(p, src); err != nil {
		t.Fatalf("chained symlink case should not fail: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "outside")); err == nil {
		t.Fatal("chained escape must not materialize")
	}
}

func TestVerifyLinksInRootDetectsEscape(t *testing.T) {
	symlinkAvailable(t)
	root := t.TempDir()
	inner := filepath.Join(root, "sub")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	// 直接构造一个逃逸链接（模拟任何写入路径的回归）：
	// sub/bad -> ../../../outside 解析到解压根之外。
	if err := os.Symlink("../../../outside", filepath.Join(inner, "bad")); err != nil {
		t.Skipf("os.Symlink unavailable: %v", err)
	}
	if err := verifyLinksInRoot(root); err == nil {
		t.Fatal("escape symlink should be detected")
	} else if !strings.Contains(err.Error(), "逃逸") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestExtractTarGzSymlinksSafe(t *testing.T) {
	symlinkAvailable(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	p := filepath.Join(dir, "pkg.tar.gz")
	f, _ := os.Create(p)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	// 普通文件（硬链接的源）
	_ = tw.WriteHeader(&tar.Header{Name: "data/real.txt", Typeflag: tar.TypeReg, Size: 3})
	_, _ = tw.Write([]byte("abc"))
	// 根内符号链接
	_ = tw.WriteHeader(&tar.Header{Name: "data/link.txt", Typeflag: tar.TypeSymlink, Linkname: "real.txt"})
	// 逃逸符号链接（应跳过）
	_ = tw.WriteHeader(&tar.Header{Name: "data/evil", Typeflag: tar.TypeSymlink, Linkname: "../../../etc"})
	// 根内硬链接（应创建）
	_ = tw.WriteHeader(&tar.Header{Name: "data/alias.txt", Typeflag: tar.TypeLink, Linkname: "data/real.txt"})
	// 越界硬链接（应跳过）
	_ = tw.WriteHeader(&tar.Header{Name: "data/evil2", Typeflag: tar.TypeLink, Linkname: "../../outside"})
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	files, _, err := extractTarGz(p, src)
	if err != nil {
		t.Fatalf("tar with links should extract: %v", err)
	}
	if files != 3 {
		t.Fatalf("files=%d, want 3（普通文件 + 根内符号链接 + 根内硬链接）", files)
	}
	if fi, err := os.Lstat(filepath.Join(src, "data/link.txt")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("in-root tar symlink missing: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(src, "data/evil")); err == nil {
		t.Error("escaping tar symlink must not be created")
	}
	if _, err := os.Stat(filepath.Join(src, "data/alias.txt")); err != nil {
		t.Errorf("in-root hardlink missing: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(src, "data/evil2")); err == nil {
		t.Error("out-of-root hardlink must not be created")
	}
}

// TestUploadFailureRegistry 解压失败登记表：写入可查、TTL 过期后查不到。
func TestUploadFailureRegistry(t *testing.T) {
	rememberUploadFailure(987654, "解压失败：测试原因")
	msg, ok := peekUploadFailure(987654)
	if !ok || msg != "解压失败：测试原因" {
		t.Fatalf("peek failed: ok=%v msg=%q", ok, msg)
	}
	// 未记录的 ID 查不到。
	if _, ok := peekUploadFailure(999999); ok {
		t.Fatal("unexpected entry for unknown id")
	}
	// 过期项查不到（直接改内部时间戳模拟过期）。
	uploadFailureMu.Lock()
	uploadFailureMem[987654] = uploadFailureEntry{err: "old", at: time.Now().Add(-11 * time.Minute)}
	uploadFailureMu.Unlock()
	if _, ok := peekUploadFailure(987654); ok {
		t.Fatal("expired entry should not be visible")
	}
}
