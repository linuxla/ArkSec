package db

// V-10（LIKE 通配符转义）单测。

import "testing"

func TestEscapeLike(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"100%", `100\%`},
		{"a_b", `a\_b`},
		{`a\b`, `a\\b`},
		// 输入的 \ 与紧随的 _ 各自独立转义：\ → \\，_ → \_。
		// PG 解析结果 = 字面量 "100%\_a\b"（\% 字面 %、\\ 字面 \、\_ 字面 _）。
		{`100%\_a\b`, `100\%\\\_a\\b`},
		{"普通中文词", "普通中文词"},
	}
	for _, c := range cases {
		if got := escapeLike(c.in); got != c.want {
			t.Fatalf("escapeLike(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
