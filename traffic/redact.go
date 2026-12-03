package traffic

import (
	"log"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

// 抓包凭据处理策略（审计条目 M-5，按产品要求改为「完整保留」）
//
// 此前的实现会在落盘前对凭据做掩码（Authorization / Cookie / 密码字段 →
// [REDACTED]）。但本系统的抓包是**渗透证据**：要证明「用这组账号密码登进了后台」，
// 请求原文里的口令、Cookie、Token 就必须原样可见，掩码会让证据链断掉，也会让
// 全文检索（找响应里的口令/密钥）失效。
//
// 因此默认行为改为**完整保存、不做任何改写**，并在启动时输出一条警告。
// 需要在交付给第三方前脱敏时，显式打开掩码：
//
//	ARTEX_TRAFFIC_REDACT=1
//
// 打开后：
//   - 头部：Authorization / Cookie / Set-Cookie / X-Api-Key 等整值替换；
//   - URL：查询串里 password / token / secret 类的值替换；
//   - 正文：仅对 JSON 与 form-urlencoded 的敏感键替换，其余字节原样保留。
//
// 无论开关如何，凭据都只落在本机 data 目录，请确保该目录权限与后台账号不被共享。
const redactPlaceholder = "[REDACTED]"

// sensitiveHeaders 是整值替换的头部名（大小写不敏感）。
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"api-key":             true,
	"x-auth-token":        true,
	"x-csrf-token":        true,
	"x-xsrf-token":        true,
	"x-session-id":        true,
	"proxy-authenticate":  true,
}

// sensitiveKeyRe 匹配"疑似凭据"的字段/参数名。
var sensitiveKeyRe = regexp.MustCompile(`(?i)(pass(word|wd)?|pwd|secret|token|api[-_]?key|apikey|access[-_]?key|private[-_]?key|session[-_]?id|sessionid|auth|credential|signature|sig)$`)

// jsonKVRe 抓取 JSON 里的 "key":"value" / "key":123 形态。刻意不做完整 JSON
// 解析：抓包正文经常是截断或非法的，解析失败会丢掉整段可读性。
var jsonKVRe = regexp.MustCompile(`"([A-Za-z0-9_.\-]{1,64})"\s*:\s*("(?:[^"\\]|\\.)*"|[^,}\s]+)`)

var redactEnabled = func() bool {
	v, ok := os.LookupEnv("ARTEX_TRAFFIC_REDACT")
	if !ok {
		// 默认不脱敏：抓包是渗透证据，账号密码/回显必须完整保留。
		log.Printf("[traffic] 抓包按原始报文保存（含账号密码、Cookie、Token），未启用脱敏；" +
			"如需对外交付前掩码，设置 ARTEX_TRAFFIC_REDACT=1")
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		log.Printf("[traffic] 已启用凭据掩码（ARTEX_TRAFFIC_REDACT=1）：Authorization/Cookie/密码字段将替换为 %s", redactPlaceholder)
		return true
	}
	return false
}()

func redactionEnabled() bool { return redactEnabled }

func isSensitiveKey(k string) bool {
	k = strings.TrimSpace(k)
	if k == "" {
		return false
	}
	return sensitiveKeyRe.MatchString(k)
}

// redactHeaderValue masks one header value while keeping a usable hint of its
// shape (scheme / length) so operators can still tell "there was a bearer token".
func redactHeaderValue(name, v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return v
	}
	if strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Set-Cookie") {
		// 只保留 cookie 名，丢掉值：名字对排查有用，值就是凭据。
		var names []string
		for _, part := range strings.Split(v, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if i := strings.IndexByte(part, '='); i > 0 {
				names = append(names, part[:i]+"="+redactPlaceholder)
			}
		}
		if len(names) > 0 {
			return strings.Join(names, "; ")
		}
		return redactPlaceholder
	}
	// Authorization: Bearer xxx → 保留 scheme。
	if i := strings.IndexByte(v, ' '); i > 0 && i < 12 {
		return v[:i] + " " + redactPlaceholder
	}
	return redactPlaceholder
}

// redactQuery masks sensitive query parameters in a URL string. 未开启掩码时原样
// 返回 —— 早期版本漏了这个开关，导致关闭脱敏后查询串里的 password 仍被替换。
func redactQuery(raw string) string {
	if !redactionEnabled() {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	q := u.Query()
	changed := false
	for k := range q {
		if isSensitiveKey(k) {
			q.Set(k, redactPlaceholder)
			changed = true
		}
	}
	if !changed {
		return raw
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// redactBody masks sensitive JSON / form fields. Non-textual and non-structured
// bodies are returned unchanged: a pentester's payload must stay visible.
func redactBody(contentType string, body []byte) []byte {
	if !redactionEnabled() || len(body) == 0 || len(body) > maxIndexBody {
		return body
	}
	if !utf8.Valid(body) {
		return body
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch {
	case strings.Contains(ct, "json"):
		return redactJSONBody(body)
	case ct == "application/x-www-form-urlencoded":
		return redactFormBody(body)
	}
	return body
}

func redactJSONBody(body []byte) []byte {
	s := string(body)
	out := jsonKVRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := jsonKVRe.FindStringSubmatch(m)
		if len(sub) != 3 || !isSensitiveKey(sub[1]) {
			return m
		}
		return `"` + sub[1] + `":"` + redactPlaceholder + `"`
	})
	if out == s {
		return body
	}
	return []byte(out)
}

func redactFormBody(body []byte) []byte {
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return body
	}
	changed := false
	for k := range vals {
		if isSensitiveKey(k) {
			vals.Set(k, redactPlaceholder)
			changed = true
		}
	}
	if !changed {
		return body
	}
	return []byte(vals.Encode())
}
