package selfupdate

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
)

// 审计修复 M-4：升级信任链此前只有"与二进制同源的 SHA256SUMS"——一旦 GitHub
// 账号、ARTEX_UPDATE_GITHUB_TOKEN 或仓库写权限被攻破，攻击者可以同时替换二进制
// 与校验和，落入 artex.new 后由 start.sh 拉起，等同于服务器任意代码执行。
//
// 这里引入与发布渠道解耦的 ed25519 签名：Release 里额外提供 SHA256SUMS.ed25519，
// 对 SHA256SUMS 的原始字节签名。公钥通过编译期注入（-ldflags
// "-X .../selfupdate.PubKeyHex=<hex>"）或运行时环境变量 ARTEX_UPDATE_PUBKEY 提供。
//
// 未配置公钥时保持可用（否则现有部署会全部无法升级），但每次升级都会在日志里
// 明确记一条警告，并在 UI 的升级结果中标注"未验签"。设置
// ARTEX_UPDATE_REQUIRE_SIGNATURE=1 可强制要求验签（公钥缺失即拒绝升级）。
const sumsSigAsset = "SHA256SUMS.ed25519"

// PubKeyHex 由 release 构建注入（32 字节 ed25519 公钥的十六进制，允许带冒号）。
var PubKeyHex = ""

var (
	pubKeyOnce sync.Once
	pubKeyVal  ed25519.PublicKey
	pubKeyErr  error
)

// updatePubKey 解析配置的签名公钥。返回 (nil, nil) 表示未配置。
func updatePubKey() (ed25519.PublicKey, error) {
	pubKeyOnce.Do(func() {
		raw := strings.TrimSpace(PubKeyHex)
		if raw == "" {
			raw = strings.TrimSpace(os.Getenv("ARTEX_UPDATE_PUBKEY"))
		}
		if raw == "" {
			return
		}
		raw = strings.ReplaceAll(raw, ":", "")
		raw = strings.TrimPrefix(strings.ToLower(raw), "0x")
		b, err := hex.DecodeString(raw)
		if err != nil {
			pubKeyErr = fmt.Errorf("更新签名公钥不是合法十六进制: %w", err)
			return
		}
		if len(b) != ed25519.PublicKeySize {
			pubKeyErr = fmt.Errorf("更新签名公钥长度应为 %d 字节，实际 %d", ed25519.PublicKeySize, len(b))
			return
		}
		pubKeyVal = ed25519.PublicKey(b)
	})
	return pubKeyVal, pubKeyErr
}

// signatureRequired 报告是否强制要求验签（没有公钥时必须失败而不是降级）。
func signatureRequired() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_UPDATE_REQUIRE_SIGNATURE"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// verifySumsSignature 校验 SHA256SUMS 的独立签名。未配置公钥且未强制要求时返回
// nil（并记录警告），保持旧部署可升级。
func verifySumsSignature(ctx context.Context, c *http.Client, rel *Release, sumsRaw []byte) error {
	key, err := updatePubKey()
	if err != nil {
		return err
	}
	if key == nil {
		if signatureRequired() {
			return fmt.Errorf("已要求校验更新签名，但未配置公钥（ARTEX_UPDATE_PUBKEY），拒绝升级")
		}
		log.Printf("[selfupdate] 警告：未配置更新签名公钥，仅能依赖同源 %s 校验完整性（建议注入 ARTEX_UPDATE_PUBKEY）", sumsAsset)
		return nil
	}
	asset, ok := rel.FindAsset(sumsSigAsset)
	if !ok {
		return fmt.Errorf("该 Release 缺少 %s，已配置签名公钥时拒绝安装未经签名的更新", sumsSigAsset)
	}
	body, err := get(ctx, c, asset.downloadURL())
	if err != nil {
		return fmt.Errorf("下载 %s: %w", sumsSigAsset, err)
	}
	defer body.Close()
	rawSig, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		return fmt.Errorf("读取 %s: %w", sumsSigAsset, err)
	}
	sig, err := decodeSignature(rawSig)
	if err != nil {
		return fmt.Errorf("%s 格式无效: %w", sumsSigAsset, err)
	}
	if !ed25519.Verify(key, sumsRaw, sig) {
		return fmt.Errorf("%s 签名校验失败：校验和清单可能已被篡改，拒绝升级", sumsAsset)
	}
	log.Printf("[selfupdate] %s 签名校验通过", sumsAsset)
	return nil
}

// decodeSignature 接受三种常见形态：原始二进制、十六进制文本、base64 文本
// （release 脚本可能用 `openssl pkeyutl -sign` 直接落二进制，也可能用 base64 传输）。
func decodeSignature(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	return nil, fmt.Errorf("签名长度或编码不匹配（期望 %d 字节的 ed25519 签名）", ed25519.SignatureSize)
}
