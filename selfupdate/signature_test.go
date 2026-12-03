package selfupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"testing"
)

// TestDecodeSignatureFormats covers the three shapes a release signature may take.
func TestDecodeSignatureFormats(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("abc123  artex_linux_amd64.zip\n")
	sig := ed25519.Sign(priv, msg)

	for name, raw := range map[string][]byte{
		"binary": sig,
		"hex":    []byte(hex.EncodeToString(sig) + "\n"),
		"base64": []byte(base64.StdEncoding.EncodeToString(sig)),
	} {
		got, err := decodeSignature(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !ed25519.Verify(pub, msg, got) {
			t.Fatalf("%s: 签名验证失败", name)
		}
	}

	if _, err := decodeSignature([]byte("not-a-signature")); err == nil {
		t.Fatal("非法签名应报错")
	}
}

// TestUpdatePubKeyParsing pins the key format handling (hex, with optional colons).
func TestUpdatePubKeyParsing(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hexKey := hex.EncodeToString(pub)
	t.Setenv("ARTEX_UPDATE_PUBKEY", hexKey)
	// 重置 once，使测试读取新的环境变量。
	pubKeyOnce = sync.Once{}
	key, err := updatePubKey()
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(pub) {
		t.Fatal("公钥解析结果不一致")
	}
}
