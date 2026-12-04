// Command sumsign 为发布链生成 ed25519 签名（审计加固 V-05：一键更新强制验签）。
//
// 用法：
//
//	sumsign keygen                                  生成密钥对，输出两个环境变量取值
//	sumsign sign -seed <hex> -in FILE [-out FILE]   对 FILE 原始字节签名，输出 64 字节签名的十六进制
//
// 发布流程（私钥永不入库）：
//  1. 本地执行 `go run ./cmd/sumsign keygen` 一次；
//  2. 公钥存 GitHub Secret ARTEX_UPDATE_PUBKEY（build.sh 编译期注入二进制）；
//  3. seed 存 GitHub Secret ARTEX_ED25519_SEED（release 工作流对 SHA256SUMS 签名，
//     产出 SHA256SUMS.ed25519 上传到 Release）；
//  4. selfupdate.decodeSignature 兼容原始二进制 / hex / base64 三种签名格式。
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		fmt.Printf("ARTEX_ED25519_SEED=%s\n", hex.EncodeToString(priv.Seed()))
		fmt.Printf("ARTEX_UPDATE_PUBKEY=%s\n", hex.EncodeToString(pub))
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		seedHex := fs.String("seed", os.Getenv("ARTEX_ED25519_SEED"), "ed25519 seed（hex，32 字节）")
		in := fs.String("in", "", "待签名文件（必填）")
		out := fs.String("out", "", "输出文件（缺省打印到 stdout）")
		_ = fs.Parse(os.Args[2:])
		if *in == "" {
			fmt.Fprintln(os.Stderr, "sumsign sign 需要 -in <file>")
			os.Exit(2)
		}
		seed, err := hex.DecodeString(*seedHex)
		must(err)
		if len(seed) != ed25519.SeedSize {
			fmt.Fprintf(os.Stderr, "sumsign: seed 长度应为 %d 字节，实际 %d\n", ed25519.SeedSize, len(seed))
			os.Exit(2)
		}
		data, err := os.ReadFile(*in)
		must(err)
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)
		text := hex.EncodeToString(sig)
		if *out == "" {
			fmt.Println(text)
			return
		}
		must(os.WriteFile(*out, []byte(text+"\n"), 0o644))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "用法: sumsign keygen | sumsign sign -seed <hex> -in <file> [-out <file>]")
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "sumsign:", err)
		os.Exit(1)
	}
}
