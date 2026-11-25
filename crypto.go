// Package oyplay 是 OY-Play 开放网关（SDK/PROTOCOL.md「五」）的 Go 客户端。
// 仅依赖标准库；签名与验签算法与平台后端实现逐字一致。
package oyplay

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
)

const (
	// openAPIPathPrefix 是开放网关的固定路径前缀（协议「五」）。
	openAPIPathPrefix = "/api/open/v1"
	// openResponsePath 是响应验签用的固定待验签串路径。
	openResponsePath = openAPIPathPrefix + "/response"
	// openSignatureSkew 是请求/响应签名时间戳允许的偏差窗口。
	openSignatureSkew = "5m0s"
)

// parsePrivateKeyPEM 解析应用私钥 PEM：兼容 PKCS#8（PRIVATE KEY）与 PKCS#1（RSA PRIVATE KEY），
// 与后端 parseOpenPrivateKey 一致。
func parsePrivateKeyPEM(value string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(value)))
	if block == nil {
		return nil, errors.New("invalid private key pem")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		privateKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("private key must be RSA")
		}
		return privateKey, nil
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return privateKey, nil
}

// parsePublicKeyPEM 解析平台公钥 PEM（PKIX，PUBLIC KEY），
// 要求 RSA 且至少 2048 位，与后端 parseOpenPublicKey 一致。
func parsePublicKeyPEM(value string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(value)))
	if block == nil {
		return nil, errors.New("invalid public key pem")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key must be RSA")
	}
	if publicKey.N.BitLen() < 2048 {
		return nil, errors.New("public key must be at least 2048 bits")
	}
	return publicKey, nil
}

// bodyHashHex 返回请求/响应体原始字节的 SHA-256 小写十六进制。
func bodyHashHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// canonicalString 组装待签名串：大写方法\n路径\n时间戳\nnonce\n小写hex(sha256(body))，末尾无换行。
func canonicalString(method, path, timestamp, nonce string, body []byte) string {
	return strings.Join([]string{
		strings.ToUpper(method),
		path,
		timestamp,
		nonce,
		bodyHashHex(body),
	}, "\n")
}

// signCanonical 用应用私钥按 RSA PKCS#1 v1.5 + SHA-256 签名，结果为 Base64 标准编码。
func signCanonical(privateKey *rsa.PrivateKey, canonical string) (string, error) {
	sum := sha256.Sum256([]byte(canonical))
	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// verifyCanonical 用平台公钥按 RSA PKCS#1 v1.5 + SHA-256 验签。
func verifyCanonical(publicKey *rsa.PublicKey, canonical, signature string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	sum := sha256.Sum256([]byte(canonical))
	return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, sum[:], raw)
}

// newNonce 生成 32 个十六进制字符的随机 nonce（协议要求 8～128 个字符且 5 分钟内不重复）。
func newNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// canonicalRequestPath 把相对路径（如 /cdkeys/activation-check）补全为协议规定的完整待签名路径。
func canonicalRequestPath(path string) string {
	return openAPIPathPrefix + path
}

// canonicalResponseString 组装响应待验签串：RESPONSE\n/api/open/v1/response\n时间戳\nnonce\n响应体哈希。
func canonicalResponseString(timestamp, nonce string, body []byte) string {
	return canonicalString("RESPONSE", openResponsePath, timestamp, nonce, body)
}
