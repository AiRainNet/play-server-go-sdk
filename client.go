package oyplay

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 请求/响应签名相关头，与协议「5.2 / 5.3」一致。
const (
	headerGameID             = "X-OY-Game-ID"
	headerTimestamp          = "X-OY-Timestamp"
	headerNonce              = "X-OY-Nonce"
	headerSignature          = "X-OY-Signature"
	headerResponseSignature  = "X-OY-Response-Signature"
	headerResponseBodySHA256 = "X-OY-Response-Body-SHA256"
)

// defaultTimeout 是默认 HTTP 超时；可通过 WithHTTPClient 覆盖。
const defaultTimeout = 30 * time.Second

// Client 是 OY-Play 开放网关客户端，并发安全。
type Client struct {
	baseURL    string
	gameID     int64
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	httpClient *http.Client
	now        func() time.Time
}

// Option 用于向 NewClient 注入可选配置。
type Option func(*Client)

// WithHTTPClient 注入自定义 http.Client（代理、超时、连接池等）。传 nil 保持默认。
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) {
		if httpClient != nil {
			c.httpClient = httpClient
		}
	}
}

// WithClock 注入时钟函数（默认 time.Now），主要用于测试签名时间戳。
func WithClock(now func() time.Time) Option {
	return func(c *Client) {
		if now != nil {
			c.now = now
		}
	}
}

// NewClient 创建开放网关客户端。
//
//   - baseURL：开放网关基址，形如 https://api.example.com/api/open/v1（不带末尾斜杠）；
//   - gameID：开发者中心中的游戏 ID；
//   - appPrivateKeyPEM：应用私钥（PKCS#8 或 PKCS#1 PEM），只保存在开发者服务器上；
//   - platformPublicKeyPEM：平台公钥（PKIX PEM，至少 2048 位），用于验签平台响应。
func NewClient(baseURL string, gameID int64, appPrivateKeyPEM, platformPublicKeyPEM string, opts ...Option) (*Client, error) {
	if gameID <= 0 {
		return nil, errors.New("oyplay: gameID must be a positive integer")
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("oyplay: baseURL must not be empty")
	}
	privateKey, err := parsePrivateKeyPEM(appPrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("oyplay: invalid app private key: %w", err)
	}
	if privateKey.N.BitLen() < 2048 {
		return nil, errors.New("oyplay: app private key must be at least 2048 bits")
	}
	publicKey, err := parsePublicKeyPEM(platformPublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("oyplay: invalid platform public key: %w", err)
	}
	client := &Client{
		baseURL:    baseURL,
		gameID:     gameID,
		privateKey: privateKey,
		publicKey:  publicKey,
		httpClient: &http.Client{Timeout: defaultTimeout},
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(client)
	}
	return client, nil
}

// CDKeyActivation 是 CDKey 激活查询结果（协议「5.4」）。
type CDKeyActivation struct {
	GameID        int64   `json:"game_id"`
	BelongsToGame bool    `json:"belongs_to_game"`
	Activated     bool    `json:"activated"`
	CDKeyType     string  `json:"cdkey_type"`
	RedeemedAt    *string `json:"redeemed_at,omitempty"`
}

// CheckCDKeyActivation 查询 CDKey 是否属于本游戏、是否已激活。
func (c *Client) CheckCDKeyActivation(ctx context.Context, cdkey string) (CDKeyActivation, error) {
	var out CDKeyActivation
	if strings.TrimSpace(cdkey) == "" {
		return out, errors.New("oyplay: cdkey must not be empty")
	}
	err := c.Do(ctx, http.MethodPost, "/cdkeys/activation-check", map[string]string{"cdkey": cdkey}, &out)
	return out, err
}

// Do 发送一次签名请求并验签响应，是所有业务方法与后续新接口的公共底座。
//
//   - path 为相对开放网关的路径，必须以 / 开头，如 /cdkeys/activation-check；
//     实际请求 URL 为 baseURL+path，待签名路径为 /api/open/v1+path；
//   - body 为请求体：nil 表示无请求体；[]byte / string 原样发送（签名与发送字节完全一致）；
//     其他类型用 JSON 序列化一次后发送；
//   - out 非 nil 时把信封中的 data 反序列化到 out（data 为 null 时不改动 out）。
//
// 成功要求：HTTP 2xx、信封 code==1 且响应验签通过，三者缺一即返回错误。
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("oyplay: path must start with '/': %s", path)
	}
	bodyBytes, err := marshalBody(body)
	if err != nil {
		return fmt.Errorf("oyplay: marshal request body: %w", err)
	}

	timestamp := strconv.FormatInt(c.now().Unix(), 10)
	nonce, err := newNonce()
	if err != nil {
		return fmt.Errorf("oyplay: generate nonce: %w", err)
	}
	canonical := canonicalString(method, canonicalRequestPath(path), timestamp, nonce, bodyBytes)
	signature, err := signCanonical(c.privateKey, canonical)
	if err != nil {
		return fmt.Errorf("oyplay: sign request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("oyplay: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerGameID, strconv.FormatInt(c.gameID, 10))
	req.Header.Set(headerTimestamp, timestamp)
	req.Header.Set(headerNonce, nonce)
	req.Header.Set(headerSignature, signature)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("oyplay: do request: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("oyplay: read response body: %w", err)
	}

	// 响应必须先验签，再信封解析；未带签名头的响应按失败处理。
	if err := c.verifyResponse(resp.Header, respBody); err != nil {
		message := ""
		var env envelope
		if json.Unmarshal(respBody, &env) == nil {
			message = env.Message
		}
		return &VerificationError{HTTPStatus: resp.StatusCode, Message: message, Reason: err.Error()}
	}

	var env envelope
	if err := json.Unmarshal(respBody, &env); err != nil {
		return fmt.Errorf("oyplay: response is not a valid envelope: %w", err)
	}
	if env.Code != 1 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{HTTPStatus: resp.StatusCode, Code: env.Code, Message: env.Message, ErrorCode: env.ErrorCode}
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("oyplay: unmarshal data: %w", err)
		}
	}
	return nil
}

// envelope 是通用响应信封（协议「二」）。
type envelope struct {
	Code      int             `json:"code"`
	Message   string          `json:"message"`
	ErrorCode string          `json:"error_code"`
	Data      json.RawMessage `json:"data"`
}

// verifyResponse 校验平台响应签名：签名头齐全、响应体哈希一致、签名时间在窗口内、签名正确。
func (c *Client) verifyResponse(header http.Header, body []byte) error {
	timestamp := strings.TrimSpace(header.Get(headerTimestamp))
	nonce := strings.TrimSpace(header.Get(headerNonce))
	bodyHash := strings.TrimSpace(header.Get(headerResponseBodySHA256))
	signature := strings.TrimSpace(header.Get(headerResponseSignature))
	if timestamp == "" || nonce == "" || bodyHash == "" || signature == "" {
		return errors.New("response is missing signature headers (request likely rejected by platform)")
	}
	computed := bodyHashHex(body)
	if !strings.EqualFold(bodyHash, computed) {
		return fmt.Errorf("response body sha256 mismatch: header=%s actual=%s", bodyHash, computed)
	}
	unix, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return errors.New("invalid platform timestamp")
	}
	signedAt := time.Unix(unix, 0)
	now := c.now()
	skew := 5 * time.Minute
	if signedAt.Before(now.Add(-skew)) || signedAt.After(now.Add(skew)) {
		return fmt.Errorf("platform timestamp outside %s window", openSignatureSkew)
	}
	canonical := canonicalResponseString(timestamp, nonce, body)
	if err := verifyCanonical(c.publicKey, canonical, signature); err != nil {
		return fmt.Errorf("invalid response signature: %w", err)
	}
	return nil
}

// marshalBody 把任意请求体规范化为参与签名并发送的原始字节。
func marshalBody(body any) ([]byte, error) {
	switch value := body.(type) {
	case nil:
		return []byte(nil), nil
	case []byte:
		return value, nil
	case string:
		return []byte(value), nil
	default:
		return json.Marshal(body)
	}
}
