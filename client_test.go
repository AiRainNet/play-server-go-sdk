package oyplay

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mustGenerateKey 生成测试用 RSA 密钥。
func mustGenerateKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return key
}

func pkcs8PrivatePEM(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func pkcs1PrivatePEM(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

func pkixPublicPEM(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// testEnvelope 与后端 httpx.Response 同构。
type testEnvelope struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	ErrorCode string `json:"error_code,omitempty"`
	Data      any    `json:"data"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// signTestResponse 用平台私钥按协议「5.3」签署响应并写回（与后端 writeSignedOpenGatewayPayload 一致）。
func signTestResponse(t *testing.T, w http.ResponseWriter, status int, payload []byte, platformKey *rsa.PrivateKey) {
	t.Helper()
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := strconv.FormatInt(time.Now().UnixNano(), 36)
	canonical := canonicalResponseString(timestamp, nonce, payload)
	signature, err := signCanonical(platformKey, canonical)
	if err != nil {
		t.Fatalf("sign test response: %v", err)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set(headerTimestamp, timestamp)
	w.Header().Set(headerNonce, nonce)
	w.Header().Set(headerResponseBodySHA256, bodyHashHex(payload))
	w.Header().Set(headerResponseSignature, signature)
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func signTestJSON(t *testing.T, w http.ResponseWriter, status int, value any, platformKey *rsa.PrivateKey) {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal test response: %v", err)
	}
	signTestResponse(t, w, status, payload, platformKey)
}

// capturedRequest 记录模拟平台收到的请求要素。
type capturedRequest struct {
	GameID      string
	Timestamp   string
	Nonce       string
	Body        []byte
	ContentType string
}

// newPlatformServer 启动一个与后端相同算法的模拟平台：
// 用应用公钥验请求签名，用平台私钥签响应；请求验签失败时返回不带签名的 401（与真实平台一致）。
type platformBehavior func(w http.ResponseWriter, captured capturedRequest)

func newPlatformServer(t *testing.T, appKey, platformKey *rsa.PrivateKey, gameID int64, behavior platformBehavior) (*httptest.Server, *capturedRequest) {
	t.Helper()
	captured := &capturedRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(status int, message string) {
			writeJSON(w, status, testEnvelope{Code: 0, Message: message})
		}
		// 头部要素先记录，便于断言（即使后续验签失败）。
		captured.GameID = strings.TrimSpace(r.Header.Get(headerGameID))
		captured.Timestamp = strings.TrimSpace(r.Header.Get(headerTimestamp))
		captured.Nonce = strings.TrimSpace(r.Header.Get(headerNonce))
		captured.ContentType = r.Header.Get("Content-Type")
		gameIDHeader := captured.GameID
		if gameIDHeader != strconv.FormatInt(gameID, 10) {
			fail(http.StatusBadRequest, "missing or invalid X-OY-Game-ID")
			return
		}
		timestamp := strings.TrimSpace(r.Header.Get(headerTimestamp))
		nonce := strings.TrimSpace(r.Header.Get(headerNonce))
		signature := strings.TrimSpace(r.Header.Get(headerSignature))
		if timestamp == "" || nonce == "" || signature == "" {
			fail(http.StatusBadRequest, "missing open api signature headers")
			return
		}
		unix, err := strconv.ParseInt(timestamp, 10, 64)
		if err != nil || len(nonce) < 8 || len(nonce) > 128 {
			fail(http.StatusUnauthorized, "invalid timestamp or nonce")
			return
		}
		signedAt := time.Unix(unix, 0)
		now := time.Now()
		if signedAt.Before(now.Add(-5*time.Minute)) || signedAt.After(now.Add(5*time.Minute)) {
			fail(http.StatusUnauthorized, "timestamp outside 5m window")
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			fail(http.StatusBadRequest, "cannot read request body")
			return
		}
		canonical := canonicalString(r.Method, escapedRequestPath(r), timestamp, nonce, body)
		if err := verifyCanonical(&appKey.PublicKey, canonical, signature); err != nil {
			fail(http.StatusUnauthorized, "invalid signature")
			return
		}
		captured.GameID = gameIDHeader
		captured.Body = body
		behavior(w, *captured)
	}))
	t.Cleanup(server.Close)
	return server, captured
}

func escapedRequestPath(r *http.Request) string {
	if r.URL == nil {
		return ""
	}
	if path := r.URL.EscapedPath(); path != "" {
		return path
	}
	return r.URL.Path
}

func newTestClient(t *testing.T, server *httptest.Server, gameID int64, appKey, platformKey *rsa.PrivateKey, opts ...Option) *Client {
	t.Helper()
	client, err := NewClient(server.URL+"/api/open/v1", gameID, pkcs8PrivatePEM(t, appKey), pkixPublicPEM(t, platformKey), append([]Option{WithHTTPClient(server.Client())}, opts...)...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// TestCanonicalStringExact 校验待签名串与后端格式逐字一致（期望值为写死的字面量）。
func TestCanonicalStringExact(t *testing.T) {
	body := []byte(`{"cdkey":"OY2A-BVFG-KKQP"}`)
	got := canonicalString("post", "/api/open/v1/cdkeys/activation-check", "1762400000", "0123456789abcdef", body)
	// 期望串逐字来自协议「5.2」的五行格式；最后一行是上述 body 的 SHA-256 小写十六进制。
	want := "POST\n" +
		"/api/open/v1/cdkeys/activation-check\n" +
		"1762400000\n" +
		"0123456789abcdef\n" +
		"7cc36b13ca2c1f72a29e40336df561ab8266699d4d455fec4ec05bbe176f1ab4"
	if got != want {
		t.Fatalf("canonical mismatch:\n got: %q\nwant: %q", got, want)
	}
	if strings.HasSuffix(got, "\n") {
		t.Fatalf("canonical must not end with newline")
	}
}

// TestCanonicalResponseStringExact 校验响应待验签串的固定路径。
func TestCanonicalResponseStringExact(t *testing.T) {
	body := []byte(`{"code":1,"message":"ok","data":null}`)
	got := canonicalResponseString("1762400099", "abc12345", body)
	want := "RESPONSE\n" +
		"/api/open/v1/response\n" +
		"1762400099\n" +
		"abc12345\n" +
		bodyHashHex(body)
	if got != want {
		t.Fatalf("response canonical mismatch:\n got: %q\nwant: %q", got, want)
	}
}

// TestSignVerifyRoundTrip 覆盖签名/验签往返与三类篡改（body、签名、时间戳）场景。
func TestSignVerifyRoundTrip(t *testing.T) {
	key := mustGenerateKey(t, 2048)
	body := []byte(`{"cdkey":"OY2A-BVFG-KKQP"}`)

	t.Run("roundtrip", func(t *testing.T) {
		canonical := canonicalString("POST", "/api/open/v1/cdkeys/activation-check", "1762400000", "0123456789abcdef", body)
		signature, err := signCanonical(key, canonical)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if err := verifyCanonical(&key.PublicKey, canonical, signature); err != nil {
			t.Fatalf("verify: %v", err)
		}
		// 另一把密钥验签必须失败
		other := mustGenerateKey(t, 2048)
		if err := verifyCanonical(&other.PublicKey, canonical, signature); err == nil {
			t.Fatalf("verify with wrong key should fail")
		}
	})

	t.Run("tampered body", func(t *testing.T) {
		canonical := canonicalString("POST", "/api/open/v1/cdkeys/activation-check", "1762400000", "0123456789abcdef", body)
		signature, _ := signCanonical(key, canonical)
		tampered := canonicalString("POST", "/api/open/v1/cdkeys/activation-check", "1762400000", "0123456789abcdef", []byte(`{"cdkey":"TAMPERED"}`))
		if err := verifyCanonical(&key.PublicKey, tampered, signature); err == nil {
			t.Fatalf("tampered body should fail verification")
		}
	})

	t.Run("tampered signature", func(t *testing.T) {
		canonical := canonicalString("POST", "/api/open/v1/cdkeys/activation-check", "1762400000", "0123456789abcdef", body)
		good, _ := signCanonical(key, canonical)
		// 解码后翻转中间一个比特再重新编码：仍是合法 Base64，但验签必须失败。
		raw, err := base64.StdEncoding.DecodeString(good)
		if err != nil {
			t.Fatalf("decode signature: %v", err)
		}
		raw[len(raw)/2] ^= 0x01
		bad := base64.StdEncoding.EncodeToString(raw)
		if bad == good {
			t.Fatalf("test setup error: flipped signature equals original")
		}
		if err := verifyCanonical(&key.PublicKey, canonical, bad); err == nil {
			t.Fatalf("tampered signature should fail verification")
		}
		// 非法 Base64 编码同样必须失败。
		if err := verifyCanonical(&key.PublicKey, canonical, "!!!not-base64!!!"); err == nil {
			t.Fatalf("malformed signature should fail verification")
		}
	})

	t.Run("tampered timestamp", func(t *testing.T) {
		canonical := canonicalString("POST", "/api/open/v1/cdkeys/activation-check", "1762400000", "0123456789abcdef", body)
		signature, _ := signCanonical(key, canonical)
		shifted := canonicalString("POST", "/api/open/v1/cdkeys/activation-check", "1762400601", "0123456789abcdef", body)
		if err := verifyCanonical(&key.PublicKey, shifted, signature); err == nil {
			t.Fatalf("tampered timestamp should fail verification")
		}
	})
}

// TestVerifyResponseTimestampWindow 校验平台签名时间戳超出 5 分钟窗口时客户端拒绝。
func TestVerifyResponseTimestampWindow(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	client, err := NewClient("https://api.example.com/api/open/v1", 42, pkcs8PrivatePEM(t, appKey), pkixPublicPEM(t, platformKey))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	payload := []byte(`{"code":1,"message":"ok","data":null}`)
	// 六分钟前的时间戳：即使签名本身正确也必须拒绝。
	stale := strconv.FormatInt(time.Now().Add(-6*time.Minute).Unix(), 10)
	canonical := canonicalResponseString(stale, "0123456789abcdef", payload)
	signature, err := signCanonical(platformKey, canonical)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	header := http.Header{}
	header.Set(headerTimestamp, stale)
	header.Set(headerNonce, "0123456789abcdef")
	header.Set(headerResponseBodySHA256, bodyHashHex(payload))
	header.Set(headerResponseSignature, signature)
	if err := client.verifyResponse(header, payload); err == nil {
		t.Fatalf("stale platform timestamp should fail verification")
	}
	// 时间戳在窗口内（当前时刻）则验签通过。
	fresh := strconv.FormatInt(time.Now().Unix(), 10)
	canonical = canonicalResponseString(fresh, "0123456789abcdef", payload)
	signature, err = signCanonical(platformKey, canonical)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	header.Set(headerTimestamp, fresh)
	header.Set(headerResponseSignature, signature)
	if err := client.verifyResponse(header, payload); err != nil {
		t.Fatalf("fresh response should verify: %v", err)
	}
}

// TestCheckCDKeyActivationFullFlow 用 httptest 模拟平台跑通全流程：
// 服务端按后端算法验请求签名，用平台私钥签响应，客户端验签并解析信封。
func TestCheckCDKeyActivationFullFlow(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	redeemedAt := "2026-11-05T12:00:00+08:00"
	server, captured := newPlatformServer(t, appKey, platformKey, 42, func(w http.ResponseWriter, captured capturedRequest) {
		var req struct {
			CDKey string `json:"cdkey"`
		}
		if err := json.Unmarshal(captured.Body, &req); err != nil || req.CDKey != "OY2A-BVFG-KKQP" {
			signTestJSON(t, w, http.StatusBadRequest, testEnvelope{Code: 0, Message: "cdkey is required"}, platformKey)
			return
		}
		signTestJSON(t, w, http.StatusOK, testEnvelope{Code: 1, Message: "ok", Data: map[string]any{
			"game_id":         42,
			"belongs_to_game": true,
			"activated":       true,
			"cdkey_type":      "single",
			"redeemed_at":     redeemedAt,
		}}, platformKey)
	})
	client := newTestClient(t, server, 42, appKey, platformKey)

	result, err := client.CheckCDKeyActivation(context.Background(), "OY2A-BVFG-KKQP")
	if err != nil {
		t.Fatalf("CheckCDKeyActivation: %v", err)
	}
	if result.GameID != 42 || !result.BelongsToGame || !result.Activated || result.CDKeyType != "single" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.RedeemedAt == nil || *result.RedeemedAt != redeemedAt {
		t.Fatalf("unexpected redeemed_at: %v", result.RedeemedAt)
	}
	// 平台侧收到的请求要素
	if captured.GameID != "42" {
		t.Fatalf("X-OY-Game-ID = %q", captured.GameID)
	}
	if !strings.HasPrefix(captured.ContentType, "application/json") {
		t.Fatalf("Content-Type = %q", captured.ContentType)
	}
	if len(captured.Nonce) < 8 || len(captured.Nonce) > 128 {
		t.Fatalf("nonce length = %d", len(captured.Nonce))
	}
	if want := `{"cdkey":"OY2A-BVFG-KKQP"}`; string(captured.Body) != want {
		t.Fatalf("request body = %q, want %q（发送字节必须与签名字节一致）", captured.Body, want)
	}
}

// TestCheckCDKeyActivationPKCS1PrivateKey 校验 PKCS#1 私钥同样可用。
func TestCheckCDKeyActivationPKCS1PrivateKey(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	server, _ := newPlatformServer(t, appKey, platformKey, 7, func(w http.ResponseWriter, captured capturedRequest) {
		signTestJSON(t, w, http.StatusOK, testEnvelope{Code: 1, Message: "ok", Data: map[string]any{
			"game_id": 7, "belongs_to_game": false, "activated": false, "cdkey_type": "unknown",
		}}, platformKey)
	})
	client, err := NewClient(server.URL+"/api/open/v1", 7, pkcs1PrivatePEM(t, appKey), pkixPublicPEM(t, platformKey), WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	result, err := client.CheckCDKeyActivation(context.Background(), "UNKNOWN-CODE")
	if err != nil {
		t.Fatalf("CheckCDKeyActivation: %v", err)
	}
	if result.BelongsToGame || result.Activated || result.CDKeyType != "unknown" || result.RedeemedAt != nil {
		t.Fatalf("unexpected result: %+v", result)
	}
}

// TestUnsignedErrorResponse 覆盖无签名头的错误响应：必须按失败返回明确的 VerificationError。
func TestUnsignedErrorResponse(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 请求未通过平台验签时（缺头、时间窗外、nonce 重放、签名错误），平台错误响应不带签名头。
		writeJSON(w, http.StatusUnauthorized, testEnvelope{Code: 0, Message: "invalid signature"})
	}))
	t.Cleanup(server.Close)
	client := newTestClient(t, server, 42, appKey, platformKey)

	_, err := client.CheckCDKeyActivation(context.Background(), "OY2A-BVFG-KKQP")
	if err == nil {
		t.Fatalf("unsigned response must fail")
	}
	var vErr *VerificationError
	if !errors.As(err, &vErr) {
		t.Fatalf("want *VerificationError, got %T: %v", err, err)
	}
	if vErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("HTTPStatus = %d", vErr.HTTPStatus)
	}
	if !strings.Contains(err.Error(), "missing signature headers") {
		t.Fatalf("error should explain missing signature headers: %v", err)
	}
	if !strings.Contains(vErr.Message, "invalid signature") {
		t.Fatalf("platform message not carried: %+v", vErr)
	}
}

// TestSignedBusinessError 覆盖已验签的业务失败：返回携带 HTTP 状态、message、error_code 的 APIError。
func TestSignedBusinessError(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	server, _ := newPlatformServer(t, appKey, platformKey, 42, func(w http.ResponseWriter, captured capturedRequest) {
		signTestJSON(t, w, http.StatusForbidden, testEnvelope{Code: 0, Message: "game not found", ErrorCode: "game_not_found"}, platformKey)
	})
	client := newTestClient(t, server, 42, appKey, platformKey)

	_, err := client.CheckCDKeyActivation(context.Background(), "OY2A-BVFG-KKQP")
	if err == nil {
		t.Fatalf("business error must fail")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want *APIError, got %T: %v", err, err)
	}
	if apiErr.HTTPStatus != http.StatusForbidden || apiErr.Message != "game not found" || apiErr.ErrorCode != "game_not_found" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
}

// TestTamperedPlatformResponse 覆盖响应被篡改（体哈希不一致、签名错位）时客户端拒绝。
func TestTamperedPlatformResponse(t *testing.T) {
	t.Run("body swapped after signing", func(t *testing.T) {
		appKey := mustGenerateKey(t, 2048)
		platformKey := mustGenerateKey(t, 2048)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			signed := []byte(`{"code":1,"message":"ok","data":{"game_id":42}}`)
			timestamp := strconv.FormatInt(time.Now().Unix(), 10)
			canonical := canonicalResponseString(timestamp, "0123456789abcdef", signed)
			signature, _ := signCanonical(platformKey, canonical)
			w.Header().Set(headerTimestamp, timestamp)
			w.Header().Set(headerNonce, "0123456789abcdef")
			w.Header().Set(headerResponseBodySHA256, bodyHashHex(signed))
			w.Header().Set(headerResponseSignature, signature)
			w.WriteHeader(http.StatusOK)
			// 实际写出的字节与参与签名/哈希头的字节不一致
			_, _ = w.Write([]byte(`{"code":1,"message":"ok","data":{"game_id":9999}}`))
		}))
		t.Cleanup(server.Close)
		client := newTestClient(t, server, 42, appKey, platformKey)

		_, err := client.CheckCDKeyActivation(context.Background(), "OY2A-BVFG-KKQP")
		var vErr *VerificationError
		if !errors.As(err, &vErr) {
			t.Fatalf("want *VerificationError, got %T: %v", err, err)
		}
		if !strings.Contains(vErr.Reason, "mismatch") {
			t.Fatalf("reason should mention mismatch: %+v", vErr)
		}
	})

	t.Run("signature over wrong canonical", func(t *testing.T) {
		appKey := mustGenerateKey(t, 2048)
		platformKey := mustGenerateKey(t, 2048)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			payload := []byte(`{"code":1,"message":"ok","data":null}`)
			timestamp := strconv.FormatInt(time.Now().Unix(), 10)
			canonical := canonicalResponseString(timestamp, "othernonce0001", payload) // nonce 与头不一致
			signature, _ := signCanonical(platformKey, canonical)
			w.Header().Set(headerTimestamp, timestamp)
			w.Header().Set(headerNonce, "0123456789abcdef")
			w.Header().Set(headerResponseBodySHA256, bodyHashHex(payload))
			w.Header().Set(headerResponseSignature, signature)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		t.Cleanup(server.Close)
		client := newTestClient(t, server, 42, appKey, platformKey)

		_, err := client.CheckCDKeyActivation(context.Background(), "OY2A-BVFG-KKQP")
		var vErr *VerificationError
		if !errors.As(err, &vErr) {
			t.Fatalf("want *VerificationError, got %T: %v", err, err)
		}
		if !strings.Contains(vErr.Reason, "invalid response signature") {
			t.Fatalf("reason should mention invalid signature: %+v", vErr)
		}
	})
}

// TestClientConstruction 校验密钥解析与非法入参。
func TestClientConstruction(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)

	if _, err := NewClient("", 42, pkcs8PrivatePEM(t, appKey), pkixPublicPEM(t, platformKey)); err == nil {
		t.Fatalf("empty baseURL should fail")
	}
	if _, err := NewClient("https://api.example.com/api/open/v1", 0, pkcs8PrivatePEM(t, appKey), pkixPublicPEM(t, platformKey)); err == nil {
		t.Fatalf("gameID<=0 should fail")
	}
	if _, err := NewClient("https://api.example.com/api/open/v1", 42, "not a pem", pkixPublicPEM(t, platformKey)); err == nil {
		t.Fatalf("bad private pem should fail")
	}
	// 平台公钥不足 2048 位必须拒绝（与后端 parseOpenPublicKey 一致）
	shortKey := mustGenerateKey(t, 1024)
	if _, err := NewClient("https://api.example.com/api/open/v1", 42, pkcs8PrivatePEM(t, appKey), pkixPublicPEM(t, shortKey)); err == nil {
		t.Fatalf("short platform public key should fail")
	}
	// 应用私钥不足 2048 位也应快速失败
	if _, err := NewClient("https://api.example.com/api/open/v1", 42, pkcs8PrivatePEM(t, shortKey), pkixPublicPEM(t, platformKey)); err == nil {
		t.Fatalf("short app private key should fail")
	}
}

// TestDoRejectsRelativePath 校验 path 必须以 / 开头。
func TestDoRejectsRelativePath(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	server, _ := newPlatformServer(t, appKey, platformKey, 42, func(w http.ResponseWriter, _ capturedRequest) {
		t.Errorf("server should not be reached")
	})
	client := newTestClient(t, server, 42, appKey, platformKey)
	if err := client.Do(context.Background(), "POST", "cdkeys/activation-check", nil, nil); err == nil {
		t.Fatalf("relative path should fail")
	}
}

// TestWithClock 校验注入时钟后请求时间戳随之确定。
func TestWithClock(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	fixed := time.Unix(1762400000, 0) // 固定在过去：模拟平台按真实时钟校验会因超出窗口拒绝
	server, captured := newPlatformServer(t, appKey, platformKey, 42, func(w http.ResponseWriter, _ capturedRequest) {
		t.Errorf("stale timestamp should have been rejected before reaching behavior")
	})
	client := newTestClient(t, server, 42, appKey, platformKey, WithClock(func() time.Time { return fixed }))

	_, err := client.CheckCDKeyActivation(context.Background(), "OY2A-BVFG-KKQP")
	var vErr *VerificationError
	if !errors.As(err, &vErr) {
		t.Fatalf("expected VerificationError, got %v", err)
	}
	if captured.Timestamp != "1762400000" {
		t.Fatalf("captured timestamp = %q, want 1762400000（时间头必须来自注入时钟）", captured.Timestamp)
	}
}

// TestNonceRandomness 校验 nonce 长度与唯一性。
func TestNonceRandomness(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		nonce, err := newNonce()
		if err != nil {
			t.Fatalf("newNonce: %v", err)
		}
		if len(nonce) != 32 {
			t.Fatalf("nonce length = %d", len(nonce))
		}
		if seen[nonce] {
			t.Fatalf("nonce repeated: %s", nonce)
		}
		seen[nonce] = true
	}
}
