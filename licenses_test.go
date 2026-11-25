package oyplay

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// licenses/verify（协议「5.4」）测试：复用 client_test.go 的模拟平台脚手架。

func TestVerifyLicenseValid(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	server, captured := newPlatformServer(t, appKey, platformKey, 42, func(w http.ResponseWriter, captured capturedRequest) {
		var req struct {
			SessionToken string `json:"session_token"`
		}
		if err := json.Unmarshal(captured.Body, &req); err != nil || req.SessionToken != "tok-123" {
			signTestJSON(t, w, http.StatusBadRequest, testEnvelope{Code: 0, Message: "session_token is required"}, platformKey)
			return
		}
		signTestJSON(t, w, http.StatusOK, testEnvelope{Code: 1, Message: "ok", Data: map[string]any{
			"valid":    true,
			"user_id":  10086,
			"nickname": "玩家",
			"mode":     "production",
			"products": []map[string]any{
				{"sku": "level_pack_1", "type": "dlc", "product_id": 2},
				{"sku": "golden_sword", "type": "consumable", "product_id": 1},
			},
		}}, platformKey)
	})
	client := newTestClient(t, server, 42, appKey, platformKey)

	verification, err := client.VerifyLicense(context.Background(), "tok-123")
	if err != nil {
		t.Fatalf("VerifyLicense() error = %v", err)
	}
	if !verification.Valid || verification.UserID != 10086 || verification.Mode != "production" {
		t.Fatalf("VerifyLicense() = %+v", verification)
	}
	if len(verification.Products) != 2 || !verification.HasProduct("golden_sword") || verification.HasProduct("unknown") {
		t.Fatalf("权益结论 = %+v", verification.Products)
	}
	// 请求体携带 session_token 且经应用私钥签名
	if !strings.Contains(string(captured.Body), `"session_token":"tok-123"`) {
		t.Fatalf("请求体 = %s", captured.Body)
	}
}

func TestVerifyLicenseInvalidSessionIsNotError(t *testing.T) {
	appKey := mustGenerateKey(t, 2048)
	platformKey := mustGenerateKey(t, 2048)
	server, _ := newPlatformServer(t, appKey, platformKey, 42, func(w http.ResponseWriter, captured capturedRequest) {
		signTestJSON(t, w, http.StatusOK, testEnvelope{Code: 1, Message: "ok", Data: map[string]any{
			"valid":  false,
			"reason": "invalid or expired game session",
		}}, platformKey)
	})
	client := newTestClient(t, server, 42, appKey, platformKey)

	verification, err := client.VerifyLicense(context.Background(), "expired-token")
	if err != nil {
		t.Fatalf("valid=false 应为正常返回，got error = %v", err)
	}
	if verification.Valid || verification.Reason == "" || verification.HasProduct("any") {
		t.Fatalf("VerifyLicense() = %+v", verification)
	}
}

func TestVerifyLicenseRequiresSessionToken(t *testing.T) {
	client, err := NewClient("http://127.0.0.1:1", 42,
		pkcs8PrivatePEM(t, mustGenerateKey(t, 2048)), pkixPublicPEM(t, mustGenerateKey(t, 2048)))
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if _, err := client.VerifyLicense(context.Background(), ""); err == nil {
		t.Fatal("空 session_token 应返回错误")
	}
}
