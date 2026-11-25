package oyplay

import (
	"context"
	"fmt"
)

// DRM 许可证校验（协议「5.4 licenses/verify」，拉模式）：
// 用游戏会话 token 换取该玩家在本游戏的权益结论；订单/权益变更的 webhook 推送为后续版本。
//
// 会话 token 由游戏进程经启动上下文（OY_SESSION）或会话接口转交自有服务器；
// 会话无效/过期/被吊销、或游戏 DRM 未开启时平台返回 valid=false（HTTP 200，非错误）。

// LicenseVerification licenses/verify 的响应 data。
type LicenseVerification struct {
	// Valid 会话是否有效且游戏 DRM 已开启。
	Valid bool `json:"valid"`
	// Reason valid=false 时的原因说明。
	Reason string `json:"reason,omitempty"`
	// UserID 平台用户 ID（valid=true 时有效）。
	UserID int64 `json:"user_id,omitempty"`
	// Nickname 玩家昵称（valid=true 时有效）。
	Nickname string `json:"nickname,omitempty"`
	// Mode DRM 模式：test 时 Products 为该游戏全部已上架商品（调试语义）。
	Mode string `json:"mode,omitempty"`
	// Products 玩家有效权益商品（valid=true 时有效）。响应不含 DLC 密钥。
	Products []LicenseVerificationProduct `json:"products,omitempty"`
}

// LicenseVerificationProduct 权益商品结论。
type LicenseVerificationProduct struct {
	SKU       string `json:"sku"`
	Type      string `json:"type"`
	ProductID int64  `json:"product_id"`
}

// HasProduct 报告玩家是否拥有指定 sku 的权益。
func (v LicenseVerification) HasProduct(sku string) bool {
	for _, product := range v.Products {
		if product.SKU == sku {
			return true
		}
	}
	return false
}

// VerifyLicense 校验游戏会话 token 并返回玩家 DRM 权益结论。
// sessionToken 为空返回错误（协议要求必填）。
func (c *Client) VerifyLicense(ctx context.Context, sessionToken string) (LicenseVerification, error) {
	var out LicenseVerification
	if sessionToken == "" {
		return out, fmt.Errorf("oyplay: session_token is required")
	}
	err := c.Do(ctx, "POST", "/licenses/verify", map[string]string{"session_token": sessionToken}, &out)
	if err != nil {
		return LicenseVerification{}, err
	}
	return out, nil
}
