package oyplay

import "fmt"

// APIError 表示平台响应已通过验签、但业务失败（HTTP 非 2xx 或信封 code != 1）。
type APIError struct {
	// HTTPStatus 平台返回的 HTTP 状态码。
	HTTPStatus int
	// Code 信封中的 code（失败时为 0）。
	Code int
	// Message 平台返回的错误说明。
	Message string
	// ErrorCode 平台返回的机器可读错误码（可能为空）。
	ErrorCode string
}

func (e *APIError) Error() string {
	if e.ErrorCode != "" {
		return fmt.Sprintf("oyplay: api error: http %d: code %d: %s (error_code=%s)", e.HTTPStatus, e.Code, e.Message, e.ErrorCode)
	}
	return fmt.Sprintf("oyplay: api error: http %d: code %d: %s", e.HTTPStatus, e.Code, e.Message)
}

// VerificationError 表示响应验签失败：响应缺少签名头（通常是请求未通过平台验签，
// 协议规定此时平台返回的错误不带签名）、响应体哈希不一致或签名不正确。
// 此类响应必须按失败处理，不可采信其内容。
type VerificationError struct {
	// HTTPStatus 平台返回的 HTTP 状态码。
	HTTPStatus int
	// Message 平台响应体中的 message 字段（仅用于诊断，可能为空）。
	Message string
	// Reason 验签失败的具体原因。
	Reason string
}

func (e *VerificationError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("oyplay: response verification failed (http %d): %s: %s", e.HTTPStatus, e.Reason, e.Message)
	}
	return fmt.Sprintf("oyplay: response verification failed (http %d): %s", e.HTTPStatus, e.Reason)
}
