# OY-Play 服务端 SDK（Go）

面向开发者自有服务器的 OY-Play 开放网关客户端，实现 [OY-Play 游戏接入协议](../../PROTOCOL.md)「五、开发者服务器接口」：

- 请求签名：canonical 串（大写方法、转义路径、时间戳、nonce、小写 hex 的 body SHA-256）+ RSA PKCS#1 v1.5 / SHA-256，Base64 标准编码，写入 `X-OY-Game-ID` / `X-OY-Timestamp` / `X-OY-Nonce` / `X-OY-Signature` 头；
- 响应验签：固定 `RESPONSE\n/api/open/v1/response\n...` 待验签串，校验 `X-OY-Response-Body-SHA256` 与实际 body 一致；未带签名头的错误响应一律按失败处理；
- 信封解析：HTTP 2xx 且 `code==1` 才算成功。

仅依赖 Go 标准库。

## 安装

独立 Go module（module 路径 `github.com/AiRainNet/play-server-go-sdk`，包名 `oyplay`），按你的项目习惯引入即可，例如：

```bash
go get github.com/AiRainNet/play-server-go-sdk
```

也可以直接把本目录作为本地依赖：

```bash
go mod edit -replace github.com/AiRainNet/play-server-go-sdk=<本目录路径>
go get github.com/AiRainNet/play-server-go-sdk
```

## 密钥准备

按协议「5.1」：

1. 开发者自行生成 RSA 密钥对（**至少 2048 位**），在开发者中心上传应用公钥（PEM，PKIX `PUBLIC KEY` 格式）；
2. 在开发者中心获取**平台公钥**（同样为 PKIX PEM）；
3. 应用私钥（支持 PKCS#8 `PRIVATE KEY` 与 PKCS#1 `RSA PRIVATE KEY` 两种 PEM）**只保存在开发者服务器上**，绝不能进入客户端代码。

生成示例（OpenSSL）：

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out app_private.pem      # PKCS#8 应用私钥
openssl pkey -in app_private.pem -pubout -out app_public.pem                          # PKIX 应用公钥（上传平台）
```

## 示例代码

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	oyplay "github.com/AiRainNet/play-server-go-sdk"
)

func main() {
	// 基址为开放网关根（形如 https://<平台 API 域名>/api/open/v1，不带末尾斜杠），由调用方传入。
	client, err := oyplay.NewClient(
		"https://api.example.com/api/open/v1",
		42,                       // 游戏 ID（开发者中心）
		appPrivateKeyPEM,         // 应用私钥（PKCS#8 或 PKCS#1）
		platformPublicKeyPEM,     // 平台公钥（PKIX）
		oyplay.WithHTTPClient(&http.Client{Timeout: 10 * time.Second}), // 可选
	)
	if err != nil {
		log.Fatal(err) // 密钥不合法、参数错误等会在构造期直接报错
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result, err := client.CheckCDKeyActivation(ctx, "OY2A-BVFG-KKQP")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("属于本游戏: %v, 已激活: %v, 类型: %s\n", result.BelongsToGame, result.Activated, result.CDKeyType)
	if result.RedeemedAt != nil {
		fmt.Println("激活时间:", *result.RedeemedAt)
	}
}
```

`Do` 是所有业务方法共用的底层入口，后续新接口可直接复用：

```go
var out SomeResult
err := client.Do(ctx, "POST", "/some/new/path", map[string]string{"k": "v"}, &out)
```

- `path` 为相对开放网关的路径（以 `/` 开头，如 `/cdkeys/activation-check`），实际请求 URL 为 `baseURL+path`，待签名路径自动补全为 `/api/open/v1` 前缀；
- `body` 传 `[]byte` / `string` 时原样发送（签名与发送字节完全一致），其他类型 JSON 序列化一次后发送；`nil` 表示无请求体。

## 错误处理

| 错误类型 | 含义 | 建议处理 |
|---|---|---|
| `*oyplay.APIError` | 响应已通过验签，但业务失败（HTTP 非 2xx 或 `code != 1`），携带 `HTTPStatus` / `Code` / `Message` / `ErrorCode` | 按 `Message` / `ErrorCode` 提示或记录 |
| `*oyplay.VerificationError` | 响应缺少签名头（通常是请求未通过平台验签：缺头、时间窗外、nonce 重放、签名错误）、响应体哈希不一致或签名不正确 | 必须按失败处理，不可采信响应内容；检查本机时钟与密钥配置 |

两类错误都可用 `errors.As` 判别：

```go
var apiErr *oyplay.APIError
var vErr *oyplay.VerificationError
switch {
case errors.As(err, &apiErr):
	log.Printf("业务失败: http=%d error_code=%s message=%s", apiErr.HTTPStatus, apiErr.ErrorCode, apiErr.Message)
case errors.As(err, &vErr):
	log.Printf("验签失败: http=%d reason=%s", vErr.HTTPStatus, vErr.Reason)
}
```

## 其他说明

- 请求时间戳与平台相差超过 5 分钟会被平台拒绝；SDK 也会校验平台响应签名时间戳（同样 5 分钟窗口），请保证服务器时钟同步（如 NTP）。
- nonce 由 SDK 自动生成（32 个十六进制字符），满足协议 8～128 字符与 5 分钟内不重复的要求。
- 可用 `oyplay.WithClock(func() time.Time)` 注入时钟，便于测试。
- 许可证校验、玩家权益查询与 webhook 回调等能力为后续版本提供，本 SDK 暂不包含。
- 协议细节以 [PROTOCOL.md](../../PROTOCOL.md) 为唯一规范。
