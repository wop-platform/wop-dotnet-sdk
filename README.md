# wop-dotnet-sdk

[![NuGet](https://img.shields.io/nuget/v/Wop.Sdk)](https://www.nuget.org/packages/Wop.Sdk/) [![Release](https://img.shields.io/github/v/release/wop-platform/wop-dotnet-sdk)](https://github.com/wop-platform/wop-dotnet-sdk/releases)
[![CI](https://github.com/wop-platform/wop-dotnet-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/wop-platform/wop-dotnet-sdk/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/github/license/wop-platform/wop-dotnet-sdk)](LICENSE)
[![.NET](https://img.shields.io/badge/.NET-net8.0%20%7C%20netstandard2.0-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/) [![Coverage](https://img.shields.io/badge/coverage-100%25-brightgreen)](https://github.com/wop-platform/wop-dotnet-sdk/actions/workflows/ci.yml) [![Gherkin](https://img.shields.io/badge/bdd-18%20scenarios-orange)](tests/Wop.Sdk.Tests/Features/MerchantJourney.feature) ![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-dotnet-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-dotnet-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)



> **WOP · 万联易达开放平台** 官方 .NET SDK —— 协议与黄金向量真源：[wop-specs](https://github.com/wop-platform/wop-specs)

WOP 网关商户侧官方 .NET SDK：封装协议核心（套件解析、canonicalRequest、结构化签名、
content-digest、L2 数字信封、验签解密）与 HttpClient 适配层，商户无需理解线上字节格式即可安全对接网关。

- 目标框架：`net8.0` + `netstandard2.0`（多目标）
- 密码依赖（唯一指定路径，E5）：[BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography)（Portable.BouncyCastle 后继包）
- 算法套件（F1）：`WOP-RSA2048-SHA256` / `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256` / `WOP-SM2-SM3`（国密双套件全支持）
- 协议真源：[crypto-strategy-spec.md](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-strategy-spec.md)（v0.3-reviewed）+ [wop-sdk-spec.md](https://github.com/wop-platform/wop-specs/blob/main/sdk/wop-sdk-spec.md)（v1.0-ratified）
- 向量真源：[crypto-vectors.json](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-vectors.json)（本仓 fixture 为字节级副本，禁手改）

## 快速开始

```bash
dotnet add package Wop.Sdk   # 0.1.0（或源码引用 src/Wop.Sdk）
```

```csharp
using Wop.Sdk;

var client = WopClient.Builder()
    .AppKey("your-app-key")
    .Suite("WOP-RSA2048-SHA256")            // 或 WOP-SM2-SM3
    .MerchantPrivateKey(merchantPrivateKey)  // PEM 或 Base64 单行（D12）
    .PlatformPublicKey(platformPublicKey)
    .Build();

// ① 构造请求草稿（纯计算、零网络 IO；幂等——除 CSPRNG 值外同输入同输出）
RequestDraft draft = client.BuildRequest(
    "POST", "/api/v1/pay",
    Encoding.UTF8.GetBytes("{\"orderNo\":\"20260829001\",\"amount\":100}"),
    SecurityLevel.L0);                       // L0 明文 / L2 全文数字信封

// ② 自带 HTTP 栈：直接消费 draft.Headers / draft.WireBody
//    或使用 SDK 适配层（DelegatingHandler 可插拔）：
var transport = new HttpClientTransport(
    new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) },
    "https://wop-gateway.example.com");
var (result, response) = client.Execute(transport, "POST", "/api/v1/pay", body, SecurityLevel.L0);
if (result.Ok)
{
    var plaintext = Encoding.UTF8.GetString(result.Plaintext!);
}
```

## 指定 API 环境或版本

已获 API 授权的商户可为单次请求选择以下一项。

- 按环境调用时，`x-wop-api-env` 可选 `prod`、`gray`、`draft`。例如 `client.Request("POST", path, body, SecurityLevel.L0).ApiEnv(ApiEnvironment.Draft).Execute()`。
- 按版本调用时，`x-wop-api-ver` 使用 API 业务版本号（1 至 2147483647），请勿填写版本记录 ID。例如 `client.Request("POST", path, body, SecurityLevel.L0).ApiVer(8).Execute()`。

SDK 在签名完成后追加所选请求头，两个头均不参与签名。请在选择路由前设置请求选项。选择后可调用 `Build()` 或 `Execute()`，省略路由选择时沿用默认路由。网关地址和 API 路径保持不变。

## ISV 子商户身份（ISV D-13）

代子商户调用业务 API 时，按请求传 `subMchId`（值 = 子商户 `plf_co_id`）：

```csharp
var draft = client.BuildRequest(
    "POST", "/api/v1/orders", body, SecurityLevel.L0,
    requestId: null, subMchId: "PLF-SUB-001");
// 或一站式调用：
var r = client.Execute(
    "POST", "/api/v1/orders", body, SecurityLevel.L0,
    requestId: null, subMchId: "PLF-SUB-001");
```

SDK 在签名前写入 `x-wop-sub-mch-id`，并自动纳入 `x-wop-sign` 的 signedHeaders。
首尾空白 trim 后发送；仅接受可打印 ASCII（0x20–0x7E）、无内部空白、≤128 字符，
违规抛 `WopException`（`WopErrorCode.Config`）。不传或纯空白 = 应用自身身份，头缺席，
请求头集合与签名与旧版逐字节一致（AC-20）。该头仅在网关子商户灰度放行且应用为
ISV 应用（`app_type=20`）时生效。

## 请求级 serverRoot 覆盖（K3）

单笔请求换网关地址（如指向 UAT 环境核对）时，按请求传 `serverRoot`：

```csharp
var r = client.Execute(
    "POST", "/api/v1/orders", body, SecurityLevel.L0,
    requestId: null, subMchId: null, serverRoot: "https://gw-uat.example.com/gateway");
```

覆盖值过与构造期相同的校验与归一（HTTPS 绝对 URL、host 小写、去尾斜杠、拒绝
query/fragment 与 user-info），非法值调用期即抛 `WopException`（`WopErrorCode.Config`）。覆盖生效时
本笔候选集整组替换为该地址：备用网关与 Failover 全部关闭，失败异常原样上抛（无耗尽
消息）、已签名请求只构建一次。不传或纯空白 = 使用全局 `serverRoot`/`backupServerRoots`，
请求与既有版本逐字节一致。

覆盖地址显式下发给 transport（完整 URL）：自定义传输需实现 `IWopRetargetableTransport`
才会收到该地址（经 `WithBaseUrl`）；仅实现 `IWopTransport` 的传输按 §7.1 降级为单次投递
（走其自身构造地址），不报错。需要感知覆盖地址的自定义传输请实现 retargetable 接口。

## 密钥准备（D12 分发契约）

密钥入参为字符串（PEM 或 Base64 单行），SDK 内部解析；解析失败返回配置类**明确**错误（帮助集成自查）。

| 套件 | 商户私钥 | 平台公钥 |
|------|----------|----------|
| `WOP-RSA2048-SHA256` | PKCS#8 DER（Base64/PEM），2048 位 | X.509 SubjectPublicKeyInfo DER（Base64/PEM） |
| `WOP-RSA3072-SHA256` | PKCS#8 DER（Base64/PEM），3072 位 | X.509 SubjectPublicKeyInfo DER（Base64/PEM） |
| `WOP-RSA4096-SHA256` | PKCS#8 DER，4096 位 | SPKI DER |
| `WOP-SM2-SM3` | d = 32 字节大端标量（Base64，范围 [1, n-1]） | 未压缩点 `04‖X‖Y` 共 65 字节（Base64，on-curve 校验前置） |

注意：
- RSA 密钥位数与套件声明强校验（3072/4096 不匹配即拒绝）。
- SM2 公钥点不在 sm2p256v1 曲线上直接拒绝（I5 曲线守卫）。
- .NET `BitConverter.ToString` 默认大写带连字符——本 SDK 全部十六进制统一**小写**（D10）。

## L0 + L2 示例

```csharp
// L0 明文：签名 + digest 完整性防线（digest 是 L0 唯一完整性防线，D2）
var l0 = client.BuildRequest("GET", "/api/v1/orders?status=PAID", null, SecurityLevel.L0);
// GET / 空 body：x-wop-content-digest 头缺席（不定义"空串的摘要"中间态）

// L2 全文数字信封：CSPRNG CEK + IV（I4：IV 生成点唯一，同一密钥下永不复用）
// → AES-256-GCM / SM4-GCM 全文加密（密文 = ciphertext‖tag 尾拼）
// → DEK 载荷 alg$key$iv 经 RSA-OAEP（显式双 SHA-256 + 空 label）/ SM2(C1C3C2) 包装
// → 线上体 {"encrypted":"<base64url>"}，指令头 x-wop-encrypt: L2;dek=<base64url>
var l2 = client.BuildRequest("POST", "/api/v1/transfer", secretBody, SecurityLevel.L2);

// 验证网关响应（F6 固定顺序：验签 → digest 复核 → DEK 解包 → alg 族比对 → bulk 解密）
VerifyResult r = client.VerifyResponse("POST", "/api/v1/transfer", responseHeaders, responseBody);

// 验证平台回调（canonical URI 取回调 URL 的 path，方法恒 POST）
VerifyResult c = client.VerifyCallback(callbackUrl, headersFromBody, rawBody);
```

错误处理（I7 模糊化纪律）：
- **明确**（可编程自查）：配置类 `CONFIG`、套件解析 `SUITE_PARSE`/`SUITE_UNSUPPORTED`、协议格式 `PROTOCOL`、
  摘要不匹配 `DIGEST_MISMATCH`、dek alg 跨族 `ALG_MISMATCH`
- **模糊**（防 oracle，文案钉死不区分原因细节）：验签失败 `VERIFY_FAILED`（"签名验证失败"）、
  解密失败 `DECRYPT_FAILED`（"解密失败"）——GCM tag 失败 / 密钥不符 / DEK 解包失败对外同句

## 请求 body 传参（DTO / 原文 / 无 body）

`BuildRequest` 与 `Execute` 的每个 body 重载都有 `object? body` 版本。SDK 在本地把入参归一为 wire 字节，
再进入签名、摘要、加密链路：

| 入参 | 处理 | 线上 body |
|------|------|-----------|
| `null`、`byte[0]`、`""` | 无 body | 空（`x-wop-content-digest` 头缺席，D2） |
| `byte[]`、`string` | 原文 | 原字节；字符串按 UTF-8 发送，不加 JSON 引号 |
| DTO、`record`、匿名对象、集合 | `System.Text.Json` 编码 | UTF-8 JSON |

L2 下「无 body」三形态非法：`null`、`byte[0]`、`""`（经 `byte[]?` 或 `object?` 重载传入）在构造请求时即抛
`WopException`（`WopErrorCode.Config`，消息「L2 加密需要非空 body」，附录 O O5）。`new { }` 编码为 `"{}"`
非空，L2 正常加密。

```csharp
var draft = client.BuildRequest("POST", "/api/v1/pay",
    new { orderNo = "20260829001", amount = 100 }, SecurityLevel.L0);

// 等价于手写：client.BuildRequest("POST", "/api/v1/pay",
//     JsonSerializer.SerializeToUtf8Bytes(new { orderNo = "20260829001", amount = 100 }), SecurityLevel.L0)
```

对象编码遵循平台契约（附录 O6）。DTO 的公共字段落线（0.3.0-rc.2 起，与其余语言 SDK 一致），
非公共成员、`static` 成员与 `[JsonIgnore]` 成员照旧排除：

| 字段类型 | 线上表示 |
|----------|----------|
| `decimal` | 原 digits 的 JSON number，保留 scale、不带指数（`1.10`、`0.0000001`） |
| `BigInteger`、`Int128`、`UInt128` | 十进制数字串，不带指数（`170141183460469231731687303715884105727`）；作字典键时输出同一文本 |
| `double`、`float`、`Half` | 标准库最短往返表示，可带指数 |
| `DateTime`、`DateTimeOffset` | `"yyyy-MM-dd HH:mm:ss"`；亚秒非零追加 `.SSS`（毫秒，更细部分截断）。带时区的值换算到 +08:00 墙钟；`DateTimeKind.Unspecified` 按 +08:00 墙钟原样输出。作字典键时同形态 |
| `DateOnly` | `"yyyy-MM-dd"`（net8.0 目标，字典键同形态） |
| `enum` | 整数；需要名称字符串请标 `[JsonStringEnumConverter]` |
| `null`、空对象、空数组 | 原样输出 `null`、`{}`、`[]` |
| 非有限浮点（NaN/±Inf，值与字典键）、循环引用、嵌套深度超过 64、`TimeSpan`、`TimeOnly`、不支持的类型 | 构造请求时抛 `WopException`（`WopErrorCode.Config`） |

摘要覆盖的就是最终线上 body：L0 是编码后的字节，L2 是加密后的信封字节。编码期间抛出的任何异常
（含 DTO getter、自定义转换器抛出的）都在签名与网络 IO 之前封为 `WopException`（`WopErrorCode.Config`，
消息为「body 无法序列化为 JSON：」加原文）；`WopException`、`OperationCanceledException`、
`OutOfMemoryException`、`StackOverflowException` 不包装，原样上抛。
属性命名、字段顺序、Unicode 转义与 `[JsonPropertyName]` 沿用 `System.Text.Json` 默认选项
（PascalCase 原样保留，不自动转小驼峰），需要小驼峰请在 DTO 上标 `[JsonPropertyName]`。

调用方负责的边界：

| 边界 | 行为 |
|------|------|
| `DateTimeKind.Local` | 按主机时区换算到 +08:00，同一值在不同时区的主机上输出不同 |
| 时间精度 | 亚毫秒位截断，原 `Kind` 与偏移不上线 |
| 字典键 | 一律转字符串；两个键转成同一文本时输出重名 JSON 键，调用方负责避免 |
| 框架类型 | `StringBuilder`、`Task`、`Exception`、`UriBuilder`、`Lazy<T>` 等按公共成员拆成对象，原值不上线；请求体只放 DTO 与基础类型 |
| 二进制 | 嵌套的 `byte[]`、`Memory<byte>`、`ReadOnlyMemory<byte>` 输出 base64 字符串；原字节透传只限顶层 `byte[]` |
| netstandard2.0 资产的 `Int128` / `UInt128` 键 | 该资产不注册转换器，作字典键时键名是数字后跟多余字节；不要用它们作键 |

除上表契约类型外，其他类型的 JSON 字节不承诺与其他语言 SDK 一致。
`null` 字面量仍绑定 `byte[]?` 重载，既有调用方行为不变。

已知边界：内置 `HttpClientTransport` 对任何非空 body 一律标 `Content-Type: application/json`（既有
`byte[]` 链路同此行为），因此 `string` 原文请求也会带 JSON 媒体类型；需要其他媒体类型时请自备
`IWopTransport` 实现，或直接传已编码的 `byte[]`。

## 破坏性变更与预留字段

- **破坏性变更**：一站式调用（`Execute`/`ExecuteAsync`）收到网关**非 2xx** 响应时现抛
  `WopGatewayResponseException`（携带状态码与响应体），原行为为返回 `VerifyResult.Fail`；
  非 2xx 不进验签（§7.5），catch 该异常后按状态码/响应体自行处置。
- **网关地址拒绝 user-info**：构造期（`serverRoot`、`backupServerRoots`）与请求级 `serverRoot` 覆盖含非空
  user-info 时现抛 `WopException`（`WopErrorCode.Config`），原行为为接受并静默剥离凭据。
- **网关地址拒绝文案**：含 user-info 的拒绝只报 host（如 `serverRoot 不得含 user-info: gw.example.com`，
  不含端口与路径；解析不出 host 时不带 host），原行为为回显完整地址；其余拒绝（非 HTTPS、含 query/fragment、
  非法 URL）回显的地址一律剥离 user-info。解析不出 host 时：原串含 `@` 只报类别、不回显地址，
  原串不含 `@` 照旧回显原地址。
- **备用网关已生效**：候选集 = `[serverRoot] ++ backupServerRoots`（去重保序，host 小写归一、path 区分大小写），尝试上限 `1 + min(maxRetryCount, 候选数 - 1)`；
  仅连接阶段失败切下一台（`SocketException` 的 ConnectionRefused/HostNotFound/TryAgain），
  读超时、`HostUnreachable`/`NetworkUnreachable` 与任何 HTTP 状态码不重试；
- **连接超时不切**：`TaskCanceledException` 对连接与读两阶段同类型，无法区分，按 K4 fail-safe 处理；
- **非 Wop 异常不切**：自定义 `IWopRetargetableTransport` 抛出的裸异常（如 `HttpRequestException`）不进入 Failover 判定，原样上抛、不切备用（§7.3「其他 SDK 异常不可重试」）；
- 未配 `backupServerRoots` 时不发生 Failover，底层异常原样上抛。

## 向量自测（conformance）

测试消费与网关 CI 同一份黄金向量副本（`tests/Wop.Sdk.Tests/fixtures/crypto-vectors.json`，禁止手改）：

```bash
export PATH="$HOME/.dotnet:$PATH"
dotnet test /p:CollectCoverage=true /p:Threshold=98 '/p:ThresholdType="line,branch"'
```

覆盖面：
- 正向量**字节级**一致：digest、AES-256-GCM / SM4-GCM（固定 key/iv）、RSA3072/4096 签名、
  SM2 签名与加密（fixed-k 产出逐字节对齐向量）、OAEP 解包、SM2 解密
- 负向量全部拒绝：tamper、63/65B 签名、带 `=` 的 base64url、跨族 digest/dek、C1C2C3 顺序密文、
  MGF1-SHA1 陷阱（OAEP 双 SHA-256 钉子）、DER 签名、off-curve 公钥点
- 覆盖率门禁：行 + 分支 ≥ 98%

---

## 🧩 WOP 生态导航 | Ecosystem

| 类别 | 组件 |
|------|------|
| 协议与向量真源 | [wop-specs](https://github.com/wop-platform/wop-specs) —— crypto-strategy-spec · wop-sdk-spec · 黄金测试向量 |
| 官方 SDK（六语言） | [Java](https://github.com/wop-platform/wop-java-sdk) · [Go](https://github.com/wop-platform/wop-go-sdk) · [Python](https://github.com/wop-platform/wop-python-sdk) · [PHP](https://github.com/wop-platform/wop-php-sdk) · [.NET](https://github.com/wop-platform/wop-dotnet-sdk) · [TypeScript](https://github.com/wop-platform/wop-typescript-sdk) |
| 浏览器工作台 | [wop-web-tools](https://github.com/wop-platform/wop-web-tools) —— 密钥生成 · 报文联调 · 国密 · 六语言代码片段 |
| Agent 技能包 | [wop-skills](https://github.com/wop-platform/wop-skills) —— 零代码调用 · 联调对拍 · 62 错误码排错 |
| 平台服务（企业内部） | 统一接入网关 · 核心逻辑服务 · 回调服务 · 开发者门户 · 文档中心 |

## License

MIT（见仓库根 [LICENSE](LICENSE)）。
