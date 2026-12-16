# ADR: 请求 body 接受 DTO，经 object? 重载在 SDK 本地归一

- 状态: Accepted
- 基线: `8963081`
- 范围: `src/Wop.Sdk/RequestBody.cs`（新增）、`src/Wop.Sdk/WopClient.cs` 的 9 个
  `object?` 重载、`tests/Wop.Sdk.Tests/DtoBodyTests.cs`、两份 `PublicAPI.Unshipped.txt`
- 修订: 0.3.0-rc.2 起编码细节由 `0002-encoding-fidelity.md` 取代——「窄异常过滤边界」改为编码期间的
  异常一律封为 `Config`，「直接用 SerializeToUtf8Bytes」的默认选项改为 SDK 私有选项（含 `IncludeFields`）。
  下文保留 0.3.0-rc.1 的裁决原貌。

## 背景与裁决

商户此前必须自己把 DTO 序列化成 `byte[]` 再传给 `BuildRequest` / `Execute`，手写序列化
与 digest 口径容易错位。**裁决**：`BuildRequest` ×3、内置 transport `Execute` ×3、
显式 `IWopTransport` `Execute` ×3 各新增一个 `object? body` 兄弟重载；body 按三类归一——
`null` / 空 `byte[]` / 空 `string` 为无 body（D2，digest 头缺席），`byte[]` 与 `string`
按原文上线（`string` 走 UTF-8，不加 JSON 引号），其余对象经
`JsonSerializer.SerializeToUtf8Bytes` 编码为 UTF-8 JSON。归一结果即线上报文字节，
digest 与 L2 加密均覆盖该字节序列。

### 新增重载而非改既有签名

既有 `byte[]? body` 重载保留原签名与实现，`null` 字面量与 `byte[]` 实参仍绑定
`byte[]?` 重载（`null字面量_编译期绑定byte数组重载` 用表达式树钉住），既有调用方线上
字节零变化。把旧参数类型改成 `object?` 会改变公开签名（破坏 PublicAPI 快照与二进制兼容）
并使 `null` 字面量不再绑定 `byte[]?`。

### 独立 internal 类而非内联

9 个重载共用同一份归一逻辑，收敛在 `internal static class RequestBody` 的 `Encode`，
避免三族重载各自漂移。空判定收口为一处 guard：`null`、长度为零的 `byte[]` 与 `string`
一律归 `null`。

### 窄异常过滤边界

`catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException)`
只收编这三类（按类型，不区分来源）：循环引用 → `JsonException`、不可序列化类型（如
`typeof(int)`、委托）→ `NotSupportedException`、`double.NaN` / `Infinity` →
`ArgumentException`。命中即抛 `WopException(WopErrorCode.Config)`，消息
`body 无法序列化为 JSON：<底层消息>`，发生在签名与任何网络 IO 之前。商户 DTO getter
抛出的 `ArgumentException` 因同属该类型也被封装；其余类型（如 `InvalidOperationException`）
原样上抛，保留原类型与栈。该边界与 Python/Java SDK 的窄捕获口径一致。

### 直接用 SerializeToUtf8Bytes

`JsonSerializer.SerializeToUtf8Bytes` 一步产出 wire 字节，不经 UTF-16 中间串与
`Encoding.UTF8.GetBytes` 转码；属性命名、字段顺序、浮点格式与 Unicode 转义取
`System.Text.Json` 默认选项（PascalCase 原样保留，需要改名用 `[JsonPropertyName]`）。

### 空 body 与 L2

无 body 归 `null` 后 `x-wop-content-digest` 头缺席（D2）。L2 加密要求非空 body：
`null`、`byte[0]`、`""`（含经 `object?` 重载）在构造请求时抛
`WopException(WopErrorCode.Config, "L2 加密需要非空 body")`（附录 O O5）；
`new { }` 编码为 `"{}"`（2 字节）非空，L2 正常加密。

### 双 TFM 同走 System.Text.Json

`net8.0` 框架内置 `System.Text.Json`；`netstandard2.0` 复用 `Wop.Sdk.csproj` 既有的
`System.Text.Json 8.0.6` 条件引用（配置层已引入），不新增依赖。

### 跨语言口径

不做跨语言 JSON 字节相等承诺；契约见 `wop-specs` 附录 O。

**不做**：

- 不改既有 `byte[]?` 重载的签名与线上字节；`null` 字面量绑定不变。
- 不改 `VerifyResponse` / `VerifyCallback`，响应侧不做 DTO 解码。
- 不暴露 `JsonSerializerOptions` 或命名策略配置。
- 不新增跨语言 JSON 黄金向量。

## 证据

`DtoBodyTests`（13 例）：DTO/record/集合的 `WireBody` 等于
`JsonSerializer.SerializeToUtf8Bytes` 输出；`x-wop-content-digest` 等于测试内独立计算的
SHA-256；`string` 原文不加 JSON 引号；装箱 `byte[]` 与直接传 `byte[]` 逐字节一致；
无 body 三形态无 digest 头；`null` 字面量编译期绑定 `byte[]` 重载；不可序列化值与
NaN/Infinity 抛 `WopException(Config)` 且不触网；getter 抛 `InvalidOperationException`
原样上抛；L2 解密明文等于 JSON 字节；L2 无 body 拒绝、L2 空对象明文为 `{}`；
9 个重载的 requestId/subMchId 透传。

门禁：`~/.dotnet/dotnet build src/Wop.Sdk/Wop.Sdk.csproj -warnaserror`（0 警告 0 错误）、
`~/.dotnet/dotnet test`（net8.0 与 net9.0 各 526 通过）。
