# ADR: 请求体编码保真（十进制 / 时间契约 / 无法编码值）

- 状态: Accepted
- 基线: `5a97ef4`
- 范围: `src/Wop.Sdk/RequestBody.cs`、`tests/Wop.Sdk.Tests/EncodingFidelityTests.cs`

## 背景与裁决

0.3.0-rc.1 的 DTO body 直接走 `JsonSerializer.SerializeToUtf8Bytes(body)` 默认选项：
`DateTime` / `DateTimeOffset` 落线为 ISO-8601，形态随 `DateTimeKind` 与机器时区漂移；
`TimeSpan` / `TimeOnly` 被静默写成无契约形态。**裁决**：请求体编码改用 SDK 私有的
静态只读 `JsonSerializerOptions`（`RequestBody.EncodeOptions`），注册内部写入侧转换器，
让「请求体对象 → JSON 字节」这一条路径按平台契约（附录 O6）落线；其余序列化行为与默认选项一致。

### 日期时间形态（O6.4）

`DateTime` 与 `DateTimeOffset` 输出 `yyyy-MM-dd HH:mm:ss`；亚秒非零时追加 `.SSS`
（取毫秒，更细的 tick 截断）。带时区的值（`DateTime` Kind=Utc/Local、任意 `DateTimeOffset`）
换算到 +08:00 墙钟；`DateTime` Kind=Unspecified 原样输出其字段。`DateOnly` 输出 `yyyy-MM-dd`
（`NET6_0_OR_GREATER` 编译）。字典键经 `WriteAsPropertyName` 走同一形态，不因注册了
自定义转换器而退化为 `Config` 错误。换算越界（如 `DateTime.MaxValue` Utc）由 `ToOffset` 抛
`ArgumentOutOfRangeException`，按 `ArgumentException` 归入 `Config`。

### 数值（O6.1 / O6.2）

`decimal` 直接使用 `System.Text.Json` 默认写入器：保留 scale（`1.10` 不归一为 `1.1`）、
不带指数。`double` / `float` 保持标准库最短往返表示，可带指数，SDK 不改写。

### 无法编码的值（O6.3 / O6.5）

非有限浮点（NaN/±Inf）抛 `ArgumentException`；循环引用抛 `JsonException`；委托、`Type`、
`IntPtr` 等抛 `NotSupportedException`；这三类经既有窄捕获统一封为
`WopException(WopErrorCode.Config)`，发生在签名与网络 IO 之前。`TimeSpan` 与 `TimeOnly`
没有平台契约形态，默认选项会把它们静默写成字符串，因此注册 `RejectConverter<T>` 主动抛
`NotSupportedException` 归入 `Config`。`null`、空对象、空数组是合法忠实表示，保持默认输出。
转换器只服务写路径，`Read` 不可达并抛 `NotSupportedException`。

### 保持默认选项其余行为

除上述注册的转换器外不设置命名策略等选项，PascalCase、字段顺序、Unicode 转义与
`[JsonPropertyName]` 不受影响。`JsonSerializerOptions.Default` 在 net8.0 / net9.0 上为只读，
消费者无法全局改写，私有 options 与默认选项对其余类型行为等价。私有 options 固定使用默认反射
`TypeInfoResolver`；NativeAOT 或禁反射场景需自行序列化后传 `byte[]`。
