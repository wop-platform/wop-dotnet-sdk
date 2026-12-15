# ADR: 请求体编码保真（十进制 / 时间契约 / 无法编码值）

- 状态: Accepted
- 基线: `5a97ef4`
- 范围: `src/Wop.Sdk/RequestBody.cs`、`tests/Wop.Sdk.Tests/EncodingFidelityTests.cs`、
  `tests/Wop.Sdk.Tests/EncodingBoundaryTests.cs`、`tests/Wop.Sdk.NetStandard2.Tests/`

## 背景与裁决

0.3.0-rc.1 的 DTO body 直接走 `JsonSerializer.SerializeToUtf8Bytes(body)` 默认选项：
`DateTime` / `DateTimeOffset` 落线为 ISO-8601，形态随 `DateTimeKind` 与机器时区漂移；
`TimeSpan` / `TimeOnly` 被静默写成无契约形态。**裁决**：请求体编码改用 SDK 私有的
静态只读 `JsonSerializerOptions`（`RequestBody.EncodeOptions`），注册内部写入侧转换器，
让「请求体对象 → JSON 字节」这一条路径按平台契约（附录 O6）落线；除 `IncludeFields`
与下列转换器外，其余序列化行为与默认选项一致。

### 日期时间形态（O6.4）

`DateTime` 与 `DateTimeOffset` 输出 `yyyy-MM-dd HH:mm:ss`；亚秒非零时追加 `.SSS`
（取毫秒，更细的 tick 截断）。带时区的值（`DateTime` Kind=Utc/Local、任意 `DateTimeOffset`）
换算到 +08:00 墙钟；`DateTime` Kind=Unspecified 原样输出其字段。`DateOnly` 输出 `yyyy-MM-dd`
（`NET6_0_OR_GREATER` 编译）。字典键经 `WriteAsPropertyName` 走同一形态，不因注册了
自定义转换器而退化为 `Config` 错误。换算越界（如 `DateTime.MaxValue` Utc）抛出异常，
归入 `Config`。`Kind=Local` 按主机时区换算，同一值在不同时区的主机上输出不同。

### 数值（O6.1 / O6.2）

`decimal` 直接使用 `System.Text.Json` 默认写入器：保留 scale（`1.10` 不归一为 `1.1`）、
不带指数。`double` / `float` / `Half` 保持标准库最短往返表示，可带指数，SDK 不改写。
`BigInteger`、`Int128`、`UInt128` 是数值类型：共用 `DecimalDigitsConverter<T>` 输出十进制数字串，
不带引号、不带指数，作字典键时输出同一文本。默认反射编码会把 `BigInteger` 拆成 `IsZero`、`Sign`
等属性对象，数值丢失；`System.Text.Json` 把 `Int128` / `UInt128` 的字典键写成数字后跟多余字节。
`Int128` 与 `UInt128` 在 `NET7_0_OR_GREATER` 编译，netstandard2.0 资产不注册这两个转换器。

### 公开字段

`IncludeFields = true`。`class`、`struct`、`record` 的公共字段与 `ValueTuple` 的 `Item1` 等字段落线，
与其余五个语言 SDK 的公开字段序列化一致。相对 0.3.0-rc.1 的行为变化：此前只有公共字段的类型输出 `{}`。
非公共成员、`static` 成员、`[JsonIgnore]` 成员照旧排除。

### 字典键

键一律转成字符串，枚举键输出名称。`float` 与 `Half` 的 NaN / ±Inf 作键（类型化字典与
`Dictionary<object, object>`）由注册的转换器拒绝：`System.Text.Json` 默认把它们写成
`"NaN"`、`"Infinity"` 字符串键，与值位置的拒绝不一致。两个键转成同一文本时输出重名 JSON 键，
调用方负责避免。

### 无法编码的值（O6.3 / O6.5）

编码期间抛出的任何异常都封为 `WopException(WopErrorCode.Config)`，消息为「body 无法序列化为 JSON：」
加原文，发生在签名与网络 IO 之前。异常来源包括 `System.Text.Json`（非有限 `double`、委托、`Type`、
`IntPtr`、引用环、嵌套深度超过 64）、DTO getter 与自定义转换器、资源对象（`Stream`、`Encoding`、
`ReadOnlySpan` 属性、非零下界数组）。`WopException`、`OperationCanceledException`、
`OutOfMemoryException`、`StackOverflowException` 不包装，原样上抛。
`TimeSpan` 与 `TimeOnly` 没有平台契约形态：`TimeSpan` 在两个目标框架上都注册 `RejectConverter<T>`；
`TimeOnly` 在 `NET6_0_OR_GREATER` 用同一转换器，在 netstandard2.0（编译不出该类型）由
`RejectTimeOnlyByName` 按运行时类型识别后复用它，两个资产行为一致。`null`、空对象、空数组是
合法忠实表示，保持默认输出。转换器只服务写路径，`Read` 不可达并抛 `NotSupportedException`。

### 边界清单

| 类别 | 类型 |
|------|------|
| 抛 `Config` | NaN / ±Inf 的 `double`、`float`、`Half`（值与字典键）；`TimeSpan`、`TimeOnly`（值、属性、字典键）；委托、`Type`、反射对象、`IntPtr`、多维数组；引用环、嵌套深度超过 64；换算 +08:00 越界的时间；编码期间抛出异常的任何成员 |
| 原样输出 | `decimal`、`BigInteger`、`Int128`、`UInt128`、整数、有限的 `double` / `float` / `Half`、`bool`、`string`、`char`、`Guid`、`Uri`、`Version`、`DateOnly`、`DateTime`、`DateTimeOffset`、`JsonDocument` / `JsonElement` / `JsonObject`；DTO 与匿名对象的公共成员、`ValueTuple`、`KeyValuePair`、`System.Tuple`、`Nullable<T>`；数组、列表、集合、字典 |
| 调用方负责 | `DateTimeKind.Local` 依赖主机时区；亚毫秒位截断；枚举输出整数；字典键重名；netstandard2.0 资产的 `Int128` / `UInt128` 字典键带多余字节；声明为基类或接口的属性丢弃运行时类型的额外成员；`StringBuilder`、`Task`、`Exception`、`UriBuilder`、`Lazy<T>` 等框架类型拆成公共成员对象；嵌套 `byte[]` 输出 base64 |

### 保持默认选项其余行为

除上述注册的转换器与 `IncludeFields` 外不设置命名策略等选项，PascalCase、成员顺序、Unicode 转义与
`[JsonPropertyName]` 不受影响。`JsonSerializerOptions.Default` 在 net8.0 / net9.0 上为只读，
消费者无法全局改写，私有 options 与默认选项对其余类型行为等价。私有 options 固定使用默认反射
`TypeInfoResolver`；NativeAOT 或禁反射场景需自行序列化后传 `byte[]`。

### 测试宿主

`tests/Wop.Sdk.NetStandard2.Tests` 经 `SetTargetFramework` 绑定主库的 netstandard2.0 资产，
运行在 net8.0 / net9.0 主机上，验证只在该资产编译的分支。它不进 `Wop.Sdk.sln`（Stryker 按解决方案
自动发现测试项目），由 `.github/actions/verify/action.yml` 显式运行，不参与覆盖率门禁。
