using System;
using System.Collections.Generic;
using Wop.Sdk;
using Xunit;
/// <summary>请求级 serverRoot 覆盖：候选集整组替换、本笔关闭 Failover（config-spec §7.3/K3）。</summary>
public class ServerRootOverrideTests
{
    const string Primary = "https://primary.example.com/gateway";
    const string Backup1 = "https://backup1.example.com/gateway";
    const string Override = "https://override.example.com/gateway";

    static WopClient Client(IWopTransport transport, string[] backups)
    {
        return WopClientTests.RsaBuilder()
            .GatewayBaseUrl(Primary)
            .BackupServerRoots(backups)
            .MaxRetryCount(3)
            .Build(transport);
    }

    static byte[] Body() => System.Text.Encoding.UTF8.GetBytes("{\"a\":1}");

    [Fact]
    public void 覆盖生效_transport只收到覆盖地址一次()
    {
        var transport = new ScriptedTransport("ok");

        Client(transport, new[] { Backup1 })
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: Override);

        // 配置了备用网关但被覆盖整组替换：只投递覆盖地址一次
        Assert.Equal(new[] { Override + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 覆盖失败_原样上抛_不切备无K22()
    {
        var transport = new ScriptedTransport(ConnectRefused());

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1 })
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: Primary));

        Assert.Same(transport.Script[0], ex);
        Assert.DoesNotContain("网关地址不可用", ex.Message);
        Assert.Single(transport.Urls);
    }

    [Theory]
    [InlineData("http://override.example.com/gateway")]
    [InlineData("https://override.example.com/gateway?x=1")]
    [InlineData("https://override.example.com/gateway#frag")]
    [InlineData("https://user:pass@override.example.com/gateway")]
    [InlineData("https://:@override.example.com/gateway")]
    [InlineData("not-a-url")]
    public void 非法覆盖_调用期即拒绝且不发送(string serverRoot)
    {
        var transport = new ScriptedTransport("ok");

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1 })
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: serverRoot));

        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        Assert.Contains("serverRoot", ex.Message);
        Assert.Empty(transport.Urls);
    }

    [Fact]
    public void 覆盖含userInfo_调用期拒绝且不发送()
    {
        var transport = new ScriptedTransport("ok");
        var url = "https://user:pass@override.example.com:8443/gateway";

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1 })
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: " " + url + " "));

        Assert.Equal("serverRoot 不得含 user-info: override.example.com", ex.Message);
        Assert.DoesNotContain("user:pass", ex.Message);
        Assert.DoesNotContain("pass", ex.Message);
        Assert.Empty(transport.Urls);
    }

    [Fact]
    public void 覆盖含userInfo仅密码分隔符_拒绝且只报host()
    {
        var transport = new ScriptedTransport("ok");

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1 })
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null,
                    serverRoot: "https://:@override.example.com/gateway"));

        Assert.Equal("serverRoot 不得含 user-info: override.example.com", ex.Message);
        Assert.Empty(transport.Urls);
    }

    [Fact]
    public void 覆盖地址过构造期同款归一()
    {
        var transport = new ScriptedTransport("ok");

        // 尾斜杠与 host 大写在归一中处理，投递地址与构造期配置同口径
        Client(transport, Array.Empty<string>())
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null,
                serverRoot: "https://OVERRIDE.example.com/gateway/");

        Assert.Equal(new[] { "https://override.example.com/gateway/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 仅实现IWopTransport的传输_覆盖降级为单次投递不报错()
    {
        var transport = new PlainTransport();

        Client(transport, new[] { Backup1 })
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: Override);

        Assert.Equal(1, transport.Calls);
    }

    [Fact]
    public void 显式传入的传输同样收到覆盖地址()
    {
        var transport = new ScriptedTransport("ok");
        var client = Client(new ScriptedTransport("ok"), Array.Empty<string>());

        client.Execute(transport, "POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: Override);

        Assert.Equal(new[] { Override + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 空白覆盖_等同未覆盖_备用仍参与切换()
    {
        var transport = new ScriptedTransport(ConnectRefused(), "ok");

        Client(transport, new[] { Backup1 })
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: "  ");

        Assert.Equal(new[] { Primary + "/v1/order", Backup1 + "/v1/order" }, transport.Urls);
    }

    static WopException ConnectRefused()
    {
        var socket = new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.ConnectionRefused);
        var http = new System.Net.Http.HttpRequestException("connection refused", socket);
        return new WopException(WopErrorCode.Config, "HTTP 发送失败：" + http.Message, http);
    }
}
