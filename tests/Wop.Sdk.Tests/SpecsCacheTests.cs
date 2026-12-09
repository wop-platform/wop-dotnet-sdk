using System;
using System.IO;
using System.Security.Cryptography;
using Wop.Sdk.Tests;
using Xunit;

public class SpecsCacheTests
{
    static string Sha(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    [Fact]
    public void CacheHit_ReturnsTrue_WhenDigestMatches()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wop-cache-{Guid.NewGuid():N}.json");
        var data = "{\"ok\":true}"u8.ToArray();
        File.WriteAllBytes(path, data);
        try
        {
            Assert.True(SpecsPinnedFetch.CacheHit(path, Sha(data)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void CacheHit_ReturnsFalse_WhenDigestDiffers()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wop-cache-{Guid.NewGuid():N}.json");
        File.WriteAllBytes(path, "{\"ok\":true}"u8.ToArray());
        try
        {
            Assert.False(SpecsPinnedFetch.CacheHit(path, new string('0', 64)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void CacheHit_ReturnsFalse_WhenFileMissing()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wop-cache-{Guid.NewGuid():N}.json");
        Assert.False(SpecsPinnedFetch.CacheHit(path, new string('0', 64)));
    }
}
