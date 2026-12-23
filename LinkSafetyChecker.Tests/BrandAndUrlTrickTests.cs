using LinkSafetyChecker.Services;
using Xunit;

namespace LinkSafetyChecker.Tests;

public class BrandAndUrlTrickTests
{
    private readonly UrlHeuristicChecker _checker = new();

    [Theory]
    [InlineData("https://paypal-login.com/")]
    [InlineData("https://securepaypal.net/")]
    [InlineData("https://paypal.top/")]
    [InlineData("https://apple-id-verify.com/")]
    [InlineData("https://amazonlogin.com/")]
    [InlineData("https://apple.evil.com/")]
    [InlineData("https://evil.com/paypal/login")]
    public void Analyze_FlagsBrandImitation(string url)
    {
        Assert.True(_checker.Analyze(new Uri(url)).HasBrandKeywordsInSubdomain);
    }

    [Theory]
    [InlineData("https://www.google.co.za/")]
    [InlineData("https://www.amazon.co.uk/")]
    [InlineData("https://fonts.googleapis.com/css")]
    [InlineData("https://login.microsoftonline.com/")]
    [InlineData("https://blog.google/")]
    [InlineData("https://www.pineapple.com/")]
    [InlineData("https://purchase.example.com/")]
    [InlineData("https://en.wikipedia.org/wiki/PayPal")]
    [InlineData("https://github.com/google/guava")]
    public void Analyze_DoesNotFlagRealOrUnrelatedSites(string url)
    {
        Assert.False(_checker.Analyze(new Uri(url)).HasBrandKeywordsInSubdomain);
    }

    [Fact]
    public void Analyze_FlagsFakeWebsiteBeforeAtSign()
    {
        var result = _checker.Analyze(new Uri("https://paypal.com@evil.com"));

        Assert.True(result.HasEmbeddedCredentials);
        Assert.True(result.HasDeceptiveUserInfo);
    }

    [Fact]
    public void Analyze_PlainUserNameIsNotTreatedAsAFakeWebsite()
    {
        var result = _checker.Analyze(new Uri("https://admin:pw@example.com"));

        Assert.True(result.HasEmbeddedCredentials);
        Assert.False(result.HasDeceptiveUserInfo);
    }

    [Fact]
    public void Analyze_DetectsHomoglyphTypedAsUnicode()
    {
        Assert.True(_checker.Analyze(new Uri("https://p\u0430ypal.com")).IsPunycodeOrHomoglyph); // Cyrillic a
    }
}
