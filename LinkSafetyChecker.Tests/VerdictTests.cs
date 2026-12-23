using LinkSafetyChecker.Interfaces;
using LinkSafetyChecker.Models;
using LinkSafetyChecker.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LinkSafetyChecker.Tests;

/// <summary>Runs the real checks and scoring on a canned page, so each case asserts what the user would see.</summary>
public class VerdictTests
{
    private const string Page = "<html><body>hi</body></html>";
    private const string PasswordPage = "<form><input type='password' name='pass'></form>";

    private static async Task<AnalysisResult> Check(string url, string html = Page, Action<HttpFetchResult>? change = null)
    {
        var fetch = new HttpFetchResult
        {
            Success = true, StatusCode = 200, ContentType = "text/html", HtmlContent = html, FinalUrl = url, RedirectChain = [url]
        };
        change?.Invoke(fetch);

        var service = new UrlAnalyzerService(
            new CannedHttpClient(fetch),
            new DomInspectionChecker(NullLogger<DomInspectionChecker>.Instance),
            new UrlHeuristicChecker(),
            [],
            new ScoringEngine(),
            NullLogger<UrlAnalyzerService>.Instance);
        return await service.AnalyzeUrlAsync(url);
    }

    [Theory]
    [InlineData("https://paypal-login.com/", Page, "Suspicious")]
    [InlineData("https://paypal-login.com/", PasswordPage, "Dangerous")]
    [InlineData("https://paypal.com@evil.com/", Page, "Dangerous")]
    [InlineData("https://paypal.gov.evil.top/", "<iframe hidden src='https://bad.example/'></iframe>", "Dangerous")]
    [InlineData("https://a.com/", "<a href='https://evil.com'>www.paypal.com</a>", "Suspicious")]
    [InlineData("https://a.com/", "<a href='/login'>www.paypal.com</a><input type='password'>", "Suspicious")]
    [InlineData("https://www.google.co.za/", Page, "Safe")]
    [InlineData("https://www.amazon.co.uk/", PasswordPage, "Safe")]
    [InlineData("https://a.com/", "<a href='/r'>README.md</a><a href='/p'>Program.cs</a><a href='https://b.com/n'>setup.exe</a>", "Safe")]
    [InlineData("https://a.com/", "<a href='/wiki/419eater'>419eater.com</a>", "Safe")]
    [InlineData("https://www.a.com/", "<form action='https://login.a.com/'><input type='password'></form>", "Safe")]
    public async Task Rating_MatchesTheRealRisk(string url, string html, string expected)
    {
        Assert.Equal(expected, (await Check(url, html)).SafetyScore.Rating);
    }

    [Fact]
    public async Task OrdinaryScriptLinks_DoNotLowerTheScore()
    {
        var html = string.Concat(Enumerable.Repeat("<a href='javascript:void(0)'>Menu</a>", 30));

        Assert.Equal(100, (await Check("https://a.com/", html)).SafetyScore.Score);
    }

    [Fact]
    public async Task RepeatedMinorFinding_CountsOnce()
    {
        var html = string.Concat(Enumerable.Repeat("<a href='https://b.com'>other-site.com</a>", 20));

        Assert.Equal(90, (await Check("https://a.com/", html)).SafetyScore.Score);
    }

    [Fact]
    public async Task ShortLink_IsJudgedByItsDestination()
    {
        var result = await Check("https://sho.rt/x", Page, f => f.FinalUrl = "https://paypal.evil.top/");

        Assert.True(result.Heuristics.HasBrandKeywordsInSubdomain);
        Assert.NotEqual("Safe", result.SafetyScore.Rating);
    }

    [Theory]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(500)]
    [InlineData(202)]
    public async Task PageThatWasNeverSeen_IsUnverified(int status)
    {
        var score = (await Check("https://a.com/", Page, f => f.StatusCode = status)).SafetyScore;

        Assert.Equal("Unverified", score.Rating);
        Assert.False(score.IsVerified);
    }

    [Fact]
    public async Task Timeout_IsUnverified()
    {
        var result = await Check("https://a.com/", "", f =>
        {
            f.Success = false;
            f.StatusCode = 0;
            f.ErrorMessage = "Connection timed out after 8 seconds.";
        });

        Assert.Equal("Unverified", result.SafetyScore.Rating);
    }

    [Fact]
    public async Task FailedPage_StillReportsWarningSignsInTheAddress()
    {
        var result = await Check("https://paypal.evil.top/", Page, f => f.StatusCode = 403);

        Assert.Equal("Suspicious", result.SafetyScore.Rating);
        Assert.False(result.SafetyScore.IsVerified);
    }

    private class CannedHttpClient(HttpFetchResult result) : ISafeHttpClientService
    {
        public Task<HttpFetchResult> FetchSafelyAsync(string url, CancellationToken cancellationToken = default) => Task.FromResult(result);
    }
}
