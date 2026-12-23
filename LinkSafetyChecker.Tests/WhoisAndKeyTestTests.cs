using System.Net;
using LinkSafetyChecker.Configuration;
using LinkSafetyChecker.Models;
using LinkSafetyChecker.Services;
using LinkSafetyChecker.Services.Reputation;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LinkSafetyChecker.Tests;

public class WhoisAndKeyTestTests
{
    private class StubHandler(HttpStatusCode status, string body = "{}") : HttpMessageHandler
    {
        public HttpRequestMessage? LastRequest { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request;
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
        }
    }

    private static Task<ReputationResult> Whois(StubHandler handler, string url) =>
        new WhoisChecker(new ApiKeysConfig { WhoisXml = "" }, new HttpClient(handler), NullLogger<WhoisChecker>.Instance)
            .CheckAsync(new Uri(url));

    [Fact]
    public async Task Whois_SendsUserAgentAndLooksUpTheRegisteredDomain()
    {
        var created = DateTime.UtcNow.AddDays(-5).ToString("O");
        var handler = new StubHandler(HttpStatusCode.OK, $$"""{"events":[{"eventAction":"registration","eventDate":"{{created}}"}]}""");

        var result = await Whois(handler, "https://www.example.co.za/");

        Assert.NotEmpty(handler.LastRequest!.Headers.UserAgent);
        Assert.EndsWith("/example.co.za", handler.LastRequest.RequestUri!.AbsoluteUri);
        Assert.Equal("NEWLY_REGISTERED_DOMAIN", result.ThreatType);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.OK)] // answered, but without a date
    public async Task Whois_ReportsUnknownInsteadOfClean(HttpStatusCode status)
    {
        Assert.Equal("UNKNOWN", (await Whois(new StubHandler(status), "https://example.com/")).ThreatType);
    }

    [Theory]
    [InlineData("VirusTotal", HttpStatusCode.OK)]
    [InlineData("GoogleSafeBrowsing", HttpStatusCode.OK)]
    [InlineData("GoogleSafeBrowsing", HttpStatusCode.BadRequest)]
    [InlineData("GoogleSafeBrowsing", HttpStatusCode.InternalServerError)]
    public async Task TestKey_AnswersWithTheProviderIdTheUiAskedFor(string provider, HttpStatusCode status)
    {
        var service = new ApiConfigurationService(
            new ApiKeysConfig(), new InMemoryKeyStore(), new HttpClient(new StubHandler(status)), NullLogger<ApiConfigurationService>.Instance);

        var response = await service.TestKeyAsync(new TestApiKeyRequest { Provider = provider, Key = "some-test-key" });

        Assert.Equal(provider, response.Provider);
    }
}
