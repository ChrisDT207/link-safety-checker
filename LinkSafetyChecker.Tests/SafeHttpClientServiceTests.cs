using System.Net;
using System.Net.Sockets;
using System.Text;
using LinkSafetyChecker.Configuration;
using LinkSafetyChecker.Models;
using LinkSafetyChecker.Security;
using LinkSafetyChecker.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LinkSafetyChecker.Tests;

public class SafeHttpClientServiceTests
{
    /// <summary>Serves one raw response on a loopback port and fetches it with the real client.</summary>
    private static async Task<HttpFetchResult> Fetch(string path, string headers, string body)
    {
        var settings = new SecuritySettingsConfig { AllowPrivateNetwork = true };
        using var client = new SafeHttpClientService(
            new SsrfValidator(settings, NullLogger<SsrfValidator>.Instance), settings, NullLogger<SafeHttpClientService>.Instance);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = Task.Run(async () =>
        {
            using var connection = await listener.AcceptTcpClientAsync();
            var stream = connection.GetStream();
            _ = await stream.ReadAsync(new byte[4096]);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"));
        });

        var result = await client.FetchSafelyAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}{path}");
        await server;
        return result;
    }

    [Theory]
    [InlineData("/get", "Content-Type: application/x-msdownload", "x", DownloadKind.Program)]
    [InlineData("/setup.exe", "Content-Type: application/octet-stream", "x", DownloadKind.Program)]
    [InlineData("/get", "Content-Type: text/html\r\nContent-Disposition: attachment; filename=\"invoice.scr\"", "x", DownloadKind.Program)]
    [InlineData("/get", "Content-Type: application/octet-stream", "MZ-program", DownloadKind.Program)]
    [InlineData("/files.zip", "Content-Type: application/zip", "x", DownloadKind.Archive)]
    [InlineData("/doc", "Content-Type: application/pdf", "x", DownloadKind.Document)]
    [InlineData("/blob/setup.exe", "Content-Type: text/html", "<p>About this file</p>", DownloadKind.None)]
    public async Task Fetch_RecognisesDownloads(string path, string headers, string body, DownloadKind expected)
    {
        var result = await Fetch(path, headers, body);

        Assert.True(result.Success, result.ErrorMessage);
        Assert.Equal(expected, result.DownloadKind);
        Assert.Equal(expected == DownloadKind.None, result.HtmlContent != null);
    }

    [Theory]
    [InlineData(DownloadKind.Program, "Suspicious")]
    [InlineData(DownloadKind.Archive, "Suspicious")]
    [InlineData(DownloadKind.Document, "Unverified")]
    public void Downloads_AreNeverRatedSafe(DownloadKind kind, string expected)
    {
        var fetch = new HttpFetchResult { Success = true, StatusCode = 200, DownloadKind = kind };

        var score = new ScoringEngine().CalculateScore(new Uri("https://a.gov/"), fetch, new(), new(), []);

        Assert.Equal(expected, score.Rating);
    }

    [Fact]
    public async Task Fetch_ReportsMissingSiteAsNotFoundRatherThanAnAttack()
    {
        var settings = new SecuritySettingsConfig();
        using var client = new SafeHttpClientService(
            new SsrfValidator(settings, NullLogger<SsrfValidator>.Instance), settings, NullLogger<SafeHttpClientService>.Instance);

        var result = await client.FetchSafelyAsync("https://does-not-exist.invalid/");

        Assert.False(result.Success);
        Assert.DoesNotContain("Security Exception", result.ErrorMessage);
    }
}
