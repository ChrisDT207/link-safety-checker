using System.Text.Json.Nodes;
using LinkSafetyChecker.Configuration;
using LinkSafetyChecker.Interfaces;
using LinkSafetyChecker.Models;
using LinkSafetyChecker.Security;
using Microsoft.Extensions.Logging;

namespace LinkSafetyChecker.Services.Reputation;

public class WhoisChecker : IReputationApiChecker
{
    private readonly ApiKeysConfig _apiKeys;
    private readonly HttpClient _httpClient;
    private readonly ILogger<WhoisChecker> _logger;

    public string ProviderName => "WHOIS / RDAP Registration";
    public bool IsConfigured => true; // Always operational via open RDAP protocol, enhanced with WhoisXml if provided

    public WhoisChecker(
        ApiKeysConfig apiKeys,
        HttpClient httpClient,
        ILogger<WhoisChecker> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
        _apiKeys = apiKeys;
    }

    public async Task<ReputationResult> CheckAsync(Uri uri, CancellationToken cancellationToken = default)
    {
        var result = new ReputationResult
        {
            ProviderName = ProviderName
        };

        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
        {
            result.IsChecked = true;
            result.ThreatType = "UNKNOWN";
            result.StatusMessage = "The link uses an IP address, so there is no domain registration to look up.";
            return result;
        }

        var domain = DomainHelper.GetRegistrableDomain(uri.IdnHost, includePrivate: false);

        try
        {
            // If WhoisXml key provided, use their REST endpoint, otherwise use open RDAP
            var apiKey = !string.IsNullOrWhiteSpace(_apiKeys.WhoisXml)
                ? _apiKeys.WhoisXml
                : Environment.GetEnvironmentVariable("URLCHECKER_WHOISXML_KEY") ?? string.Empty;
            string requestUrl = !string.IsNullOrWhiteSpace(apiKey)
                ? $"https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey={apiKey}&domainName={domain}&outputFormat=JSON"
                : $"https://rdap.org/domain/{domain}";

            using var request = new HttpRequestMessage(HttpMethod.Get, requestUrl);
            request.Headers.Add("Accept", "application/json");
            // rdap.org answers 403 to requests without a User-Agent
            request.Headers.Add("User-Agent", "Mozilla/5.0 (compatible; RdapClient/1.0)");

            using var response = await _httpClient.SendAsync(request, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                result.IsChecked = true;
                result.ThreatType = "UNKNOWN";
                result.StatusMessage = response.StatusCode == System.Net.HttpStatusCode.NotFound
                    ? $"No public registration data is available for '{domain}'."
                    : $"Registration lookup failed (HTTP {(int)response.StatusCode}).";
                result.Details["Domain"] = domain;
                return result;
            }

            var content = await response.Content.ReadAsStringAsync(cancellationToken);
            var root = JsonNode.Parse(content);

            result.IsChecked = true;
            result.Details["Domain"] = domain;

            // Parse RDAP events for registration date
            DateTime? createdDate = null;
            var events = root?["events"]?.AsArray();
            if (events != null)
            {
                foreach (var evt in events)
                {
                    var action = evt?["eventAction"]?.ToString();
                    if (string.Equals(action, "registration", StringComparison.OrdinalIgnoreCase))
                    {
                        if (DateTime.TryParse(evt?["eventDate"]?.ToString(), out var dt))
                        {
                            createdDate = dt;
                            break;
                        }
                    }
                }
            }

            // Fallback to WhoisXml schema if present
            if (createdDate == null)
            {
                var createdStr = root?["WhoisRecord"]?["createdDate"]?.ToString();
                if (!string.IsNullOrEmpty(createdStr) && DateTime.TryParse(createdStr, out var parsedCreated))
                {
                    createdDate = parsedCreated;
                }
            }

            if (createdDate.HasValue)
            {
                var ageDays = (int)(DateTime.UtcNow - createdDate.Value.ToUniversalTime()).TotalDays;
                result.Details["CreatedDate"] = createdDate.Value.ToString("yyyy-MM-dd");
                result.Details["DomainAgeDays"] = ageDays.ToString();

                if (ageDays < 30)
                {
                    result.IsMalicious = false;
                    result.ThreatType = "NEWLY_REGISTERED_DOMAIN";
                    result.StatusMessage = $"Newly registered domain: created {ageDays} days ago ({createdDate.Value:yyyy-MM-dd}). High correlation with disposable phishing/malware campaigns.";
                }
                else
                {
                    result.StatusMessage = $"Established domain: created {createdDate.Value:yyyy-MM-dd} (Age: {ageDays / 365} yr, {ageDays % 365} days).";
                }
            }
            else
            {
                result.ThreatType = "UNKNOWN";
                result.StatusMessage = $"The registration date of '{domain}' is not published.";
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "WHOIS / RDAP lookup failed for domain: {Domain}", domain);
            result.IsChecked = true;
            result.ThreatType = "UNKNOWN";
            result.StatusMessage = $"Registration lookup failed: {ex.Message}";
        }

        return result;
    }
}
