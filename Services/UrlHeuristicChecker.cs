using System.Net;
using System.Text.RegularExpressions;
using LinkSafetyChecker.Interfaces;
using LinkSafetyChecker.Models;
using LinkSafetyChecker.Security;

namespace LinkSafetyChecker.Services;

public partial class UrlHeuristicChecker : IHeuristicChecker
{
    private static readonly HashSet<string> HighRiskTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        ".top", ".xyz", ".work", ".click", ".gq", ".cf", ".tk", ".ml", ".fit", ".rest", ".monster"
    };

    [GeneratedRegex(@"^(\d{1,3}\.){3}\d{1,3}$")]
    private static partial Regex Ipv4Regex();

    public HeuristicResult Analyze(Uri uri)
    {
        var result = new HeuristicResult();
        var host = uri.IdnHost.ToLowerInvariant();

        // 1. Check for Punycode / IDN Homoglyph attack
        if (host.StartsWith("xn--") || host.Contains(".xn--"))
        {
            result.IsPunycodeOrHomoglyph = true;
            result.Warnings.Add($"Punycode/Internationalized Domain Name detected ({host}). Often used to visually spoof legitimate brand characters.");
        }

        // 2. Check for Raw IP Address Host
        if (IPAddress.TryParse(host, out _) || Ipv4Regex().IsMatch(host))
        {
            result.IsRawIpHost = true;
            result.Warnings.Add($"Host is a raw numerical IP address ({host}) rather than a registered domain name.");
        }

        // 3. Check for Suspicious / High-Abuse TLDs
        foreach (var tld in HighRiskTlds)
        {
            if (host.EndsWith(tld, StringComparison.OrdinalIgnoreCase))
            {
                result.HasSuspiciousTld = true;
                result.Warnings.Add($"Domain uses high-abuse / high-risk TLD '{tld}'.");
                break;
            }
        }

        // 4. Excessive Subdomains (Domain stacking)
        var parts = host.Split('.');
        if (parts.Length >= 5)
        {
            result.HasExcessiveSubdomains = true;
            result.Warnings.Add($"Excessive subdomain nesting ({parts.Length} levels). Common tactic to obscure true destination domain.");
        }

        // 5. Brand name in the host or a login-style path on a domain the brand does not own
        var hostBrand = BrandMatcher.FindImpersonatedBrand(host);
        var brand = hostBrand ?? BrandMatcher.FindBrandInLoginPath(uri);
        if (brand != null)
        {
            result.HasBrandKeywordsInSubdomain = true;
            result.Warnings.Add($"High-value brand keyword '{brand}' found in {(hostBrand != null ? "hostname" : "URL path")}, but '{DomainHelper.GetRegistrableDomain(host)}' is not an official {brand} domain.");
        }

        // 6. "https://paypal.com@evil.com" really opens evil.com
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            result.HasEmbeddedCredentials = true;
            var userName = Uri.UnescapeDataString(uri.UserInfo.Split(':')[0]);
            result.HasDeceptiveUserInfo = userName.Contains('.') && DomainHelper.HasKnownTld(userName.Split('/')[0]);
            result.Warnings.Add($"The text before '@' in this link is not the website. The real destination is '{host}'.");
        }

        return result;
    }
}
