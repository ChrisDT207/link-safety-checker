namespace LinkSafetyChecker.Security;

/// <summary>
/// Decides whether a hostname belongs to a commonly impersonated brand, or only pretends to.
/// </summary>
public static class BrandMatcher
{
    private static readonly string[] Brands =
    [
        "paypal", "apple", "microsoft", "google", "netflix", "amazon", "chase", "wellsfargo",
        "bankofamerica", "coinbase", "binance", "metamask", "facebook", "instagram"
    ];

    // Ordinary words that appear in unrelated names ("pineapple", "purchase"), so they need stronger evidence
    private static readonly HashSet<string> CommonWordBrands = ["apple", "amazon", "chase"];

    // Free or heavily abused country-code TLDs never vouch for a brand
    private static readonly HashSet<string> UntrustedCountryTlds = ["tk", "ml", "gq", "cf", "ga"];

    private static readonly HashSet<string> OfficialDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "googleapis.com", "googleusercontent.com", "googleblog.com", "googlesource.com", "googlevideo.com",
        "googletagmanager.com", "google-analytics.com", "googleadservices.com", "googlesyndication.com",
        "withgoogle.com", "thinkwithgoogle.com",
        "microsoftonline.com", "microsoftstore.com",
        "amazonaws.com", "amazonses.com", "amazon-adsystem.com", "media-amazon.com", "ssl-images-amazon.com", "amazontrust.com",
        "paypalobjects.com", "paypal-community.com", "facebook.net", "facebookmail.com", "cdninstagram.com",
        "netflix.net", "netflixtechblog.com", "wellsfargoadvisors.com"
    };

    private static readonly string[] LureWords =
    [
        "login", "signin", "logon", "secure", "security", "verify", "verification", "account", "accounts",
        "support", "billing", "update", "unlock", "id", "pay", "wallet", "bank", "help", "refund"
    ];

    private static readonly string[] LoginPathWords = ["login", "signin", "logon", "verify", "webscr", "password"];

    /// <summary>Returns the brand this host really belongs to, or null.</summary>
    public static string? GetOfficialBrand(string host)
    {
        var domain = DomainHelper.GetRegistrableDomain(host, includePrivate: false);
        var suffix = DomainHelper.GetPublicSuffix(host, includePrivate: false);
        var name = domain.Split('.')[0];
        var tld = suffix[(suffix.LastIndexOf('.') + 1)..];

        foreach (var brand in Brands)
        {
            var ownsName = name == brand && (suffix == "com" || (tld.Length == 2 && !UntrustedCountryTlds.Contains(tld)));
            var ownsTld = tld == brand;
            var ownsOther = name.Contains(brand) && OfficialDomains.Contains(domain);
            if (ownsName || ownsTld || ownsOther)
            {
                return brand;
            }
        }

        return null;
    }

    /// <summary>Returns the brand a host imitates without belonging to it, or null.</summary>
    public static string? FindImpersonatedBrand(string host)
    {
        if (GetOfficialBrand(host) != null)
        {
            return null;
        }

        var normalized = DomainHelper.Normalize(host);
        var domain = DomainHelper.GetRegistrableDomain(normalized, includePrivate: false);
        var suffix = DomainHelper.GetPublicSuffix(normalized, includePrivate: false);
        var ownedPart = normalized.Length > suffix.Length ? normalized[..^(suffix.Length + 1)] : string.Empty;
        var subdomain = normalized.Length > domain.Length ? normalized[..^(domain.Length + 1)] : string.Empty;

        var tokens = ownedPart.Split('.', '-');
        var subdomainTokens = subdomain.Split('.', '-');
        var hasLure = tokens.Any(LureWords.Contains);

        return Brands.FirstOrDefault(brand => CommonWordBrands.Contains(brand)
            ? domain.Split('.')[0] == brand ||
              subdomainTokens.Contains(brand) ||
              (tokens.Contains(brand) && hasLure) ||
              tokens.Any(t => LureWords.Any(w => t == brand + w || t == w + brand))
            : ownedPart.Contains(brand));
    }

    public static bool IsLoginPath(Uri uri) =>
        uri.AbsolutePath.ToLowerInvariant().Split('/', '-', '_', '.').Any(LoginPathWords.Contains);

    /// <summary>Returns a brand used in a login-style path on somebody else's site ("/paypal/login"), or null.</summary>
    public static string? FindBrandInLoginPath(Uri uri)
    {
        if (!IsLoginPath(uri))
        {
            return null;
        }

        var segments = uri.AbsolutePath.ToLowerInvariant().Split('/');
        var brand = Brands.FirstOrDefault(b => segments.Any(s => s == b || s == b + ".com" || s.EndsWith("." + b + ".com")));
        return brand != null && GetOfficialBrand(uri.IdnHost) != brand ? brand : null;
    }
}
