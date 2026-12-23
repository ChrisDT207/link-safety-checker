namespace LinkSafetyChecker.Models;

public class HeuristicResult
{
    public bool IsPunycodeOrHomoglyph { get; set; }
    public bool IsRawIpHost { get; set; }
    public bool HasSuspiciousTld { get; set; }
    public bool HasExcessiveSubdomains { get; set; }
    public bool HasBrandKeywordsInSubdomain { get; set; }

    /// <summary>The URL has a "user@" part before the real host.</summary>
    public bool HasEmbeddedCredentials { get; set; }

    /// <summary>The "user@" part looks like a domain, e.g. https://paypal.com@evil.com.</summary>
    public bool HasDeceptiveUserInfo { get; set; }

    public List<string> Warnings { get; set; } = [];

    /// <summary>Adds the findings for another URL in the same redirect chain.</summary>
    public void Merge(HeuristicResult other)
    {
        IsPunycodeOrHomoglyph |= other.IsPunycodeOrHomoglyph;
        IsRawIpHost |= other.IsRawIpHost;
        HasSuspiciousTld |= other.HasSuspiciousTld;
        HasExcessiveSubdomains |= other.HasExcessiveSubdomains;
        HasBrandKeywordsInSubdomain |= other.HasBrandKeywordsInSubdomain;
        HasEmbeddedCredentials |= other.HasEmbeddedCredentials;
        HasDeceptiveUserInfo |= other.HasDeceptiveUserInfo;
        Warnings = Warnings.Union(other.Warnings).ToList();
    }
}
