using System.Globalization;
using System.Net;
using System.Reflection;

namespace LinkSafetyChecker.Security;

/// <summary>
/// Works out who actually owns a hostname, using the embedded Public Suffix List (https://publicsuffix.org).
/// </summary>
public static class DomainHelper
{
    private const string ResourceName = "public_suffix_list.dat";

    private static readonly Lazy<(HashSet<string> Icann, HashSet<string> All)> Rules = new(LoadRules);

    /// <summary>
    /// Returns the public suffix of a host, e.g. "co.za" for "www.google.co.za".
    /// Private suffixes are shared hosting domains such as "github.io", where each subdomain has a different owner.
    /// </summary>
    public static string GetPublicSuffix(string host, bool includePrivate = true)
    {
        var labels = Normalize(host).Split('.');
        var rules = includePrivate ? Rules.Value.All : Rules.Value.Icann;

        // Longest candidate first, so the most specific rule wins
        for (var i = 0; i < labels.Length; i++)
        {
            var candidate = string.Join('.', labels[i..]);
            if (rules.Contains("!" + candidate))
            {
                return string.Join('.', labels[(i + 1)..]);
            }

            if (rules.Contains(candidate) ||
                (i + 1 < labels.Length && rules.Contains("*." + string.Join('.', labels[(i + 1)..]))))
            {
                return candidate;
            }
        }

        return labels[^1];
    }

    /// <summary>
    /// Returns the domain somebody registered, e.g. "google.co.za" for "www.google.co.za".
    /// </summary>
    public static string GetRegistrableDomain(string host, bool includePrivate = true)
    {
        var normalized = Normalize(host);
        if (IPAddress.TryParse(normalized, out _))
        {
            return normalized;
        }

        var suffix = GetPublicSuffix(normalized, includePrivate);
        if (normalized.Length <= suffix.Length)
        {
            return normalized;
        }

        var owner = normalized[..^(suffix.Length + 1)];
        return $"{owner[(owner.LastIndexOf('.') + 1)..]}.{suffix}";
    }

    public static bool IsSameSite(string hostA, string hostB) =>
        string.Equals(GetRegistrableDomain(hostA), GetRegistrableDomain(hostB), StringComparison.OrdinalIgnoreCase);

    public static bool HasKnownTld(string host)
    {
        var normalized = Normalize(host);
        return Rules.Value.Icann.Contains(normalized[(normalized.LastIndexOf('.') + 1)..]);
    }

    public static string Normalize(string host)
    {
        var trimmed = host.Trim().TrimEnd('.').ToLowerInvariant();
        return trimmed.All(char.IsAscii) ? trimmed : ToAscii(trimmed);
    }

    private static string ToAscii(string value)
    {
        try
        {
            return new IdnMapping().GetAscii(value);
        }
        catch (ArgumentException)
        {
            return value;
        }
    }

    private static (HashSet<string> Icann, HashSet<string> All) LoadRules()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"Embedded resource '{ResourceName}' is missing.");
        using var reader = new StreamReader(stream);

        var icann = new HashSet<string>(StringComparer.Ordinal);
        var all = new HashSet<string>(StringComparer.Ordinal);
        var inPrivateSection = false;

        while (reader.ReadLine() is { } line)
        {
            line = line.Trim();
            if (line.Contains("===BEGIN PRIVATE DOMAINS==="))
            {
                inPrivateSection = true;
            }

            if (line.Length == 0 || line.StartsWith("//"))
            {
                continue;
            }

            // Keep the "*." and "!" markers out of the punycode conversion
            var prefix = line.StartsWith("*.") ? "*." : line.StartsWith('!') ? "!" : string.Empty;
            var rule = prefix + Normalize(line[prefix.Length..]);

            all.Add(rule);
            if (!inPrivateSection)
            {
                icann.Add(rule);
            }
        }

        return (icann, all);
    }
}
