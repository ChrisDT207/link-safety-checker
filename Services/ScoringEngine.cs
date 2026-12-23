using LinkSafetyChecker.Interfaces;
using LinkSafetyChecker.Models;

namespace LinkSafetyChecker.Services;

public class ScoringEngine : IScoringEngine
{
    public SafetyScore CalculateScore(
        Uri uri,
        HttpFetchResult fetchResult,
        DomInspectionResult domResult,
        HeuristicResult heuristicResult,
        IEnumerable<ReputationResult> reputationResults)
    {
        var safetyScore = new SafetyScore();
        int currentScore = 100;
        var deductions = new List<ScoreDeduction>();

        // 1. External Reputation API Checks
        foreach (var rep in reputationResults.Where(r => r.IsChecked))
        {
            if (rep.IsMalicious)
            {
                var penalty = rep.ProviderName.Contains("Google", StringComparison.OrdinalIgnoreCase) ? 75 : 65;
                deductions.Add(new ScoreDeduction
                {
                    Reason = $"Reputation Alert: {rep.StatusMessage}",
                    PointsDeducted = penalty,
                    Severity = RiskSeverity.Critical
                });
                currentScore -= penalty;
            }
            else if (rep.ThreatType == "NEWLY_REGISTERED_DOMAIN")
            {
                deductions.Add(new ScoreDeduction
                {
                    Reason = rep.StatusMessage,
                    PointsDeducted = 15,
                    Severity = RiskSeverity.Medium
                });
                currentScore -= 15;
            }
        }

        // 2. DOM Inspection Findings
        if (domResult.IsAnalyzed)
        {
            // One habit repeated across a page is one signal, so it must not sink the score on its own.
            // Critical findings may count twice.
            var countedFindings = domResult.Findings
                .GroupBy(f => f.FindingType)
                .SelectMany(g => g.Take(g.First().Severity == RiskSeverity.Critical ? 2 : 1));

            foreach (var finding in countedFindings)
            {
                int penalty = finding.FindingType switch
                {
                    "CREDENTIAL_STEALING_FORM" => 55,
                    "DECEPTIVE_ANCHOR_SPOOFING" => 40,
                    "UNSAFE_FORM_ACTION" => 35,
                    "SUSPICIOUS_HIDDEN_IFRAME" => 25,
                    "META_REFRESH_EXTERNAL_REDIRECT" => 20,
                    "INSECURE_FORM_SUBMISSION" => 15,
                    "HIDDEN_REDIRECT_TARGET" => 10,
                    "MISMATCHED_ANCHOR_TEXT" => 10,
                    "SOCIAL_ENGINEERING_PANIC_LANGUAGE" => 10,
                    _ => 5
                };

                deductions.Add(new ScoreDeduction
                {
                    Reason = $"DOM: {finding.Title} - {finding.Description}",
                    PointsDeducted = penalty,
                    Severity = finding.Severity
                });

                currentScore -= penalty;
            }
        }

        // 3. URL Lexical & Heuristics
        if (heuristicResult.IsPunycodeOrHomoglyph)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Heuristics: Punycode / Internationalized Domain Name detected (homoglyph risk)",
                PointsDeducted = 35,
                Severity = RiskSeverity.High
            });
            currentScore -= 35;
        }

        if (heuristicResult.IsRawIpHost)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Heuristics: Host is a raw IP address instead of a domain name",
                PointsDeducted = 20,
                Severity = RiskSeverity.Medium
            });
            currentScore -= 20;
        }

        if (heuristicResult.HasBrandKeywordsInSubdomain)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Heuristics: Known brand name used in the address of a site that brand does not own",
                PointsDeducted = 25,
                Severity = RiskSeverity.High
            });
            currentScore -= 25;
        }

        if (heuristicResult.HasBrandKeywordsInSubdomain && domResult.PasswordFieldsFound > 0)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Phishing: Page asks for a password on an address that imitates a known brand",
                PointsDeducted = 30,
                Severity = RiskSeverity.Critical
            });
            currentScore -= 30;
        }

        if (heuristicResult.HasEmbeddedCredentials)
        {
            var isDeceptive = heuristicResult.HasDeceptiveUserInfo;
            var penalty = isDeceptive ? 55 : 20;
            deductions.Add(new ScoreDeduction
            {
                Reason = isDeceptive
                    ? "Heuristics: Address shows a fake website before '@' to hide the real destination"
                    : "Heuristics: Address contains a user name before '@', which can hide the real destination",
                PointsDeducted = penalty,
                Severity = isDeceptive ? RiskSeverity.Critical : RiskSeverity.Medium
            });
            currentScore -= penalty;
        }

        if (heuristicResult.HasSuspiciousTld)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Heuristics: Domain uses a high-abuse / high-risk top-level domain",
                PointsDeducted = 15,
                Severity = RiskSeverity.Medium
            });
            currentScore -= 15;
        }

        if (heuristicResult.HasExcessiveSubdomains)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Heuristics: Excessive subdomain nesting (domain stacking)",
                PointsDeducted = 10,
                Severity = RiskSeverity.Low
            });
            currentScore -= 10;
        }

        // 4. Protocol & Transport Checks
        if (uri.Scheme == Uri.UriSchemeHttp)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = "Transport: Unencrypted HTTP protocol (no SSL/TLS encryption)",
                PointsDeducted = 10,
                Severity = RiskSeverity.Low
            });
            currentScore -= 10;
        }

        // 5. Redirect Chain Evaluation
        if (fetchResult.RedirectChain.Count > 3)
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = $"Transport: High redirect count ({fetchResult.RedirectChain.Count} hops in chain)",
                PointsDeducted = 10,
                Severity = RiskSeverity.Low
            });
            currentScore -= 10;
        }

        // 6. Downloads
        if (fetchResult.DownloadKind is DownloadKind.Program or DownloadKind.Archive)
        {
            var isProgram = fetchResult.DownloadKind == DownloadKind.Program;
            var penalty = isProgram ? 40 : 20;
            deductions.Add(new ScoreDeduction
            {
                Reason = isProgram
                    ? "Download: This link downloads a program instead of opening a web page"
                    : "Download: This link downloads an archive, whose contents were not checked",
                PointsDeducted = penalty,
                Severity = isProgram ? RiskSeverity.High : RiskSeverity.Medium
            });
            currentScore -= penalty;
        }

        // 7. Links into private or internal networks
        if (!fetchResult.Success && IsSecurityBlocked(fetchResult))
        {
            deductions.Add(new ScoreDeduction
            {
                Reason = $"Connection: {fetchResult.ErrorMessage}",
                PointsDeducted = 60,
                Severity = RiskSeverity.Critical
            });
            currentScore -= 60;
        }

        // Context-aware institutional protection:
        // Educational (.edu, .ac.za), governmental (.gov), and institutional domains are given context weighting:
        // Standard third-party marketing tags, minor analytics scripts, or benign non-credential forms
        // will not falsely degrade a trusted institutional domain to "Suspicious" unless critical threats are found.
        var isInstitutional = DomInspectionChecker.IsTrustedInstitutionalDomain(uri.Host);
        if (isInstitutional)
        {
            var hasCriticalThreats = deductions.Any(d => d.Severity == RiskSeverity.Critical);
            if (!hasCriticalThreats && fetchResult.DownloadKind == DownloadKind.None && currentScore < 85)
            {
                currentScore = 85;
            }
        }

        // Clamp final score between 0 and 100
        safetyScore.Score = Math.Clamp(currentScore, 0, 100);
        safetyScore.Deductions = deductions;

        var unverifiedReason = GetUnverifiedReason(fetchResult);
        safetyScore.IsVerified = unverifiedReason == null;

        if (safetyScore.Score >= 85 && unverifiedReason != null)
        {
            // Finding nothing wrong means little when the page was never seen
            safetyScore.Rating = "Unverified";
            safetyScore.Summary = $"Couldn't verify this link: {unverifiedReason} Treat it with care.";
        }
        else if (safetyScore.Score >= 85)
        {
            safetyScore.Rating = "Safe";
            if (isInstitutional && deductions.Count > 0)
            {
                safetyScore.Summary = "Trusted educational/governmental domain. Standard analytics and external marketing links contextualized as legitimate.";
            }
            else
            {
                safetyScore.Summary = deductions.Count == 0
                    ? "Clean: No significant phishing signatures, deceptive links, or reputation threats detected."
                    : "Safe with minor advisories: Target link demonstrates high overall trustworthiness.";
            }
        }
        else if (safetyScore.Score >= 50)
        {
            safetyScore.Rating = "Suspicious";
            safetyScore.Summary = "Caution advised: One or more warning signs were found. See the deductions below.";
        }
        else
        {
            safetyScore.Rating = "Dangerous";
            safetyScore.Summary = "High Risk: Multiple critical phishing indicators, deceptive links, or malicious reputation matches detected.";
        }

        return safetyScore;
    }

    private static bool IsSecurityBlocked(HttpFetchResult fetchResult) =>
        fetchResult.ErrorMessage != null &&
        (fetchResult.ErrorMessage.Contains("Security Exception", StringComparison.OrdinalIgnoreCase) ||
         fetchResult.ErrorMessage.Contains("SSRF", StringComparison.OrdinalIgnoreCase));

    /// <summary>Explains why the real page was never inspected, or returns null if it was.</summary>
    private static string? GetUnverifiedReason(HttpFetchResult fetchResult)
    {
        if (!fetchResult.Success)
        {
            return fetchResult.ErrorMessage ?? "The page could not be loaded.";
        }

        if (fetchResult.StatusCode is < 200 or >= 300)
        {
            return $"The site answered with HTTP {fetchResult.StatusCode} instead of the page.";
        }

        // 202 is what several bot-protection services send in place of the real page
        if (fetchResult.StatusCode is 202 or 204 || fetchResult.IsEmptyPage)
        {
            return "The site did not return a page to inspect.";
        }

        return fetchResult.DownloadKind == DownloadKind.Document
            ? $"It opens a file ({fetchResult.ContentType}) that this app cannot inspect."
            : null;
    }
}
