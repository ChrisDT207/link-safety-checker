using LinkSafetyChecker.Security;
using LinkSafetyChecker.Services;
using Xunit;

namespace LinkSafetyChecker.Tests;

public class DomainHelperTests
{
    [Theory]
    [InlineData("example.com", "example.com")]
    [InlineData("www.google.co.za", "google.co.za")]
    [InlineData("www.amazon.co.uk", "amazon.co.uk")]
    [InlineData("someone.github.io", "someone.github.io")]
    [InlineData("a.b.ck", "a.b.ck")]     // wildcard rule *.ck
    [InlineData("x.www.ck", "www.ck")]   // exception rule !www.ck
    [InlineData("co.za", "co.za")]
    [InlineData("185.220.101.5", "185.220.101.5")]
    public void GetRegistrableDomain_UsesPublicSuffixList(string host, string expected)
    {
        Assert.Equal(expected, DomainHelper.GetRegistrableDomain(host));
    }

    [Theory]
    [InlineData("uct.ac.za", true)]
    [InlineData("www.gov.uk", true)]
    [InlineData("mit.edu", true)]
    [InlineData("nasa.gov", true)]
    [InlineData("paypal.gov.evil.top", false)]
    [InlineData("login.ac.evil.com", false)]
    [InlineData("evil.ac", false)]
    public void IsTrustedInstitutionalDomain_OnlyTrustsReservedSuffixes(string host, bool expected)
    {
        Assert.Equal(expected, DomInspectionChecker.IsTrustedInstitutionalDomain(host));
    }
}
