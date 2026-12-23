using LinkSafetyChecker.Configuration;

namespace LinkSafetyChecker.Interfaces;

public interface IApiKeyStore
{
    /// <summary>Returns the saved keys, or null when nothing has been saved yet.</summary>
    ApiKeysConfig? Load();

    /// <summary>Saves the keys. Throws when they cannot be written.</summary>
    void Save(ApiKeysConfig config);
}
