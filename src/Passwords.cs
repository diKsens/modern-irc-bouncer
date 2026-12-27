using System.Security.Cryptography;

namespace IrcClient.Bouncer;

/// <summary>Passwörter der Bouncer-Nutzer: PBKDF2 mit SHA-256, gespeichert als "pbkdf2$Runden$Salz$Hash".</summary>
public static class Passwords
{
    private const int Rounds = 600_000;
    private const int MaxRounds = 5_000_000;

    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        return $"pbkdf2${Rounds}${Convert.ToBase64String(salt)}${Convert.ToBase64String(Derive(password, salt, Rounds))}";
    }

    public static bool IsHash(string hash) => TryRead(hash, out _, out _, out _);

    public static bool Verify(string password, string hash) =>
        TryRead(hash, out var rounds, out var salt, out var expected) && CryptographicOperations.FixedTimeEquals(Derive(password, salt, rounds), expected);

    private static byte[] Derive(string password, byte[] salt, int rounds) => Rfc2898DeriveBytes.Pbkdf2(password, salt, rounds, HashAlgorithmName.SHA256, 32);

    private static bool TryRead(string hash, out int rounds, out byte[] salt, out byte[] expected)
    {
        rounds = 0;
        salt = expected = [];
        var parts = hash.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2" || !int.TryParse(parts[1], out rounds) || rounds is < 1 or > MaxRounds) return false;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException) { return false; }
        return salt.Length > 0 && expected.Length == 32;
    }
}
