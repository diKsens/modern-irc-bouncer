using System.Globalization;
using System.Text.Json;

namespace IrcClient.Bouncer;

/// <summary>Alle sichtbaren Texte. Der deutsche Wortlaut ist der Schlüssel, die englische Fassung steht in en.json.</summary>
public static class Strings
{
    private static Dictionary<string, string> _texts = [];

    public static void Use(CultureInfo culture) => _texts = culture.TwoLetterISOLanguageName == "de" ? [] : Load();

    internal static Dictionary<string, string> Load()
    {
        using var stream = typeof(Strings).Assembly.GetManifestResourceStream("en.json")!;
        return JsonSerializer.Deserialize<Dictionary<string, string>>(stream)!;
    }

    public static string T(string text) => _texts.GetValueOrDefault(text, text);

    public static string T(string text, params object?[] args) => string.Format(T(text), args);
}
