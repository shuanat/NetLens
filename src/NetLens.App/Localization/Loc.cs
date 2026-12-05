using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Resources;
using System.Windows.Data;
using System.Windows.Markup;

namespace NetLens.App.Localization;

public sealed record LanguageOption(string Code, string NativeName);

/// <summary>
/// The text of the user interface in 6 languages. The texts are in Resources/Strings*.resx.
/// A change of the language updates every binding that uses <see cref="TrExtension"/> at once.
/// </summary>
public sealed class Loc : INotifyPropertyChanged
{
    private static readonly ResourceManager Manager = new("NetLens.App.Resources.Strings", typeof(Loc).Assembly);
    private static readonly string SettingFile = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLens", "language.txt");
    private CultureInfo culture;

    private Loc() => culture = CultureInfo.GetCultureInfo(InitialCode());

    public static IReadOnlyList<LanguageOption> Languages { get; } =
    [
        new("en", "English"),
        new("uk", "Українська"),
        new("ru", "Русский"),
        new("fr", "Français"),
        new("de", "Deutsch"),
        new("es", "Español"),
    ];

    // The instance must come after the static fields above, because its constructor uses them.
    public static Loc Instance { get; } = new();

    public event PropertyChangedEventHandler? PropertyChanged;

    public CultureInfo Culture => culture;

    public string Code => culture.TwoLetterISOLanguageName;

    /// <summary>The text for a key. A missing key gives the key itself, so a gap is visible.</summary>
    public string this[string key] => Manager.GetString(key, culture) ?? key;

    /// <summary>The text of a message from Core in the current language. A missing translation gives the English text.</summary>
    public string Translate(Core.Msg message) => Translate(message.Code, message.Args);

    public string Translate(string code, IReadOnlyList<string> args)
    {
        var template = Manager.GetString("M." + code, culture);
        return template is null
            ? Core.CoreMessages.EnglishFormat(code, args)
            : string.Format(culture, template, [.. args]);
    }

    /// <summary>The text of a journal error. New entries hold messages from Core, old entries hold plain text.</summary>
    public string TranslateStored(string? error) =>
        error is null ? string.Empty
        : Core.Msg.TryDecodeList(error, out var list) ? string.Join(" ", list.Select(Translate))
        : error;

    public static string Format(string key, params object[] args) =>
        string.Format(Instance.culture, Instance[key], args);

    public void SetLanguage(string code)
    {
        if (!Languages.Any(l => l.Code == code) || code == Code)
        {
            return;
        }

        culture = CultureInfo.GetCultureInfo(code);
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Code)));
        Save(code);
    }

    private static string InitialCode()
    {
        try
        {
            if (File.Exists(SettingFile))
            {
                var saved = File.ReadAllText(SettingFile).Trim();
                if (Languages.Any(l => l.Code == saved))
                {
                    return saved;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The saved language is not important. Use the language of the system.
        }

        var system = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
        return Languages.Any(l => l.Code == system) ? system : "en";
    }

    private static void Save(string code)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(SettingFile)!);
            File.WriteAllText(SettingFile, code);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The choice is for this run only. This is not an error for the user.
        }
    }
}

/// <summary>XAML: <c>Text="{l:Tr Refresh}"</c>. The text changes when the language changes.</summary>
public sealed class TrExtension(string key) : MarkupExtension
{
    public string Key { get; set; } = key;

    public override object ProvideValue(IServiceProvider serviceProvider) =>
        new Binding($"[{Key}]") { Source = Loc.Instance, Mode = BindingMode.OneWay }.ProvideValue(serviceProvider);
}
