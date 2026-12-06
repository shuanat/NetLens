using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using NetLens.App.Localization;
using NetLens.App.Mvvm;

namespace NetLens.App.ViewModels;

/// <summary>The color and the icon of a banner.</summary>
public enum BannerTone
{
    Info,
    Caution,
    Critical,
}

/// <summary>One banner of the banner zone. The zone keeps one object for each kind, so the buttons keep the focus when the text changes.</summary>
public sealed class BannerItem : ViewModelBase
{
    private string title = string.Empty;
    private string text = string.Empty;
    private BannerTone tone;
    private int announcement;

    public BannerItem(BannerKind kind, RelayCommand? close)
    {
        Kind = kind;
        CloseCommand = close;
    }

    public BannerKind Kind { get; }
    public string Title { get => title; set => Set(ref title, value); }
    public string Text { get => text; set => Set(ref text, value); }

    public BannerTone Tone
    {
        get => tone;
        set
        {
            if (Set(ref tone, value))
            {
                OnPropertyChanged(nameof(Glyph));
                OnPropertyChanged(nameof(IsAssertive));
            }
        }
    }

    /// <summary>Segoe Fluent Icons: Warning for caution and errors, Info for information.</summary>
    public string Glyph => Tone == BannerTone.Info ? "" : "";

    /// <summary>Errors interrupt the screen reader. Other banners wait for it.</summary>
    public bool IsAssertive => Tone == BannerTone.Critical;

    public RelayCommand? ConfirmCommand { get; init; }
    public RelayCommand? RollbackCommand { get; init; }
    public bool HasActions => ConfirmCommand is not null;
    public RelayCommand? CloseCommand { get; }
    public bool CanClose => CloseCommand is not null;

    /// <summary>The view tells the screen reader to say the banner again when this number changes.</summary>
    public int Announcement { get => announcement; private set => Set(ref announcement, value); }

    public void Announce() => Announcement++;
}

/// <summary>
/// The banner zone: the countdown of a change or a firewall trial, the read errors, and the result of the last change.
/// It shows two banners or less. The others go into the line "+N more".
/// </summary>
public sealed class BannerZoneViewModel : ViewModelBase
{
    private readonly ChangeViewModel change;
    private readonly WfpRulesViewModel? wfp;
    private readonly ObservableCollection<string> errors;
    private readonly Dictionary<BannerKind, BannerItem> items;
    private readonly Dictionary<BannerKind, int> lastSeconds = [];
    private bool errorsClosed;
    private bool expanded;
    private int more;

    public BannerZoneViewModel(ChangeViewModel change, WfpRulesViewModel? wfp, ObservableCollection<string> errors)
    {
        this.change = change;
        this.wfp = wfp;
        this.errors = errors;
        items = new()
        {
            [BannerKind.ChangeCountdown] = new(BannerKind.ChangeCountdown, null)
            {
                ConfirmCommand = change.ConfirmCommand,
                RollbackCommand = change.RollbackCommand,
                Tone = BannerTone.Caution,
            },
            [BannerKind.TrialCountdown] = new(BannerKind.TrialCountdown, null)
            {
                ConfirmCommand = wfp?.ConfirmCommand,
                RollbackCommand = wfp?.RollbackCommand,
                Tone = BannerTone.Caution,
            },
            [BannerKind.ReadErrors] = new(BannerKind.ReadErrors, Command(() =>
            {
                errorsClosed = true;
                Rebuild();
            }))
            { Tone = BannerTone.Critical },
            [BannerKind.ChangeResult] = new(BannerKind.ChangeResult, Command(change.DismissResult)),
        };
        ToggleMoreCommand = Command(() =>
        {
            expanded = !expanded;
            Rebuild();
        });

        change.PropertyChanged += OnSourceChanged;
        if (wfp is not null)
        {
            wfp.PropertyChanged += OnSourceChanged;
        }

        errors.CollectionChanged += OnErrorsChanged;
        Loc.Instance.PropertyChanged += (_, _) => Rebuild();
        Rebuild();
    }

    /// <summary>The visible banners, in the order of priority.</summary>
    public ObservableCollection<BannerItem> Visible { get; } = [];

    public RelayCommand ToggleMoreCommand { get; }

    public int More { get => more; private set => Set(ref more, value); }

    /// <summary>True if the line "+N more" or "Show less" is necessary.</summary>
    public bool HasToggle => More > 0 || expanded;

    public string ToggleText => More > 0 ? Loc.Format("BannerMore", More) : Loc.Instance["BannerLess"];

    /// <summary>The Refresh button shows the read errors again, also if the user closed them.</summary>
    public void OnRefreshed()
    {
        errorsClosed = false;
        Rebuild();
    }

    private void OnErrorsChanged(object? sender, NotifyCollectionChangedEventArgs e) => Rebuild();

    private void OnSourceChanged(object? sender, PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(ChangeViewModel.BannerVisible) or nameof(ChangeViewModel.BannerText)
                or nameof(ChangeViewModel.HasResult) or nameof(ChangeViewModel.ResultText) or nameof(ChangeViewModel.ResultIsWarning):
                Rebuild();
                break;
            case nameof(ChangeViewModel.CountdownSeconds):
                AnnounceCountdown(sender);
                break;
        }
    }

    private void AnnounceCountdown(object? sender)
    {
        var (kind, seconds) = sender == change
            ? (BannerKind.ChangeCountdown, change.CountdownSeconds)
            : (BannerKind.TrialCountdown, wfp?.CountdownSeconds);
        if (seconds is not { } now)
        {
            lastSeconds.Remove(kind);
            return;
        }

        if (lastSeconds.TryGetValue(kind, out var before) && BannerRules.ShouldAnnounce(before, now))
        {
            items[kind].Announce();
        }

        lastSeconds[kind] = now;
    }

    private void Rebuild()
    {
        var present = new List<BannerKind>();
        var countdown = items[BannerKind.ChangeCountdown];
        countdown.Title = Loc.Instance["BannerChangeTitle"];
        countdown.Text = change.BannerText;
        if (change.BannerVisible)
        {
            present.Add(BannerKind.ChangeCountdown);
        }

        var trial = items[BannerKind.TrialCountdown];
        trial.Title = Loc.Instance["BannerTrialTitle"];
        trial.Text = wfp?.BannerText ?? string.Empty;
        if (wfp?.BannerVisible == true)
        {
            present.Add(BannerKind.TrialCountdown);
        }

        var error = items[BannerKind.ReadErrors];
        error.Title = Loc.Instance["ReadErrors"];
        var errorText = string.Join(Environment.NewLine, errors);
        if (errorText != error.Text)
        {
            errorsClosed = false; // New or changed errors show again, also if the user closed the old ones.
        }

        error.Text = errorText;
        if (errors.Count > 0 && !errorsClosed)
        {
            present.Add(BannerKind.ReadErrors);
        }

        var result = items[BannerKind.ChangeResult];
        result.Title = Loc.Instance["BannerResultTitle"];
        result.Text = change.ResultText;
        result.Tone = change.ResultIsWarning ? BannerTone.Critical : BannerTone.Info;
        if (change.HasResult)
        {
            present.Add(BannerKind.ChangeResult);
        }

        var (visible, hidden) = BannerRules.Layout(present, expanded);
        if (hidden == 0 && present.Count <= BannerRules.MaxVisible)
        {
            expanded = false;
        }

        if (!visible.SequenceEqual(Visible.Select(v => v.Kind)))
        {
            var added = visible.Where(k => Visible.All(v => v.Kind != k)).ToList();
            Visible.Clear();
            foreach (var kind in visible)
            {
                Visible.Add(items[kind]);
            }

            // A banner that appears is said once at the start (the countdown) or at once (errors and results).
            foreach (var kind in added)
            {
                items[kind].Announce();
            }
        }

        More = hidden;
        OnPropertyChanged(nameof(HasToggle));
        OnPropertyChanged(nameof(ToggleText));
    }

    private static RelayCommand Command(Action action) => new(() =>
    {
        action();
        return Task.CompletedTask;
    });
}
