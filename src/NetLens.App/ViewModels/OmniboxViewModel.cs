using System.Collections.ObjectModel;
using System.Net.Sockets;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.App.Navigation;
using NetLens.Core.Analysis;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

/// <summary>
/// The omnibox "Where does the packet go?" (UI-04). Enter opens Packet path and runs the check.
/// A DNS name goes to Windows only after Enter, and the page tells the user about it (N-05).
/// </summary>
public sealed class OmniboxViewModel : ViewModelBase
{
    private const int HistorySize = 10;
    private static readonly TimeSpan ResolveTimeout = TimeSpan.FromSeconds(15);

    private readonly PacketPathViewModel packet;
    private readonly INameResolver resolver;
    private readonly Action<PageId> open;
    private string text = string.Empty;
    private string errorText = string.Empty;
    private string resolveText = string.Empty;
    private string? selectedAddress;
    private CancellationTokenSource? resolving;

    public OmniboxViewModel(PacketPathViewModel packet, INameResolver resolver, Action<PageId> open)
    {
        this.packet = packet;
        this.resolver = resolver;
        this.open = open;
        // The command does not wait for the name lookup, so the user can send a new entry while Windows resolves a name.
        SubmitCommand = new RelayCommand(() =>
        {
            _ = SubmitAsync();
            return Task.CompletedTask;
        });
        ClearCommand = new RelayCommand(() =>
        {
            Text = string.Empty;
            return Task.CompletedTask;
        });
    }

    public RelayCommand SubmitCommand { get; }
    public RelayCommand ClearCommand { get; }

    /// <summary>The last 10 entries, the newest first. Only for this session: the application does not save them.</summary>
    public ObservableCollection<string> History { get; } = [];

    public string Text
    {
        get => text;
        set
        {
            if (Set(ref text, value ?? string.Empty))
            {
                ErrorText = string.Empty;
            }
        }
    }

    /// <summary>What is wrong with the text, and an example. Empty if the text is good.</summary>
    public string ErrorText
    {
        get => errorText;
        private set
        {
            if (Set(ref errorText, value))
            {
                OnPropertyChanged(nameof(HasError));
            }
        }
    }

    public bool HasError => ErrorText.Length > 0;

    /// <summary>The line on the Packet path page that tells the user that Windows resolved a name.</summary>
    public string ResolveText
    {
        get => resolveText;
        private set
        {
            if (Set(ref resolveText, value))
            {
                OnPropertyChanged(nameof(HasResolveText));
            }
        }
    }

    public bool HasResolveText => ResolveText.Length > 0;

    /// <summary>The addresses of the last name. The user can select a different address if there are more.</summary>
    public ObservableCollection<string> Addresses { get; } = [];

    public bool HasAddressChoice => Addresses.Count > 1;

    public string? SelectedAddress
    {
        get => selectedAddress;
        set
        {
            if (value is not null && Set(ref selectedAddress, value))
            {
                packet.DestinationText = value;
                Check();
            }
        }
    }

    private async Task SubmitAsync()
    {
        var query = DestinationQuery.Parse(Text);
        if (query.Error is { } error)
        {
            ErrorText = Loc.Instance.Translate(error);
            return;
        }

        Remember(Text.Trim());
        open(PageId.PacketPath);
        // An entry without a port clears the port of the last entry.
        packet.PortText = query.Port?.ToString(Loc.Instance.Culture) ?? string.Empty;

        if (query.Kind == DestinationKind.Address)
        {
            // Forget the name lookup, so its cancellation does not write "Could not resolve" over this address.
            resolving?.Cancel();
            resolving = null;
            ResolveText = string.Empty;
            SetAddresses([]);
            packet.DomainText = string.Empty;
            packet.DestinationText = query.Address!.ToString();
            Check();
            return;
        }

        await ResolveAsync(query.Name!);
    }

    private async Task ResolveAsync(string name)
    {
        resolving?.Cancel();
        using var cts = new CancellationTokenSource(ResolveTimeout);
        resolving = cts;
        packet.DomainText = name;
        SetAddresses([]);
        ResolveText = Loc.Format("OmniResolving", name);
        try
        {
            var addresses = await resolver.ResolveAsync(name, cts.Token);
            if (resolving != cts)
            {
                return;
            }

            if (addresses.Count == 0)
            {
                ResolveText = Loc.Format("OmniResolveFailed", name, Loc.Instance["OmniNoAddresses"]);
                return;
            }

            SetAddresses([.. addresses.Select(a => a.ToString())]);
            ResolveText = Loc.Format("OmniResolved", name, addresses.Count);
            SelectedAddress = Addresses[0];
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException or OperationCanceledException)
        {
            if (resolving == cts)
            {
                ResolveText = Loc.Format("OmniResolveFailed", name, ex.Message);
            }
        }
        finally
        {
            if (resolving == cts)
            {
                resolving = null;
            }
        }
    }

    private void SetAddresses(IReadOnlyList<string> addresses)
    {
        selectedAddress = null;
        Addresses.Clear();
        foreach (var a in addresses)
        {
            Addresses.Add(a);
        }

        OnPropertyChanged(nameof(SelectedAddress));
        OnPropertyChanged(nameof(HasAddressChoice));
    }

    private void Check()
    {
        if (packet.CheckCommand.CanExecute(null))
        {
            packet.CheckCommand.Execute(null);
        }
    }

    private void Remember(string entry)
    {
        History.Remove(entry);
        History.Insert(0, entry);
        while (History.Count > HistorySize)
        {
            History.RemoveAt(History.Count - 1);
        }
    }
}
