using NetLens.App.Mvvm;

namespace NetLens.App.ViewModels;

/// <summary>An item of a menu with one selected item, for example the language or the theme.</summary>
public sealed class OptionItem : ViewModelBase
{
    private readonly Func<string> name;
    private readonly Func<bool> isChecked;

    public OptionItem(Func<string> name, Func<bool> isChecked, Action select)
    {
        this.name = name;
        this.isChecked = isChecked;
        SelectCommand = new RelayCommand(() =>
        {
            select();
            Refresh();
            return Task.CompletedTask;
        });
    }

    public string Name => name();
    public bool IsChecked => isChecked();
    public RelayCommand SelectCommand { get; }

    public void Refresh()
    {
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(IsChecked));
    }
}
