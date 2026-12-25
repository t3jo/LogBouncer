using CommunityToolkit.Mvvm.ComponentModel;
using LogBouncer.App.Services;

namespace LogBouncer.App.ViewModels;

/// <summary>A page of the main window. It lives as long as the app; <see cref="Show"/> and <see cref="Hide"/> come and go.</summary>
public abstract partial class PageViewModel : ObservableObject
{
    private int _load;
    private bool _waitsForService;

    protected PageViewModel(AppServices services, PageId id)
    {
        (Services, Id) = (services, id);
        Title = T.Get("Page_" + id);
        services.Monitor.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(ServiceMonitor.State)) OnStateChanged(); };
        services.Monitor.Updated += (_, _) =>
        {
            OnStatus();
            if (!IsShown) return;
            if (_waitsForService) Reload(); // the service is back
            else OnStatusWhileShown();
        };
    }

    protected AppServices Services { get; }
    public ServiceMonitor Monitor => Services.Monitor;
    public PageId Id { get; }
    public string Title { get; }
    public string Icon => "Icon20." + Id;

    public bool IsShown { get; private set; }

    [ObservableProperty]
    public partial bool IsLoading { get; private set; }

    /// <summary>The service gave the page's data at least once. Before that a page shows nothing that looks like an answer.</summary>
    [ObservableProperty]
    public partial bool HasData { get; private set; }

    /// <summary>The load that runs, or the last one.</summary>
    public Task LoadTask { get; private set; } = Task.CompletedTask;

    public void Show()
    {
        IsShown = true;
        Reload();
    }

    public void Hide() => IsShown = false;

    public void Reload() => LoadTask = RunLoadAsync();

    private async Task RunLoadAsync()
    {
        var load = ++_load;
        IsLoading = true;
        var worked = await LoadAsync(() => load == _load);
        if (load != _load) return;
        _waitsForService = !worked;
        HasData |= worked;
        IsLoading = false;
    }

    /// <summary>Gets the page's data. False when the service didn't give it; then it is tried again once the service answers.</summary>
    /// <param name="isCurrent">False when a newer load has begun, so the answer must not be shown any more.</param>
    protected virtual Task<bool> LoadAsync(Func<bool> isCurrent) => Task.FromResult(true);

    /// <summary>The service's status is new.</summary>
    protected virtual void OnStatus() { }

    protected virtual void OnStatusWhileShown() { }

    /// <summary>The service can be reached now, or no longer: commands may need to ask again.</summary>
    protected virtual void OnStateChanged() { }

    /// <summary>For screen readers, which read the list of pages.</summary>
    public override string ToString() => Title;
}
