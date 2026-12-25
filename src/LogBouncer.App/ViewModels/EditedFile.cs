using CommunityToolkit.Mvvm.ComponentModel;
using LogBouncer.App.Services;
using LogBouncer.Core.Control;

namespace LogBouncer.App.ViewModels;

/// <summary>A rule file with the text as it is in the editor. It stays a draft until it is saved.</summary>
public sealed partial class EditedFile : ObservableObject
{
    private RuleFileView? _latest;

    /// <param name="saved">Null for a new file.</param>
    public EditedFile(string name, string text, RuleFileView? saved) => (Name, Text, Saved, _latest) = (name, text, saved, saved);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    public partial string Name { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title), nameof(IsChanged))]
    public partial string Text { get; set; }

    /// <summary>The file the draft is based on.</summary>
    public RuleFileView? Saved { get; private set; }

    public bool IsNew => Saved is null;
    public bool IsChanged => Saved is null || Text != Saved.Text;

    /// <summary>Somebody else changed or deleted the file since the draft was begun.</summary>
    [ObservableProperty]
    public partial bool IsOutdated { get; private set; }

    /// <summary>The built-in rule a new file was made for.</summary>
    public string? CustomizedId { get; init; }

    public string Title => IsNew ? T.Get("Editor_TitleNew", Name) : IsChanged ? T.Get("Editor_TitleChanged", Name) : Name;

    /// <summary>Takes over how the file is now. A draft stays.</summary>
    /// <param name="latest">Null: there is no such file.</param>
    public void Take(RuleFileView? latest)
    {
        _latest = latest;
        // A new file with the name of an existing one has to get another name first.
        if (latest is not null && (!IsChanged || Text == latest.Text)) Adopt(latest);
        else if (!IsNew)
        {
            IsOutdated = latest?.Text != Saved!.Text;
            if (!IsOutdated) Saved = latest;
        }
    }

    /// <summary>The draft was saved as it is.</summary>
    public void WasSaved() => Adopt(new RuleFileView(Name, Text, ""));

    /// <summary>Drops the draft. False when there is no file any more.</summary>
    public bool Revert()
    {
        if (_latest is null) return false;
        Adopt(_latest);
        return true;
    }

    private void Adopt(RuleFileView file)
    {
        Saved = file;
        (Name, Text, IsOutdated) = (file.Name, file.Text, false);
        OnPropertyChanged(nameof(IsNew));
        OnPropertyChanged(nameof(IsChanged));
        OnPropertyChanged(nameof(Title));
    }

    public override string ToString() => Title;
}
