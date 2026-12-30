// by_claude
namespace PrivacyBox;

internal enum GuardKind
{
    /// <summary>Windows is showing its administrator question. The program behind it is not known yet.</summary>
    UacPrompt,
    /// <summary>A program got administrator rights after such a question.</summary>
    ApprovedElevation,
    /// <summary>A program has administrator rights, and no question was seen for it or for the program that started it.</summary>
    SilentElevation,
    /// <summary>A program already had administrator rights when the vault was opened.</summary>
    AlreadyElevated,
    /// <summary>A program other than the private apps opened private files or a private app's memory.</summary>
    DataTouched,
}

/// <summary>Something the guard saw. Program is a full path, or empty when unknown; Publisher is empty without a valid signature.</summary>
internal sealed record GuardEvent(GuardKind Kind, DateTime Time, string Program, string Publisher, int Pid, string Detail);
// by_claude
