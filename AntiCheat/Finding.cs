using System.Collections.Generic;

namespace OkakiiGuard.AntiCheat;

internal sealed record Evidence(string? path, string? sha256, string? signer, string? detail);

/// <summary>Strong = certain enough to close the game. Weak = sent to staff for review only.</summary>
internal sealed record Finding(string Kind, bool Strong, string Summary, List<Evidence> Evidence, string DedupeKey);
