using System;

namespace PasswordHash
{
    public sealed class HashingOptions
    {
        public const int DefaultIterations = 1_000_000;
        public int Iterations { get; init; } = DefaultIterations;
        public static HashingOptions Default => new();
        public static HashingOptions Fast => new() { Iterations = 600_000 };
        public static HashingOptions MaxSecurity => new() { Iterations = 2_000_000 };
    }
}
