using System;
using System.Buffers.Binary;
using System.Diagnostics;
using PasswordHash;

namespace PasswordHash.Tests;

public class PasswordHashTests
{
    private readonly PasswordHasher _hasher = new();

    [Fact]
    public void HashPassword_GeneratesDifferentHashesForSameInput()
    {
        const string password = "StrongPassword!123";
        string hashOne = _hasher.HashPassword(password);
        string hashTwo = _hasher.HashPassword(password);
        Assert.NotEqual(hashOne, hashTwo);
    }

    [Fact]
    public void VerifyPassword_ReturnsTrueForMatchingPassword()
    {
        const string password = "MatchingPassword!123";
        string hashedPassword = _hasher.HashPassword(password);
        bool result = _hasher.VerifyPassword(password, hashedPassword);
        Assert.True(result);
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForIncorrectPassword()
    {
        string hashedPassword = _hasher.HashPassword("CorrectPassword!123");
        bool result = _hasher.VerifyPassword("WrongPassword!456", hashedPassword);
        Assert.False(result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void HashPassword_ThrowsForNullOrEmpty(string? password)
    {
        Assert.Throws<ArgumentException>(() => _hasher.HashPassword(password!));
    }

    [Theory]
    [InlineData("short")] 
    [InlineData("1234567")] 
    public void HashPassword_ThrowsForTooShort(string password)
    {
        Assert.Throws<ArgumentException>(() => _hasher.HashPassword(password));
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForTamperedHash()
    {
        string hashedPassword = _hasher.HashPassword("TamperTest!123");
        byte[] payload = Convert.FromBase64String(hashedPassword);
        payload[^1] ^= 0xFF;
        string tampered = Convert.ToBase64String(payload);

        bool result = _hasher.VerifyPassword("TamperTest!123", tampered);

        Assert.False(result);
    }

    [Fact]
    public void HashPassword_UsesCustomIterations()
    {
        var customOptions = new HashingOptions { Iterations = 800_000 };
        var customHasher = new PasswordHasher(customOptions);

        string hash = customHasher.HashPassword("CustomTest!123");
        byte[] payload = Convert.FromBase64String(hash);
        int iterations = BinaryPrimitives.ReadInt32BigEndian(payload.AsSpan(0, 4));

        Assert.Equal(800_000, iterations);
    }

    [Fact]
    public void HashingOptions_PresetConfigurations()
    {
        var defaultOptions = HashingOptions.Default;
        var fastOptions = HashingOptions.Fast;
        var maxOptions = HashingOptions.MaxSecurity;

        Assert.Equal(1_000_000, defaultOptions.Iterations);
        Assert.Equal(600_000, fastOptions.Iterations);
        Assert.Equal(2_000_000, maxOptions.Iterations);
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForInvalidBase64()
    {
        bool result = _hasher.VerifyPassword("password123", "not-valid-base64!");
        Assert.False(result);
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForWrongSize()
    {
        byte[] wrongSize = new byte[50]; 
        string invalidHash = Convert.ToBase64String(wrongSize);

        bool result = _hasher.VerifyPassword("password123", invalidHash);

        Assert.False(result);
    }

    [Fact]
    public void HashPassword_PerformanceCheck()
    {
        const string password = "PerformanceTest!123";
        var stopwatch = Stopwatch.StartNew();

        string hash = _hasher.HashPassword(password);
        stopwatch.Stop();

        Assert.NotEmpty(hash);
        Assert.True(stopwatch.ElapsedMilliseconds > 50);
        Assert.True(stopwatch.ElapsedMilliseconds < 10000);
    }

    [Fact]
    public void HashPassword_ProducesCorrectFormat()
    {
        string hash = _hasher.HashPassword("FormatTest!123");
        byte[] payload = Convert.FromBase64String(hash);

        Assert.Equal(100, payload.Length);
    }
}

