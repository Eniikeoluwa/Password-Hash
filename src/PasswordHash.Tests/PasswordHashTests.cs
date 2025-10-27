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
        // Arrange
        const string password = "StrongPassword!123";

        // Act
        string hashOne = _hasher.HashPassword(password);
        string hashTwo = _hasher.HashPassword(password);

        // Assert
        Assert.NotEqual(hashOne, hashTwo);
    }

    [Fact]
    public void VerifyPassword_ReturnsTrueForMatchingPassword()
    {
        // Arrange
        const string password = "MatchingPassword!123";
        string hashedPassword = _hasher.HashPassword(password);

        // Act
        bool result = _hasher.VerifyPassword(password, hashedPassword);

        // Assert
        Assert.True(result);
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForIncorrectPassword()
    {
        // Arrange
        string hashedPassword = _hasher.HashPassword("CorrectPassword!123");

        // Act
        bool result = _hasher.VerifyPassword("WrongPassword!456", hashedPassword);

        // Assert
        Assert.False(result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void HashPassword_ThrowsForNullOrEmpty(string? password)
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => _hasher.HashPassword(password!));
    }

    [Theory]
    [InlineData("short")]   // 5 chars
    [InlineData("1234567")] // 7 chars
    public void HashPassword_ThrowsForTooShort(string password)
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => _hasher.HashPassword(password));
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForTamperedHash()
    {
        // Arrange
        string hashedPassword = _hasher.HashPassword("TamperTest!123");
        byte[] payload = Convert.FromBase64String(hashedPassword);
        payload[^1] ^= 0xFF; // Corrupt last byte
        string tampered = Convert.ToBase64String(payload);

        // Act
        bool result = _hasher.VerifyPassword("TamperTest!123", tampered);

        // Assert
        Assert.False(result);
    }

    [Fact]
    public void HashPassword_UsesCustomIterations()
    {
        // Arrange
        var customOptions = new HashingOptions { Iterations = 800_000 };
        var customHasher = new PasswordHasher(customOptions);

        // Act
        string hash = customHasher.HashPassword("CustomTest!123");
        byte[] payload = Convert.FromBase64String(hash);
        int iterations = BinaryPrimitives.ReadInt32BigEndian(payload.AsSpan(0, 4));

        // Assert
        Assert.Equal(800_000, iterations);
    }

    [Fact]
    public void HashingOptions_PresetConfigurations()
    {
        // Test different presets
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
        // Act
        bool result = _hasher.VerifyPassword("password123", "not-valid-base64!");

        // Assert
        Assert.False(result);
    }

    [Fact]
    public void VerifyPassword_ReturnsFalseForWrongSize()
    {
        // Arrange
        byte[] wrongSize = new byte[50]; // Should be 100 bytes total
        string invalidHash = Convert.ToBase64String(wrongSize);

        // Act
        bool result = _hasher.VerifyPassword("password123", invalidHash);

        // Assert
        Assert.False(result);
    }

    [Fact]
    public void HashPassword_PerformanceCheck()
    {
        // Arrange
        const string password = "PerformanceTest!123";
        var stopwatch = Stopwatch.StartNew();

        // Act
        string hash = _hasher.HashPassword(password);
        stopwatch.Stop();

        // Assert
        Assert.NotEmpty(hash);
        // Should take time for security but not too long
        Assert.True(stopwatch.ElapsedMilliseconds > 50);
        Assert.True(stopwatch.ElapsedMilliseconds < 10000);
    }

    [Fact]
    public void HashPassword_ProducesCorrectFormat()
    {
        // Act
        string hash = _hasher.HashPassword("FormatTest!123");
        byte[] payload = Convert.FromBase64String(hash);

        // Assert - Should be [iterations:4][salt:32][hash:64] = 100 bytes
        Assert.Equal(100, payload.Length);
    }
}

