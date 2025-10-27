using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace PasswordHash
{
    /// <summary>
    /// Simple, extremely secure password hasher.
    /// Uses PBKDF2-SHA512 with 1,000,000 iterations and 32-byte salts.
    /// Just create one instance and use HashPassword() and VerifyPassword().
    /// </summary>
    public sealed class PasswordHasher : IPasswordHasher
    {
        private const int SaltSize = 32;      // 256-bit salt
        private const int HashSize = 64;      // 512-bit hash (SHA512)
        
        private readonly HashingOptions _options;

        /// <summary>
        /// Creates a new password hasher with maximum security defaults.
        /// </summary>
        public PasswordHasher() : this(HashingOptions.Default) { }

        /// <summary>
        /// Creates a new password hasher with custom options.
        /// </summary>
        public PasswordHasher(HashingOptions options)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
        }

        /// <inheritdoc />
        public string HashPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Password cannot be null or empty.", nameof(password));

            if (password.Length < 8)
                throw new ArgumentException("Password must be at least 8 characters.", nameof(password));

            // Generate secure random salt
            byte[] salt = new byte[SaltSize];
            RandomNumberGenerator.Fill(salt);

            // Hash with PBKDF2-SHA512
            using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, _options.Iterations, HashAlgorithmName.SHA512);
            byte[] hash = pbkdf2.GetBytes(HashSize);

            // Create payload: [iterations:4][salt:32][hash:64]
            byte[] payload = new byte[sizeof(int) + SaltSize + HashSize];
            int offset = 0;

            // Store iterations
            BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(offset, sizeof(int)), _options.Iterations);
            offset += sizeof(int);

            // Store salt
            salt.CopyTo(payload, offset);
            offset += SaltSize;

            // Store hash
            hash.CopyTo(payload, offset);

            // Clean up sensitive data
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(hash);

            return Convert.ToBase64String(payload);
        }

        /// <inheritdoc />
        public bool VerifyPassword(string password, string hashedPassword)
        {
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Password cannot be null or empty.", nameof(password));

            if (string.IsNullOrWhiteSpace(hashedPassword))
                throw new ArgumentException("Hashed password cannot be null or empty.", nameof(hashedPassword));

            try
            {
                // Decode the stored hash
                byte[] payload = Convert.FromBase64String(hashedPassword);
                
                // Validate payload size: [iterations:4][salt:32][hash:64]
                int expectedSize = sizeof(int) + SaltSize + HashSize;
                if (payload.Length != expectedSize)
                    return false;

                // Extract components
                int offset = 0;
                int iterations = BinaryPrimitives.ReadInt32BigEndian(payload.AsSpan(offset, sizeof(int)));
                offset += sizeof(int);

                byte[] salt = payload.AsSpan(offset, SaltSize).ToArray();
                offset += SaltSize;

                byte[] expectedHash = payload.AsSpan(offset, HashSize).ToArray();

                // Validate iterations (minimum security check)
                if (iterations < 100_000) // Basic minimum
                    return false;

                // Compute hash of provided password with stored salt and iterations
                using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA512);
                byte[] actualHash = pbkdf2.GetBytes(HashSize);

                // Timing-safe comparison
                bool isValid = CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);

                // Clean up sensitive data
                CryptographicOperations.ZeroMemory(salt);
                CryptographicOperations.ZeroMemory(expectedHash);
                CryptographicOperations.ZeroMemory(actualHash);

                return isValid;
            }
            catch
            {
                // Any error means invalid hash
                return false;
            }
        }
    }
}
