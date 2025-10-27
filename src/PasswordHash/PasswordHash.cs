using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace PasswordHash
{
    public sealed class PasswordHasher : IPasswordHasher
    {
        private const int SaltSize = 32;
        private const int HashSize = 64;
        private readonly HashingOptions _options;
        public PasswordHasher() : this(HashingOptions.Default) { }
        public PasswordHasher(HashingOptions options)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
        }

        public string HashPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Password cannot be null or empty.", nameof(password));

            if (password.Length < 8)
                throw new ArgumentException("Password must be at least 8 characters.", nameof(password));

            byte[] salt = new byte[SaltSize];
            RandomNumberGenerator.Fill(salt);

            using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, _options.Iterations, HashAlgorithmName.SHA512);
            byte[] hash = pbkdf2.GetBytes(HashSize);

            byte[] payload = new byte[sizeof(int) + SaltSize + HashSize];
            int offset = 0;

            BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(offset, sizeof(int)), _options.Iterations);
            offset += sizeof(int);

            salt.CopyTo(payload, offset);
            offset += SaltSize;

            hash.CopyTo(payload, offset);

            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(hash);

            return Convert.ToBase64String(payload);
        }

        public bool VerifyPassword(string password, string hashedPassword)
        {
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Password cannot be null or empty.", nameof(password));

            if (string.IsNullOrWhiteSpace(hashedPassword))
                throw new ArgumentException("Hashed password cannot be null or empty.", nameof(hashedPassword));

            try
            {
                byte[] payload = Convert.FromBase64String(hashedPassword);

                int expectedSize = sizeof(int) + SaltSize + HashSize;
                if (payload.Length != expectedSize)
                    return false;

                int offset = 0;
                int iterations = BinaryPrimitives.ReadInt32BigEndian(payload.AsSpan(offset, sizeof(int)));
                offset += sizeof(int);

                byte[] salt = payload.AsSpan(offset, SaltSize).ToArray();
                offset += SaltSize;

                byte[] expectedHash = payload.AsSpan(offset, HashSize).ToArray();

                if (iterations < 100_000) 
                    return false;

                using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA512);
                byte[] actualHash = pbkdf2.GetBytes(HashSize);

                bool isValid = CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);

                CryptographicOperations.ZeroMemory(salt);
                CryptographicOperations.ZeroMemory(expectedHash);
                CryptographicOperations.ZeroMemory(actualHash);

                return isValid;
            }
            catch
            {
                return false;
            }
        }
    }
}
