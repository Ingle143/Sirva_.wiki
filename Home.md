
using System;
using System.IO;
using System.Text;
using System.Security.Cryptography;

public class EncryptDecryptManager
{
    // Encryption/Decryption Initialization Vector
    private readonly byte[] _initializationVector =
        { 80, 70, 60, 50, 40, 30, 20, 10 };

    // Define the TripleDES provider
    private readonly TripleDES _tripleDESProvider =
        TripleDES.Create();

    // Define the string handler
    private readonly UTF8Encoding _utf8Encoding = new();

    // Define the local property array
    private readonly byte[] _tripleDESKey;

    // Constructor
    public EncryptDecryptManager()
    {
        // Assign the defined key
        _tripleDESKey = CryptoHelper.DecryptTrippleDESKey(
            CryptoHelper.EncryptedKey);

        _tripleDESProvider.Mode = CipherMode.CBC;
        _tripleDESProvider.Padding = PaddingMode.PKCS7;
    }

    // 1. Encrypt byte array
    public byte[] Encrypt(byte[] input)
    {
        return Transform(
            input,
            _tripleDESProvider.CreateEncryptor(
                _tripleDESKey,
                _initializationVector));
    }

    // 2. Decrypt byte array
    public byte[] Decrypt(byte[] input)
    {
        return Transform(
            input,
            _tripleDESProvider.CreateDecryptor(
                _tripleDESKey,
                _initializationVector));
    }

    // 3. Encrypt string
    public string Encrypt(string text)
    {
        byte[] input = _utf8Encoding.GetBytes(text);

        byte[] output = Transform(
            input,
            _tripleDESProvider.CreateEncryptor(
                _tripleDESKey,
                _initializationVector));

        return Convert.ToBase64String(output);
    }

    // 4. Decrypt string
    public string Decrypt(string text)
    {
        try
        {
            byte[] input = Convert.FromBase64String(text);

            byte[] output = Transform(
                input,
                _tripleDESProvider.CreateDecryptor(
                    _tripleDESKey,
                    _initializationVector));

            return _utf8Encoding.GetString(output);
        }
        catch (Exception)
        {
            return text;
        }
    }

    // 5. Transform byte array
    private byte[] Transform(
        byte[] input,
        ICryptoTransform cryptoTransform)
    {
        using (cryptoTransform)
        using (MemoryStream memStream = new())
        {
            using (CryptoStream cryptStream = new(
                memStream,
                cryptoTransform,
                CryptoStreamMode.Write))
            {
                // Transform the bytes as requested
                cryptStream.Write(input, 0, input.Length);

                cryptStream.FlushFinalBlock();

                // Return the transformed byte array
                return memStream.ToArray();
            }
        }
    }
}