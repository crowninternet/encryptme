# Military-Grade Encryption Tool

A secure, client-side encryption tool that uses military-grade AES-256-GCM encryption with PBKDF2 key derivation. This tool allows users to encrypt sensitive text with a password and decrypt it later using the same password.

## 🔐 Security Features

### Military-Grade Encryption
- **AES-256-GCM**: Advanced Encryption Standard with 256-bit keys using Galois/Counter Mode
- **PBKDF2 Key Derivation**: Password-Based Key Derivation Function 2 with 100,000 iterations
- **SHA-256 Hashing**: Secure Hash Algorithm for key derivation
- **Cryptographically Secure Random**: Uses `crypto.getRandomValues()` for salt and IV generation

### Security Guarantees
- **Authenticated Encryption**: GCM mode provides both confidentiality and authenticity
- **Salt Protection**: Unique salt per encryption prevents rainbow table attacks
- **High Iteration Count**: 100,000 PBKDF2 iterations make brute force attacks computationally expensive
- **Client-Side Only**: All encryption/decryption happens locally - no data leaves your browser

## 🚀 Features

- **Simple Interface**: Clean, intuitive design for easy use
- **Responsive Design**: Works on desktop, tablet, and mobile devices
- **Copy to Clipboard**: One-click copying of encrypted/decrypted text
- **Password Visibility Toggle**: Show/hide password as needed
- **Error Handling**: Comprehensive error messages and validation
- **Loading Indicators**: Visual feedback during encryption/decryption
- **Modern UI**: Beautiful gradient design with smooth animations

## 🛡️ How It Works

### Encryption Process
1. User enters text and password
2. System generates cryptographically secure random salt and IV
3. Password is derived into a 256-bit AES key using PBKDF2 with 100,000 iterations
4. Text is encrypted using AES-256-GCM with the derived key and IV
5. Salt, IV, and encrypted data are combined and encoded as Base64
6. Result is displayed and can be copied to clipboard

### Decryption Process
1. User enters encrypted text and password
2. Base64 data is decoded and split into salt, IV, and encrypted data
3. Password is derived into the same 256-bit AES key using the stored salt
4. Encrypted data is decrypted using AES-256-GCM with the key and IV
5. Original text is recovered and displayed

## 📱 Browser Compatibility

This tool requires modern browsers that support the Web Crypto API:
- Chrome 37+
- Firefox 34+
- Safari 7+
- Edge 12+

## 🔧 Installation & Usage

1. **Download/Clone** the repository
2. **Open** `index.html` in a modern web browser
3. **Enter text** to encrypt and a strong password (8+ characters)
4. **Click "Encrypt Text"** to generate encrypted data
5. **Copy the encrypted text** and store it securely
6. **Paste encrypted text** later with the same password to decrypt

## ⚠️ Security Considerations

### Best Practices
- **Use Strong Passwords**: Minimum 8 characters with mixed case, numbers, and symbols
- **Store Passwords Securely**: Never share or store passwords in plain text
- **Verify Recipients**: Ensure encrypted data is sent to intended recipients
- **Use HTTPS**: Always use this tool over secure connections when possible

### Limitations
- **Password Recovery**: Lost passwords cannot be recovered - the data is permanently inaccessible
- **Browser Security**: Encryption strength depends on browser implementation
- **Client-Side Only**: No server-side backup or recovery mechanisms

## 🔍 Technical Details

### Encryption Algorithm
- **Cipher**: AES-256-GCM
- **Key Length**: 256 bits
- **IV Length**: 96 bits (12 bytes)
- **Salt Length**: 128 bits (16 bytes)
- **Key Derivation**: PBKDF2 with SHA-256, 100,000 iterations

### Data Format
The encrypted output contains (in order):
1. **Salt** (16 bytes) - Random salt for key derivation
2. **IV** (12 bytes) - Initialization vector for GCM mode
3. **Encrypted Data** (variable) - AES-256-GCM encrypted text + authentication tag
4. **Base64 Encoding** - All data encoded for safe text transmission

## 🛠️ Development

### File Structure
```
encryptme/
├── index.html          # Main HTML file
├── styles.css          # CSS styling and responsive design
├── script.js           # JavaScript encryption logic
└── README.md           # This documentation
```

### Key Functions
- `encryptText()` - Handles the encryption process
- `decryptText()` - Handles the decryption process
- `deriveKey()` - PBKDF2 key derivation
- `generateSalt()` - Cryptographically secure salt generation
- `generateIV()` - Cryptographically secure IV generation

## 📄 License

This project is provided as-is for educational and personal use. Please ensure compliance with your local laws regarding encryption software.

## 🤝 Contributing

Contributions are welcome! Please ensure any changes maintain the security standards and add appropriate tests.

---

**⚠️ Disclaimer**: While this tool uses military-grade encryption algorithms, the overall security depends on proper implementation, secure password practices, and the security of the browser environment. Use at your own discretion for sensitive data.
