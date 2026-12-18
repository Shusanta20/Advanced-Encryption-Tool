# Advanced Encryption and Decryption Tool

A Python-based graphical cybersecurity application designed to secure sensitive text and files using modern authenticated encryption algorithms. The application provides confidentiality, data integrity verification and password-protected key management through a user-friendly graphical interface.

## Features

- AES-256-GCM encryption and decryption.
- ChaCha20-Poly1305 encryption and decryption.
- Text and file encryption.
- Secure 256-bit random key generation.
- Password-protected encryption keys.
- Scrypt-based key derivation.
- Automatic encryption algorithm detection.
- Ciphertext tampering detection.
- Support for multiple file formats.
- User-friendly graphical interface.
- Exception handling and input validation.

## Supported Encryption Algorithms

| Algorithm | Key Size | Cipher Type | Authentication |
|---|---|---|---|
| AES-256-GCM | 256-bit | Block Cipher | Yes |
| ChaCha20-Poly1305 | 256-bit | Stream Cipher | Yes |

## Technologies Used

- Python
- Tkinter
- Cryptography
- Scrypt
- Authenticated Encryption (AEAD)

## Security Mechanisms

- Cryptographically secure random key generation.
- Random 96-bit nonce generation.
- Authenticated encryption.
- Password-based key derivation.
- Data confidentiality and integrity verification.
- Unauthorized ciphertext modification detection.

## Applications

- Sensitive information protection.
- Secure file storage.
- Confidential message encryption.
- Cryptography demonstrations.
- Cybersecurity education and research.

## Future Enhancements

- Blowfish-CBC with HMAC-SHA256 authentication.
- Encryption algorithm performance comparison.
- Real-time file processing progress.
- Enhanced key management.
- Automatic filename and extension recovery.

## Disclaimer

This project is developed for educational and cybersecurity research purposes. It has not undergone an independent security audit.

## Author

**Shusanta Bargayary**

B.Tech in Computer Science and Engineering  
Central Institute of Technology, Kokrajhar

## License

MIT License
