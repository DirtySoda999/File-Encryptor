# File Encryptor

A comprehensive file encryption/decryption tool with multiple algorithms, key management, integrity verification, and secure deletion capabilities.

## Features

### 🔐 Encryption Algorithms
- **AES-GCM**: Symmetric encryption with authentication
- **RSA Hybrid**: Combines RSA public-key with AES for large files
- **Multiple KDF**: PBKDF2 and Scrypt key derivation functions

### 🛡️ Security Features
- **Authenticated Encryption**: Prevents tampering with GCM mode
- **Secure Key Derivation**: PBKDF2/Scrypt with high iteration counts
- **Random Salt/IV**: Unique for each encryption operation
- **Integrity Verification**: Built-in hash calculation
- **Secure Deletion**: Multi-pass overwriting with random data

### 📁 File Operations
- **Single File Encryption/Decryption**
- **Directory Encryption**: Compress and encrypt entire folders
- **Batch Processing**: Handle multiple files efficiently
- **Metadata Preservation**: Original filename and timestamps

### 🔑 Key Management
- **RSA Key Generation**: 2048/3072/4096-bit keys
- **Password Protection**: Secure private key storage
- **Key File Support**: PEM format for interoperability

## Installation

### Requirements
```bash
pip install cryptography
```

### Optional Dependencies
For directory encryption:
```bash
# Built-in tarfile module is used (no additional installation needed)
```

## Usage

### Basic File Encryption (AES)
```bash
# Encrypt a file
python file_encryptor.py --encrypt document.pdf --output document.pdf.enc

# Decrypt a file
python file_encryptor.py --decrypt document.pdf.enc --output document.pdf
```

### RSA Hybrid Encryption
```bash
# Generate RSA key pair
python file_encryptor.py --generate-keys --private-key private.pem --public-key public.pem

# Encrypt with public key
python file_encryptor.py --encrypt document.pdf --output document.pdf.enc --public-key public.pem

# Decrypt with private key
python file_encryptor.py --decrypt document.pdf.enc --output document.pdf --private-key private.pem
```

### Directory Encryption
```bash
# Encrypt entire directory
python file_encryptor.py --encrypt-dir /path/to/folder --output folder.enc

# Decrypt directory
python file_encryptor.py --decrypt-dir folder.enc --output /path/to/restored/folder
```

### File Integrity & Security
```bash
# Calculate file hash
python file_encryptor.py --hash document.pdf --hash-algorithm sha256

# Secure file deletion
python file_encryptor.py --secure-delete sensitive_file.txt --secure-delete-passes 5
```

## Command Line Options

### Main Operations
- `--encrypt FILE`: Encrypt a file
- `--decrypt FILE`: Decrypt a file
- `--encrypt-dir DIR`: Encrypt a directory
- `--decrypt-dir FILE`: Decrypt a directory archive
- `--generate-keys`: Generate RSA key pair
- `--hash FILE`: Calculate file hash
- `--secure-delete FILE`: Securely delete file

### Algorithm Options
- `--algorithm {aes,rsa-hybrid}`: Encryption algorithm (default: aes)
- `--kdf {pbkdf2,scrypt}`: Key derivation function (default: pbkdf2)
- `--hash-algorithm {md5,sha256,sha512}`: Hash algorithm (default: sha256)

### File Options
- `--output PATH`: Output file/directory path
- `--public-key FILE`: Public key file for RSA encryption
- `--private-key FILE`: Private key file for RSA decryption
- `--key-size {2048,3072,4096}`: RSA key size (default: 2048)

### Security Options
- `--secure-delete-passes N`: Number of secure deletion passes (default: 3)
- `--quiet`: Minimal output

## Examples

### Basic Encryption Workflow
```bash
# 1. Encrypt a document
python file_encryptor.py --encrypt report.docx
# Creates: report.docx.enc

# 2. Verify integrity
python file_encryptor.py --hash report.docx.enc

# 3. Decrypt the document
python file_encryptor.py --decrypt report.docx.enc
# Creates: report.docx
```

### Advanced RSA Workflow
```bash
# 1. Generate 4096-bit RSA keys
python file_encryptor.py --generate-keys --key-size 4096 --private-key rsa_private.pem --public-key rsa_public.pem

# 2. Encrypt large file with hybrid encryption
python file_encryptor.py --encrypt video.mp4 --algorithm rsa-hybrid --public-key rsa_public.pem

# 3. Decrypt with private key
python file_encryptor.py --decrypt video.mp4.enc --private-key rsa_private.pem
```

### Directory Backup Workflow
```bash
# 1. Encrypt project directory
python file_encryptor.py --encrypt-dir my_project --output project_backup.enc

# 2. Verify backup integrity
python file_encryptor.py --hash project_backup.enc --hash-algorithm sha512

# 3. Restore project
python file_encryptor.py --decrypt-dir project_backup.enc --output restored_project
```

### Secure File Handling
```bash
# 1. Create encrypted copy
python file_encryptor.py --encrypt sensitive.txt --output sensitive.txt.enc

# 2. Securely delete original
python file_encryptor.py --secure-delete sensitive.txt --secure-delete-passes 7

# 3. Work with encrypted version only
python file_encryptor.py --decrypt sensitive.txt.enc --output temp_work.txt
# ... do work ...
python file_encryptor.py --secure-delete temp_work.txt
```

## File Formats

### AES-GCM Format (SODAENC1)
```
[8 bytes] Header: "SODAENC1"
[4 bytes] Metadata length
[Variable] JSON metadata
[32 bytes] Salt
[16 bytes] IV
[Variable] Encrypted content
[16 bytes] Authentication tag
```

### RSA Hybrid Format (SODAENC2)
```
[8 bytes] Header: "SODAENC2"
[4 bytes] Metadata length
[Variable] JSON metadata
[4 bytes] Encrypted AES key length
[Variable] RSA-encrypted AES key
[16 bytes] IV
[Variable] AES-encrypted content
[16 bytes] Authentication tag
```

## Security Considerations

### Password Security
- Use strong, unique passwords for encryption
- Consider using passphrases with multiple words
- Store passwords securely (password managers)

### Key Management
- Protect private keys with strong passwords
- Store keys separately from encrypted data
- Regular key rotation for high-security environments
- Backup keys securely

### Operational Security
- Use secure deletion for temporary files
- Verify file integrity after encryption/decryption
- Test recovery procedures regularly
- Monitor for unauthorized access attempts

## Performance Tips

### Large Files
- RSA hybrid encryption is more efficient for large files
- Use SSD storage for better I/O performance
- Consider available RAM when processing very large files

### Batch Operations
- Process multiple files in sequence
- Use directory encryption for many small files
- Monitor disk space during operations

### Network Storage
- Encrypt locally before uploading to cloud
- Use integrity verification after network transfers
- Consider bandwidth limitations for large files

## Troubleshooting

### Common Issues

**"Invalid file format" error**
- File may be corrupted or not encrypted with this tool
- Check file header and size
- Verify file wasn't modified

**"Decryption failed" error**
- Incorrect password
- Wrong private key for RSA decryption
- File corruption during storage/transfer

**"Permission denied" error**
- Check file/directory permissions
- Ensure sufficient disk space
- Run with appropriate user privileges

**Memory issues with large files**
- Close other applications
- Use smaller chunk sizes
- Consider splitting very large files

### Recovery Options

**Forgotten password**
- No recovery possible for AES encryption
- Ensure password backup procedures

**Lost private key**
- No recovery possible for RSA-encrypted files
- Maintain secure key backups

**Corrupted encrypted file**
- Check file integrity with hash verification
- Restore from backup if available
- Partial recovery may be possible for directory archives

## Use Cases

### Personal Data Protection
- Encrypt sensitive documents before cloud storage
- Secure personal photos and videos
- Protect financial and legal documents

### Business Applications
- Secure file transfers between organizations
- Encrypt database backups
- Protect intellectual property
- Comply with data protection regulations

### Development & IT
- Secure configuration files with secrets
- Encrypt development databases
- Protect source code repositories
- Secure log files containing sensitive data

### Forensics & Security
- Secure evidence storage
- Protect investigation materials
- Create tamper-evident archives
- Secure communication of sensitive findings

## Advanced Features

### Custom Integration
The `FileEncryptor` class can be imported and used in other Python applications:

```python
from file_encryptor import FileEncryptor

encryptor = FileEncryptor()
success, message = encryptor.encrypt_file_aes_gcm(
    'input.txt', 'output.enc', 'password123'
)
```

### Batch Processing Script
```python
import os
from file_encryptor import FileEncryptor

encryptor = FileEncryptor()
password = "your_secure_password"

for filename in os.listdir('documents/'):
    if filename.endswith('.pdf'):
        input_path = f'documents/{filename}'
        output_path = f'encrypted/{filename}.enc'
        success, message = encryptor.encrypt_file_aes_gcm(
            input_path, output_path, password
        )
        print(f"{filename}: {message}")
```

## Legal and Compliance

### Export Restrictions
- Check local laws regarding encryption software
- Some countries restrict encryption exports
- Comply with organizational security policies

### Data Protection
- Encryption helps comply with GDPR, HIPAA, etc.
- Document encryption procedures
- Regular security audits recommended
- Train users on proper encryption practices

---

**Note**: This tool provides strong encryption when used properly, but security depends on proper key management, strong passwords, and secure operational practices. Always test recovery procedures and maintain secure backups of keys and passwords.