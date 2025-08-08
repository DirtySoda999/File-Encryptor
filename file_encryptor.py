#!/usr/bin/env python3
"""
Advanced File Encryptor
A comprehensive file encryption/decryption tool with multiple algorithms,
key management, integrity verification, and secure deletion.

Author: Sodamade Tools Collection
Version: 1.0.0
"""

import argparse
import os
import sys
import hashlib
import hmac
import secrets
import base64
import json
from pathlib import Path
from datetime import datetime
import getpass
import shutil
import tempfile
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

class FileEncryptor:
    """Advanced file encryption/decryption with multiple algorithms"""
    
    CHUNK_SIZE = 64 * 1024  # 64KB chunks
    SALT_SIZE = 32
    IV_SIZE = 16
    TAG_SIZE = 16
    
    def __init__(self):
        self.backend = default_backend()
        
    def generate_key_from_password(self, password, salt, algorithm='pbkdf2'):
        """Generate encryption key from password using KDF"""
        password_bytes = password.encode('utf-8')
        
        if algorithm == 'pbkdf2':
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=self.backend
            )
        elif algorithm == 'scrypt':
            kdf = Scrypt(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                n=2**14,
                r=8,
                p=1,
                backend=self.backend
            )
        else:
            raise ValueError(f"Unsupported KDF algorithm: {algorithm}")
            
        return kdf.derive(password_bytes)
        
    def encrypt_file_aes_gcm(self, input_file, output_file, password, kdf_algorithm='pbkdf2'):
        """Encrypt file using AES-GCM"""
        try:
            # Generate random salt and IV
            salt = secrets.token_bytes(self.SALT_SIZE)
            iv = secrets.token_bytes(self.IV_SIZE)
            
            # Derive key from password
            key = self.generate_key_from_password(password, salt, kdf_algorithm)
            
            # Create cipher
            cipher = Cipher(
                algorithms.AES(key),
                modes.GCM(iv),
                backend=self.backend
            )
            encryptor = cipher.encryptor()
            
            # Create metadata
            metadata = {
                'algorithm': 'AES-GCM',
                'kdf': kdf_algorithm,
                'timestamp': datetime.now().isoformat(),
                'original_name': os.path.basename(input_file)
            }
            
            with open(input_file, 'rb') as infile, open(output_file, 'wb') as outfile:
                # Write header
                header = b'SODAENC1'  # File format identifier
                outfile.write(header)
                
                # Write metadata length and metadata
                metadata_json = json.dumps(metadata).encode('utf-8')
                outfile.write(len(metadata_json).to_bytes(4, 'big'))
                outfile.write(metadata_json)
                
                # Write salt and IV
                outfile.write(salt)
                outfile.write(iv)
                
                # Encrypt file content
                while True:
                    chunk = infile.read(self.CHUNK_SIZE)
                    if not chunk:
                        break
                    encrypted_chunk = encryptor.update(chunk)
                    outfile.write(encrypted_chunk)
                    
                # Write authentication tag
                outfile.write(encryptor.finalize())
                outfile.write(encryptor.tag)
                
            return True, "File encrypted successfully"
            
        except Exception as e:
            return False, f"Encryption failed: {str(e)}"
            
    def decrypt_file_aes_gcm(self, input_file, output_file, password):
        """Decrypt file using AES-GCM"""
        try:
            with open(input_file, 'rb') as infile:
                # Read and verify header
                header = infile.read(8)
                if header != b'SODAENC1':
                    return False, "Invalid file format or corrupted file"
                    
                # Read metadata
                metadata_length = int.from_bytes(infile.read(4), 'big')
                metadata_json = infile.read(metadata_length)
                metadata = json.loads(metadata_json.decode('utf-8'))
                
                if metadata['algorithm'] != 'AES-GCM':
                    return False, f"Unsupported algorithm: {metadata['algorithm']}"
                    
                # Read salt and IV
                salt = infile.read(self.SALT_SIZE)
                iv = infile.read(self.IV_SIZE)
                
                # Derive key from password
                key = self.generate_key_from_password(
                    password, salt, metadata.get('kdf', 'pbkdf2')
                )
                
                # Read encrypted content and tag
                encrypted_content = infile.read()[:-self.TAG_SIZE]
                tag = infile.read(self.TAG_SIZE)
                
                # Create cipher for decryption
                cipher = Cipher(
                    algorithms.AES(key),
                    modes.GCM(iv, tag),
                    backend=self.backend
                )
                decryptor = cipher.decryptor()
                
                # Decrypt content
                with open(output_file, 'wb') as outfile:
                    # Process in chunks
                    for i in range(0, len(encrypted_content), self.CHUNK_SIZE):
                        chunk = encrypted_content[i:i + self.CHUNK_SIZE]
                        decrypted_chunk = decryptor.update(chunk)
                        outfile.write(decrypted_chunk)
                        
                    decryptor.finalize()
                    
            return True, f"File decrypted successfully. Original name: {metadata['original_name']}"
            
        except Exception as e:
            return False, f"Decryption failed: {str(e)}"
            
    def generate_rsa_keypair(self, key_size=2048):
        """Generate RSA key pair"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=self.backend
        )
        public_key = private_key.public_key()
        
        return private_key, public_key
        
    def save_rsa_keys(self, private_key, public_key, private_key_file, public_key_file, password=None):
        """Save RSA keys to files"""
        try:
            # Save private key
            if password:
                encryption_algorithm = serialization.BestAvailableEncryption(password.encode('utf-8'))
            else:
                encryption_algorithm = serialization.NoEncryption()
                
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=encryption_algorithm
            )
            
            with open(private_key_file, 'wb') as f:
                f.write(private_pem)
                
            # Save public key
            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            with open(public_key_file, 'wb') as f:
                f.write(public_pem)
                
            return True, "Keys saved successfully"
            
        except Exception as e:
            return False, f"Failed to save keys: {str(e)}"
            
    def load_rsa_private_key(self, key_file, password=None):
        """Load RSA private key from file"""
        try:
            with open(key_file, 'rb') as f:
                key_data = f.read()
                
            if password:
                password_bytes = password.encode('utf-8')
            else:
                password_bytes = None
                
            private_key = serialization.load_pem_private_key(
                key_data,
                password=password_bytes,
                backend=self.backend
            )
            
            return private_key, None
            
        except Exception as e:
            return None, f"Failed to load private key: {str(e)}"
            
    def load_rsa_public_key(self, key_file):
        """Load RSA public key from file"""
        try:
            with open(key_file, 'rb') as f:
                key_data = f.read()
                
            public_key = serialization.load_pem_public_key(
                key_data,
                backend=self.backend
            )
            
            return public_key, None
            
        except Exception as e:
            return None, f"Failed to load public key: {str(e)}"
            
    def encrypt_file_rsa_hybrid(self, input_file, output_file, public_key_file):
        """Encrypt file using RSA + AES hybrid encryption"""
        try:
            # Load public key
            public_key, error = self.load_rsa_public_key(public_key_file)
            if error:
                return False, error
                
            # Generate random AES key and IV
            aes_key = secrets.token_bytes(32)
            iv = secrets.token_bytes(self.IV_SIZE)
            
            # Encrypt AES key with RSA
            encrypted_aes_key = public_key.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # Create AES cipher
            cipher = Cipher(
                algorithms.AES(aes_key),
                modes.GCM(iv),
                backend=self.backend
            )
            encryptor = cipher.encryptor()
            
            # Create metadata
            metadata = {
                'algorithm': 'RSA-AES-HYBRID',
                'timestamp': datetime.now().isoformat(),
                'original_name': os.path.basename(input_file)
            }
            
            with open(input_file, 'rb') as infile, open(output_file, 'wb') as outfile:
                # Write header
                header = b'SODAENC2'  # Hybrid format identifier
                outfile.write(header)
                
                # Write metadata
                metadata_json = json.dumps(metadata).encode('utf-8')
                outfile.write(len(metadata_json).to_bytes(4, 'big'))
                outfile.write(metadata_json)
                
                # Write encrypted AES key length and key
                outfile.write(len(encrypted_aes_key).to_bytes(4, 'big'))
                outfile.write(encrypted_aes_key)
                
                # Write IV
                outfile.write(iv)
                
                # Encrypt file content
                while True:
                    chunk = infile.read(self.CHUNK_SIZE)
                    if not chunk:
                        break
                    encrypted_chunk = encryptor.update(chunk)
                    outfile.write(encrypted_chunk)
                    
                # Write authentication tag
                outfile.write(encryptor.finalize())
                outfile.write(encryptor.tag)
                
            return True, "File encrypted successfully with RSA hybrid encryption"
            
        except Exception as e:
            return False, f"Hybrid encryption failed: {str(e)}"
            
    def decrypt_file_rsa_hybrid(self, input_file, output_file, private_key_file, key_password=None):
        """Decrypt file using RSA + AES hybrid decryption"""
        try:
            # Load private key
            private_key, error = self.load_rsa_private_key(private_key_file, key_password)
            if error:
                return False, error
                
            with open(input_file, 'rb') as infile:
                # Read and verify header
                header = infile.read(8)
                if header != b'SODAENC2':
                    return False, "Invalid file format for hybrid encryption"
                    
                # Read metadata
                metadata_length = int.from_bytes(infile.read(4), 'big')
                metadata_json = infile.read(metadata_length)
                metadata = json.loads(metadata_json.decode('utf-8'))
                
                if metadata['algorithm'] != 'RSA-AES-HYBRID':
                    return False, f"Unsupported algorithm: {metadata['algorithm']}"
                    
                # Read encrypted AES key
                key_length = int.from_bytes(infile.read(4), 'big')
                encrypted_aes_key = infile.read(key_length)
                
                # Decrypt AES key with RSA
                aes_key = private_key.decrypt(
                    encrypted_aes_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                
                # Read IV
                iv = infile.read(self.IV_SIZE)
                
                # Read encrypted content and tag
                encrypted_content = infile.read()[:-self.TAG_SIZE]
                tag = infile.read(self.TAG_SIZE)
                
                # Create AES cipher for decryption
                cipher = Cipher(
                    algorithms.AES(aes_key),
                    modes.GCM(iv, tag),
                    backend=self.backend
                )
                decryptor = cipher.decryptor()
                
                # Decrypt content
                with open(output_file, 'wb') as outfile:
                    for i in range(0, len(encrypted_content), self.CHUNK_SIZE):
                        chunk = encrypted_content[i:i + self.CHUNK_SIZE]
                        decrypted_chunk = decryptor.update(chunk)
                        outfile.write(decrypted_chunk)
                        
                    decryptor.finalize()
                    
            return True, f"File decrypted successfully. Original name: {metadata['original_name']}"
            
        except Exception as e:
            return False, f"Hybrid decryption failed: {str(e)}"
            
    def calculate_file_hash(self, file_path, algorithm='sha256'):
        """Calculate file hash for integrity verification"""
        try:
            if algorithm == 'sha256':
                hasher = hashlib.sha256()
            elif algorithm == 'sha512':
                hasher = hashlib.sha512()
            elif algorithm == 'md5':
                hasher = hashlib.md5()
            else:
                raise ValueError(f"Unsupported hash algorithm: {algorithm}")
                
            with open(file_path, 'rb') as f:
                while True:
                    chunk = f.read(self.CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    
            return hasher.hexdigest(), None
            
        except Exception as e:
            return None, f"Hash calculation failed: {str(e)}"
            
    def secure_delete(self, file_path, passes=3):
        """Securely delete file by overwriting with random data"""
        try:
            if not os.path.exists(file_path):
                return False, "File does not exist"
                
            file_size = os.path.getsize(file_path)
            
            with open(file_path, 'r+b') as f:
                for pass_num in range(passes):
                    f.seek(0)
                    # Overwrite with random data
                    for _ in range(0, file_size, self.CHUNK_SIZE):
                        chunk_size = min(self.CHUNK_SIZE, file_size - f.tell())
                        if chunk_size <= 0:
                            break
                        random_data = secrets.token_bytes(chunk_size)
                        f.write(random_data)
                    f.flush()
                    os.fsync(f.fileno())
                    
            # Remove the file
            os.remove(file_path)
            
            return True, f"File securely deleted with {passes} passes"
            
        except Exception as e:
            return False, f"Secure deletion failed: {str(e)}"
            
    def encrypt_directory(self, input_dir, output_file, password, algorithm='aes'):
        """Encrypt entire directory into a single encrypted archive"""
        try:
            import tarfile
            
            # Create temporary tar file
            with tempfile.NamedTemporaryFile(delete=False, suffix='.tar') as temp_tar:
                temp_tar_path = temp_tar.name
                
            # Create tar archive
            with tarfile.open(temp_tar_path, 'w') as tar:
                for root, dirs, files in os.walk(input_dir):
                    for file in files:
                        file_path = os.path.join(root, file)
                        arcname = os.path.relpath(file_path, input_dir)
                        tar.add(file_path, arcname=arcname)
                        
            # Encrypt the tar file
            if algorithm == 'aes':
                success, message = self.encrypt_file_aes_gcm(temp_tar_path, output_file, password)
            else:
                success, message = False, f"Unsupported algorithm for directory encryption: {algorithm}"
                
            # Clean up temporary file
            os.unlink(temp_tar_path)
            
            return success, message
            
        except Exception as e:
            return False, f"Directory encryption failed: {str(e)}"
            
    def decrypt_directory(self, input_file, output_dir, password):
        """Decrypt directory archive"""
        try:
            import tarfile
            
            # Create temporary file for decrypted tar
            with tempfile.NamedTemporaryFile(delete=False, suffix='.tar') as temp_tar:
                temp_tar_path = temp_tar.name
                
            # Decrypt the file
            success, message = self.decrypt_file_aes_gcm(input_file, temp_tar_path, password)
            if not success:
                os.unlink(temp_tar_path)
                return False, message
                
            # Extract tar archive
            os.makedirs(output_dir, exist_ok=True)
            with tarfile.open(temp_tar_path, 'r') as tar:
                tar.extractall(path=output_dir)
                
            # Clean up temporary file
            os.unlink(temp_tar_path)
            
            return True, "Directory decrypted successfully"
            
        except Exception as e:
            return False, f"Directory decryption failed: {str(e)}"

def get_password(prompt="Enter password: ", confirm=False):
    """Securely get password from user"""
    password = getpass.getpass(prompt)
    
    if confirm:
        confirm_password = getpass.getpass("Confirm password: ")
        if password != confirm_password:
            print("❌ Passwords do not match")
            return None
            
    return password

def main():
    parser = argparse.ArgumentParser(
        description="Advanced File Encryptor with multiple algorithms",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Encrypt file with password
  python file_encryptor.py --encrypt document.pdf --output document.pdf.enc
  
  # Decrypt file
  python file_encryptor.py --decrypt document.pdf.enc --output document.pdf
  
  # Generate RSA key pair
  python file_encryptor.py --generate-keys --private-key private.pem --public-key public.pem
  
  # Encrypt with RSA hybrid
  python file_encryptor.py --encrypt document.pdf --output document.pdf.enc --public-key public.pem
  
  # Decrypt with RSA hybrid
  python file_encryptor.py --decrypt document.pdf.enc --output document.pdf --private-key private.pem
  
  # Encrypt directory
  python file_encryptor.py --encrypt-dir /path/to/folder --output folder.enc
  
  # Calculate file hash
  python file_encryptor.py --hash document.pdf --algorithm sha256
        """
    )
    
    # Main operations
    operation_group = parser.add_mutually_exclusive_group(required=True)
    operation_group.add_argument('--encrypt', help='File to encrypt')
    operation_group.add_argument('--decrypt', help='File to decrypt')
    operation_group.add_argument('--encrypt-dir', help='Directory to encrypt')
    operation_group.add_argument('--decrypt-dir', help='Encrypted directory file to decrypt')
    operation_group.add_argument('--generate-keys', action='store_true', help='Generate RSA key pair')
    operation_group.add_argument('--hash', help='Calculate file hash')
    operation_group.add_argument('--secure-delete', help='Securely delete file')
    
    # File options
    parser.add_argument('--output', help='Output file/directory path')
    parser.add_argument('--algorithm', choices=['aes', 'rsa-hybrid'], default='aes',
                       help='Encryption algorithm (default: aes)')
    parser.add_argument('--kdf', choices=['pbkdf2', 'scrypt'], default='pbkdf2',
                       help='Key derivation function (default: pbkdf2)')
    
    # RSA key options
    parser.add_argument('--public-key', help='Public key file for RSA encryption')
    parser.add_argument('--private-key', help='Private key file for RSA decryption')
    parser.add_argument('--key-size', type=int, default=2048, choices=[2048, 3072, 4096],
                       help='RSA key size (default: 2048)')
    
    # Hash options
    parser.add_argument('--hash-algorithm', choices=['md5', 'sha256', 'sha512'], default='sha256',
                       help='Hash algorithm (default: sha256)')
    
    # Security options
    parser.add_argument('--secure-delete-passes', type=int, default=3,
                       help='Number of secure deletion passes (default: 3)')
    
    # Other options
    parser.add_argument('--quiet', action='store_true', help='Minimal output')
    
    args = parser.parse_args()
    
    encryptor = FileEncryptor()
    
    try:
        # Generate RSA keys
        if args.generate_keys:
            if not args.private_key or not args.public_key:
                print("❌ Both --private-key and --public-key must be specified")
                sys.exit(1)
                
            if not args.quiet:
                print(f"🔑 Generating {args.key_size}-bit RSA key pair...")
                
            private_key, public_key = encryptor.generate_rsa_keypair(args.key_size)
            
            # Get password for private key protection
            key_password = get_password("Enter password to protect private key (or press Enter for no password): ")
            if key_password == "":
                key_password = None
                
            success, message = encryptor.save_rsa_keys(
                private_key, public_key, args.private_key, args.public_key, key_password
            )
            
            if success:
                print(f"✅ {message}")
                print(f"Private key: {args.private_key}")
                print(f"Public key: {args.public_key}")
            else:
                print(f"❌ {message}")
                sys.exit(1)
                
        # File encryption
        elif args.encrypt:
            if not os.path.exists(args.encrypt):
                print(f"❌ Input file not found: {args.encrypt}")
                sys.exit(1)
                
            if not args.output:
                args.output = args.encrypt + '.enc'
                
            if args.algorithm == 'aes':
                password = get_password("Enter encryption password: ", confirm=True)
                if not password:
                    sys.exit(1)
                    
                if not args.quiet:
                    print(f"🔒 Encrypting {args.encrypt} with AES-GCM...")
                    
                success, message = encryptor.encrypt_file_aes_gcm(
                    args.encrypt, args.output, password, args.kdf
                )
                
            elif args.algorithm == 'rsa-hybrid':
                if not args.public_key:
                    print("❌ Public key file required for RSA hybrid encryption")
                    sys.exit(1)
                    
                if not os.path.exists(args.public_key):
                    print(f"❌ Public key file not found: {args.public_key}")
                    sys.exit(1)
                    
                if not args.quiet:
                    print(f"🔒 Encrypting {args.encrypt} with RSA hybrid encryption...")
                    
                success, message = encryptor.encrypt_file_rsa_hybrid(
                    args.encrypt, args.output, args.public_key
                )
                
            if success:
                print(f"✅ {message}")
                print(f"Encrypted file: {args.output}")
                
                # Calculate hash of encrypted file
                hash_value, hash_error = encryptor.calculate_file_hash(args.output)
                if hash_value:
                    print(f"SHA256 hash: {hash_value}")
            else:
                print(f"❌ {message}")
                sys.exit(1)
                
        # File decryption
        elif args.decrypt:
            if not os.path.exists(args.decrypt):
                print(f"❌ Input file not found: {args.decrypt}")
                sys.exit(1)
                
            if not args.output:
                # Try to remove .enc extension
                if args.decrypt.endswith('.enc'):
                    args.output = args.decrypt[:-4]
                else:
                    args.output = args.decrypt + '.dec'
                    
            # Determine encryption type by reading header
            with open(args.decrypt, 'rb') as f:
                header = f.read(8)
                
            if header == b'SODAENC1':
                # AES-GCM encryption
                password = get_password("Enter decryption password: ")
                if not password:
                    sys.exit(1)
                    
                if not args.quiet:
                    print(f"🔓 Decrypting {args.decrypt} with AES-GCM...")
                    
                success, message = encryptor.decrypt_file_aes_gcm(
                    args.decrypt, args.output, password
                )
                
            elif header == b'SODAENC2':
                # RSA hybrid encryption
                if not args.private_key:
                    print("❌ Private key file required for RSA hybrid decryption")
                    sys.exit(1)
                    
                if not os.path.exists(args.private_key):
                    print(f"❌ Private key file not found: {args.private_key}")
                    sys.exit(1)
                    
                key_password = get_password("Enter private key password (or press Enter if no password): ")
                if key_password == "":
                    key_password = None
                    
                if not args.quiet:
                    print(f"🔓 Decrypting {args.decrypt} with RSA hybrid decryption...")
                    
                success, message = encryptor.decrypt_file_rsa_hybrid(
                    args.decrypt, args.output, args.private_key, key_password
                )
                
            else:
                print("❌ Unrecognized file format")
                sys.exit(1)
                
            if success:
                print(f"✅ {message}")
                print(f"Decrypted file: {args.output}")
            else:
                print(f"❌ {message}")
                sys.exit(1)
                
        # Directory encryption
        elif args.encrypt_dir:
            if not os.path.exists(args.encrypt_dir):
                print(f"❌ Input directory not found: {args.encrypt_dir}")
                sys.exit(1)
                
            if not args.output:
                args.output = args.encrypt_dir + '.enc'
                
            password = get_password("Enter encryption password: ", confirm=True)
            if not password:
                sys.exit(1)
                
            if not args.quiet:
                print(f"🔒 Encrypting directory {args.encrypt_dir}...")
                
            success, message = encryptor.encrypt_directory(
                args.encrypt_dir, args.output, password
            )
            
            if success:
                print(f"✅ {message}")
                print(f"Encrypted archive: {args.output}")
            else:
                print(f"❌ {message}")
                sys.exit(1)
                
        # Directory decryption
        elif args.decrypt_dir:
            if not os.path.exists(args.decrypt_dir):
                print(f"❌ Input file not found: {args.decrypt_dir}")
                sys.exit(1)
                
            if not args.output:
                # Remove .enc extension if present
                if args.decrypt_dir.endswith('.enc'):
                    args.output = args.decrypt_dir[:-4]
                else:
                    args.output = args.decrypt_dir + '_decrypted'
                    
            password = get_password("Enter decryption password: ")
            if not password:
                sys.exit(1)
                
            if not args.quiet:
                print(f"🔓 Decrypting directory archive {args.decrypt_dir}...")
                
            success, message = encryptor.decrypt_directory(
                args.decrypt_dir, args.output, password
            )
            
            if success:
                print(f"✅ {message}")
                print(f"Decrypted directory: {args.output}")
            else:
                print(f"❌ {message}")
                sys.exit(1)
                
        # File hash calculation
        elif args.hash:
            if not os.path.exists(args.hash):
                print(f"❌ File not found: {args.hash}")
                sys.exit(1)
                
            if not args.quiet:
                print(f"🔍 Calculating {args.hash_algorithm.upper()} hash...")
                
            hash_value, error = encryptor.calculate_file_hash(args.hash, args.hash_algorithm)
            
            if hash_value:
                print(f"File: {args.hash}")
                print(f"{args.hash_algorithm.upper()}: {hash_value}")
            else:
                print(f"❌ {error}")
                sys.exit(1)
                
        # Secure file deletion
        elif args.secure_delete:
            if not os.path.exists(args.secure_delete):
                print(f"❌ File not found: {args.secure_delete}")
                sys.exit(1)
                
            # Confirm deletion
            response = input(f"⚠️  This will permanently delete '{args.secure_delete}'. Continue? (y/N): ")
            if response.lower() != 'y':
                print("Deletion cancelled")
                sys.exit(0)
                
            if not args.quiet:
                print(f"🗑️  Securely deleting {args.secure_delete}...")
                
            success, message = encryptor.secure_delete(
                args.secure_delete, args.secure_delete_passes
            )
            
            if success:
                print(f"✅ {message}")
            else:
                print(f"❌ {message}")
                sys.exit(1)
                
    except KeyboardInterrupt:
        print("\n⏹️  Operation interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Unexpected error: {str(e)}")
        sys.exit(1)

if __name__ == '__main__':
    main()