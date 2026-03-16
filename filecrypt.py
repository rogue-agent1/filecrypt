#!/usr/bin/env python3
"""filecrypt - Simple file encryption using XOR + PBKDF2."""
import hashlib, os, argparse, sys, getpass, struct

def derive_key(password, salt, iterations=100000, key_len=32):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations, key_len)

def xor_crypt(data, key):
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))

MAGIC = b'FCRYPT01'

def encrypt_file(inpath, outpath, password):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    with open(inpath, 'rb') as f: plaintext = f.read()
    checksum = hashlib.sha256(plaintext).digest()[:8]
    ciphertext = xor_crypt(plaintext, key)
    with open(outpath, 'wb') as f:
        f.write(MAGIC + salt + checksum + struct.pack('>Q', len(plaintext)) + ciphertext)
    return len(plaintext)

def decrypt_file(inpath, outpath, password):
    with open(inpath, 'rb') as f: data = f.read()
    if not data.startswith(MAGIC):
        print("Error: not an encrypted file", file=sys.stderr); sys.exit(1)
    salt = data[8:24]
    checksum = data[24:32]
    size = struct.unpack('>Q', data[32:40])[0]
    ciphertext = data[40:]
    key = derive_key(password, salt)
    plaintext = xor_crypt(ciphertext, key)[:size]
    if hashlib.sha256(plaintext).digest()[:8] != checksum:
        print("Error: wrong password or corrupted file", file=sys.stderr); sys.exit(1)
    with open(outpath, 'wb') as f: f.write(plaintext)
    return size

def main():
    p = argparse.ArgumentParser(description='Simple file encryption')
    sub = p.add_subparsers(dest='cmd')
    
    enc = sub.add_parser('encrypt', help='Encrypt file')
    enc.add_argument('input')
    enc.add_argument('-o', '--output', help='Output file (default: input.enc)')
    enc.add_argument('-p', '--password', help='Password (prompted if omitted)')
    
    dec = sub.add_parser('decrypt', help='Decrypt file')
    dec.add_argument('input')
    dec.add_argument('-o', '--output', help='Output file')
    dec.add_argument('-p', '--password')
    
    args = p.parse_args()
    if not args.cmd: p.print_help(); return
    
    password = args.password or getpass.getpass('Password: ')
    
    if args.cmd == 'encrypt':
        outpath = args.output or args.input + '.enc'
        size = encrypt_file(args.input, outpath, password)
        print(f"Encrypted {size:,} bytes → {outpath}")
    elif args.cmd == 'decrypt':
        outpath = args.output or (args.input[:-4] if args.input.endswith('.enc') else args.input + '.dec')
        size = decrypt_file(args.input, outpath, password)
        print(f"Decrypted {size:,} bytes → {outpath}")

if __name__ == '__main__':
    main()
