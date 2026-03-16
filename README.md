# filecrypt
Simple file encryption with PBKDF2 key derivation and integrity verification.
```bash
python filecrypt.py encrypt secret.txt -o secret.txt.enc
python filecrypt.py decrypt secret.txt.enc -o secret.txt
```
⚠️ Educational — use GPG/age for production encryption.

## Zero dependencies. Python 3.6+.
