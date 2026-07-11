"""
Modern symmetric encryption algorithms for CryptoTool.
Uses pycryptodome for secure implementations.
"""
import os
import base64

from Crypto.Cipher import AES, DES, DES3, Blowfish, ChaCha20, ARC4
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2

try:
    from Crypto.Cipher import IDEA
except ImportError:
    IDEA = None

try:
    from Crypto.Cipher import Salsa20 as _Salsa20
except ImportError:
    _Salsa20 = None


def _derive_key(password: str, length: int, salt: bytes = None) -> tuple:
    """Derive a key from a password using PBKDF2."""
    if salt is None:
        salt = get_random_bytes(16)
    key = PBKDF2(password.encode(), salt, dkLen=length, count=200_000)
    return key, salt


def _get_cipher(name: str, key: bytes, iv: bytes = None, mode_str: str = 'CBC'):
    """Factory for symmetric ciphers."""
    name = name.upper()
    if name in ('AES-128', 'AES-192', 'AES-256', 'AES'):
        bs = AES.block_size
        if mode_str == 'ECB':
            return AES.new(key, AES.MODE_ECB)
        elif mode_str == 'GCM':
            return AES.new(key, AES.MODE_GCM, nonce=iv[:12] if iv else get_random_bytes(12))
        elif mode_str == 'CFB':
            return AES.new(key, AES.MODE_CFB, iv=iv[:bs] if iv else get_random_bytes(bs))
        elif mode_str == 'OFB':
            return AES.new(key, AES.MODE_OFB, iv=iv[:bs] if iv else get_random_bytes(bs))
        else:
            return AES.new(key, AES.MODE_CBC, iv=iv[:bs] if iv else get_random_bytes(bs))
    elif name == 'DES':
        if mode_str == 'ECB':
            return DES.new(key, DES.MODE_ECB)
        else:
            return DES.new(key, DES.MODE_CBC, iv=iv[:8] if iv else get_random_bytes(8))
    elif name in ('TRIPLE DES', '3DES', 'DES3'):
        if mode_str == 'ECB':
            return DES3.new(key, DES3.MODE_ECB)
        else:
            return DES3.new(key, DES3.MODE_CBC, iv=iv[:8] if iv else get_random_bytes(8))
    elif name == 'BLOWFISH':
        if mode_str == 'ECB':
            return Blowfish.new(key, Blowfish.MODE_ECB)
        else:
            return Blowfish.new(key, Blowfish.MODE_CBC, iv=iv[:8] if iv else get_random_bytes(8))
    else:
        raise ValueError(f"Unsupported cipher: {name}")


class ModernSymmetric:
    """Handler for modern symmetric encryption algorithms."""

    CIPHER_INFO = {
        'AES-128': {'key_len': 16, 'block_size': 16},
        'AES-192': {'key_len': 24, 'block_size': 16},
        'AES-256': {'key_len': 32, 'block_size': 16},
        'DES': {'key_len': 8, 'block_size': 8},
        'TRIPLE DES': {'key_len': 24, 'block_size': 8},
        'BLOWFISH': {'key_len': 16, 'block_size': 8},
    }

    @staticmethod
    def encrypt(plaintext: str, algorithm: str = 'AES-256', password: str = '',
                mode: str = 'CBC', iv_hex: str = '') -> str:
        alg = algorithm.upper().replace('-', '-').replace(' ', ' ')
        if alg not in ModernSymmetric.CIPHER_INFO:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        info = ModernSymmetric.CIPHER_INFO[alg]
        key, salt = _derive_key(password, info['key_len'])
        iv = bytes.fromhex(iv_hex) if iv_hex else get_random_bytes(info['block_size'])
        cipher = _get_cipher(alg, key, iv, mode)
        data = plaintext.encode('utf-8')
        if mode == 'ECB':
            ct = cipher.encrypt(pad(data, info['block_size']))
        elif mode == 'GCM':
            ct, tag = cipher.encrypt_and_digest(data)
            return base64.b64encode(salt + cipher.nonce + tag + ct).decode()
        else:
            ct = cipher.encrypt(pad(data, info['block_size']))
        return base64.b64encode(salt + iv + ct).decode()

    @staticmethod
    def decrypt(ciphertext: str, algorithm: str = 'AES-256', password: str = '',
                mode: str = 'CBC') -> str:
        alg = algorithm.upper()
        if alg not in ModernSymmetric.CIPHER_INFO:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        info = ModernSymmetric.CIPHER_INFO[alg]
        raw = base64.b64decode(ciphertext)
        if mode == 'GCM':
            salt, nonce, tag, ct = raw[:16], raw[16:28], raw[28:44], raw[44:]
            key, _ = _derive_key(password, info['key_len'], salt)
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            pt = cipher.decrypt_and_verify(ct, tag)
        else:
            salt, iv, ct = raw[:16], raw[16:16 + info['block_size']], raw[16 + info['block_size']:]
            key, _ = _derive_key(password, info['key_len'], salt)
            cipher = _get_cipher(alg, key, iv, mode)
            pt = unpad(cipher.decrypt(ct), info['block_size'])
        return pt.decode('utf-8')

    @staticmethod
    def encrypt_chacha20(plaintext: str, key_hex: str = '') -> str:
        key = bytes.fromhex(key_hex) if key_hex else get_random_bytes(32)
        nonce = get_random_bytes(12)
        cipher = ChaCha20.new(key=key, nonce=nonce)
        ct = cipher.encrypt(plaintext.encode('utf-8'))
        return base64.b64encode(key + nonce + ct).decode()

    @staticmethod
    def decrypt_chacha20(ciphertext: str) -> str:
        raw = base64.b64decode(ciphertext)
        key, nonce, ct = raw[:32], raw[32:44], raw[44:]
        cipher = ChaCha20.new(key=key, nonce=nonce)
        return cipher.decrypt(ct).decode('utf-8')

    @staticmethod
    def encrypt_salsa20(plaintext: str, key_hex: str = '') -> str:
        if _Salsa20 is None:
            raise ImportError("Salsa20 not available in this pycryptodome build")
        key = bytes.fromhex(key_hex) if key_hex else get_random_bytes(32)
        cipher = _Salsa20.new(key=key)
        ct = cipher.encrypt(plaintext.encode('utf-8'))
        return base64.b64encode(key + cipher.nonce + ct).decode()

    @staticmethod
    def decrypt_salsa20(ciphertext: str) -> str:
        if _Salsa20 is None:
            raise ImportError("Salsa20 not available in this pycryptodome build")
        raw = base64.b64decode(ciphertext)
        key, nonce, ct = raw[:32], raw[32:40], raw[40:]
        cipher = _Salsa20.new(key=key, nonce=nonce)
        return cipher.decrypt(ct).decode('utf-8')

    @staticmethod
    def encrypt_rc4(plaintext: str, key_hex: str = '') -> str:
        key = bytes.fromhex(key_hex) if key_hex else get_random_bytes(16)
        cipher = ARC4.new(key)
        ct = cipher.encrypt(plaintext.encode('utf-8'))
        return base64.b64encode(key + ct).decode()

    @staticmethod
    def decrypt_rc4(ciphertext: str) -> str:
        raw = base64.b64decode(ciphertext)
        key, ct = raw[:16], raw[16:]
        cipher = ARC4.new(key)
        return cipher.decrypt(ct).decode('utf-8')
