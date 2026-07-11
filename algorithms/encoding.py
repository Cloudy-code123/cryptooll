"""
Encoding and decoding algorithms for CryptoTool.
"""
import base64
import binascii
import hashlib
import hmac
import html
import math
import urllib.parse


class EncodingAlgorithms:
    """Various encoding and decoding algorithms."""

    # ── Base Encodings ──

    @staticmethod
    def base16_encode(text: str) -> str:
        return base64.b16encode(text.encode('utf-8')).decode()

    @staticmethod
    def base16_decode(text: str) -> str:
        return base64.b16decode(text.strip()).decode('utf-8')

    @staticmethod
    def base32_encode(text: str) -> str:
        return base64.b32encode(text.encode('utf-8')).decode()

    @staticmethod
    def base32_decode(text: str) -> str:
        return base64.b32decode(text.strip()).decode('utf-8')

    @staticmethod
    def base58_encode(text: str) -> str:
        ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        data = text.encode('utf-8')
        n = int.from_bytes(data, 'big')
        result = []
        while n > 0:
            n, r = divmod(n, 58)
            result.append(ALPHABET[r])
        for byte in data:
            if byte == 0:
                result.append(ALPHABET[0])
            else:
                break
        return ''.join(reversed(result))

    @staticmethod
    def base58_decode(text: str) -> str:
        ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        n = 0
        for ch in text:
            n = n * 58 + ALPHABET.index(ch)
        result = []
        while n > 0:
            n, r = divmod(n, 256)
            result.append(r)
        for ch in text:
            if ch == ALPHABET[0]:
                result.append(0)
            else:
                break
        return bytes(reversed(result)).decode('utf-8')

    @staticmethod
    def base64_encode(text: str) -> str:
        return base64.b64encode(text.encode('utf-8')).decode()

    @staticmethod
    def base64_decode(text: str) -> str:
        return base64.b64decode(text.strip()).decode('utf-8')

    @staticmethod
    def base85_encode(text: str) -> str:
        return base64.b85encode(text.encode('utf-8')).decode()

    @staticmethod
    def base85_decode(text: str) -> str:
        return base64.b85decode(text.strip()).decode('utf-8')

    # ── Text Encodings ──

    @staticmethod
    def url_encode(text: str) -> str:
        return urllib.parse.quote(text, safe='')

    @staticmethod
    def url_decode(text: str) -> str:
        return urllib.parse.unquote(text)

    @staticmethod
    def html_encode(text: str) -> str:
        return html.escape(text)

    @staticmethod
    def html_decode(text: str) -> str:
        return html.unescape(text)

    @staticmethod
    def unicode_escape_encode(text: str) -> str:
        return text.encode('unicode_escape').decode()

    @staticmethod
    def unicode_escape_decode(text: str) -> str:
        return text.encode().decode('unicode_escape')

    @staticmethod
    def binary_encode(text: str) -> str:
        return ' '.join(format(b, '08b') for b in text.encode('utf-8'))

    @staticmethod
    def binary_decode(text: str) -> str:
        parts = text.strip().split()
        return bytes(int(p, 2) for p in parts).decode('utf-8')

    @staticmethod
    def hex_encode(text: str) -> str:
        return text.encode('utf-8').hex()

    @staticmethod
    def hex_decode(text: str) -> str:
        return bytes.fromhex(text.strip()).decode('utf-8')

    @staticmethod
    def ascii_encode(text: str) -> str:
        return ' '.join(str(ord(c)) for c in text)

    @staticmethod
    def ascii_decode(text: str) -> str:
        return ''.join(chr(int(n)) for n in text.strip().split())

    @staticmethod
    def morse_encode(text: str) -> str:
        MORSE = {
            'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.',
            'F': '..-.', 'G': '--.', 'H': '....', 'I': '..', 'J': '.---',
            'K': '-.-', 'L': '.-..', 'M': '--', 'N': '-.', 'O': '---',
            'P': '.--.', 'Q': '--.-', 'R': '.-.', 'S': '...', 'T': '-',
            'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-', 'Y': '-.--',
            'Z': '--..', '0': '-----', '1': '.----', '2': '..---',
            '3': '...--', '4': '....-', '5': '.....', '6': '-....',
            '7': '--...', '8': '---..', '9': '----.', ' ': '/',
        }
        return ' '.join(MORSE.get(c.upper(), '') for c in text)

    @staticmethod
    def morse_decode(text: str) -> str:
        MORSE_REV = {
            '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
            '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
            '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
            '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
            '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
            '--..': 'Z', '-----': '0', '.----': '1', '..---': '2',
            '...--': '3', '....-': '4', '.....': '5', '-....': '6',
            '--...': '7', '---..': '8', '----.': '9', '/': ' ',
        }
        return ''.join(MORSE_REV.get(w, '') for w in text.strip().split(' '))


class HashAlgorithms:
    """Hash functions for CryptoTool."""

    @staticmethod
    def md5(text: str) -> str:
        return hashlib.md5(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha1(text: str) -> str:
        return hashlib.sha1(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha224(text: str) -> str:
        return hashlib.sha224(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha256(text: str) -> str:
        return hashlib.sha256(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha384(text: str) -> str:
        return hashlib.sha384(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha512(text: str) -> str:
        return hashlib.sha512(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha3_224(text: str) -> str:
        return hashlib.sha3_224(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha3_256(text: str) -> str:
        return hashlib.sha3_256(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha3_384(text: str) -> str:
        return hashlib.sha3_384(text.encode('utf-8')).hexdigest()

    @staticmethod
    def sha3_512(text: str) -> str:
        return hashlib.sha3_512(text.encode('utf-8')).hexdigest()

    @staticmethod
    def blake2b(text: str) -> str:
        return hashlib.blake2b(text.encode('utf-8')).hexdigest()

    @staticmethod
    def blake2s(text: str) -> str:
        return hashlib.blake2s(text.encode('utf-8')).hexdigest()

    @staticmethod
    def hmac_md5(text: str, key: str) -> str:
        return hmac.new(key.encode(), text.encode(), hashlib.md5).hexdigest()

    @staticmethod
    def hmac_sha1(text: str, key: str) -> str:
        return hmac.new(key.encode(), text.encode(), hashlib.sha1).hexdigest()

    @staticmethod
    def hmac_sha256(text: str, key: str) -> str:
        return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def hmac_sha512(text: str, key: str) -> str:
        return hmac.new(key.encode(), text.encode(), hashlib.sha512).hexdigest()
