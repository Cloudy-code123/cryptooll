"""
Classical cipher algorithms for CryptoTool.
Each class provides encrypt() and decrypt() methods.
"""
import math
from itertools import zip_longest


class CaesarCipher:
    """Caesar Cipher: shifts each letter by a fixed number."""

    @staticmethod
    def encrypt(text: str, shift: int = 3) -> str:
        result = []
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                result.append(chr((ord(ch) - base + shift) % 26 + base))
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, shift: int = 3) -> str:
        return CaesarCipher.encrypt(text, -shift)


class ROT13Cipher:
    """ROT13: Caesar cipher with shift of 13."""

    @staticmethod
    def encrypt(text: str, **kwargs) -> str:
        return CaesarCipher.encrypt(text, 13)

    @staticmethod
    def decrypt(text: str, **kwargs) -> str:
        return ROT13Cipher.encrypt(text)


class VigenereCipher:
    """Vigenere Cipher: polyalphabetic substitution using a keyword."""

    @staticmethod
    def encrypt(text: str, keyword: str = "KEY") -> str:
        if not keyword:
            raise ValueError("Keyword cannot be empty")
        keyword = ''.join(c for c in keyword if c.isalpha())
        if not keyword:
            raise ValueError("Keyword must contain letters")
        result = []
        key_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                k = ord(keyword[key_idx % len(keyword)].upper()) - ord('A')
                result.append(chr((ord(ch) - base + k) % 26 + base))
                key_idx += 1
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, keyword: str = "KEY") -> str:
        if not keyword:
            raise ValueError("Keyword cannot be empty")
        keyword = ''.join(c for c in keyword if c.isalpha())
        if not keyword:
            raise ValueError("Keyword must contain letters")
        result = []
        key_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                k = ord(keyword[key_idx % len(keyword)].upper()) - ord('A')
                result.append(chr((ord(ch) - base - k) % 26 + base))
                key_idx += 1
            else:
                result.append(ch)
        return ''.join(result)


class AffineCipher:
    """Affine Cipher: E(x) = (ax + b) mod m, D(x) = a_inv * (x - b) mod m."""

    @staticmethod
    def _mod_inverse(a: int, m: int) -> int:
        a = a % m
        for x in range(1, m):
            if (a * x) % m == 1:
                return x
        raise ValueError(f"No modular inverse for a={a} mod {m}")

    @staticmethod
    def encrypt(text: str, a: int = 5, b: int = 8) -> str:
        m = 26
        if math.gcd(a, m) != 1:
            raise ValueError(f"a={a} must be coprime with 26")
        result = []
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                result.append(chr((a * (ord(ch) - base) + b) % m + base))
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, a: int = 5, b: int = 8) -> str:
        m = 26
        a_inv = AffineCipher._mod_inverse(a, m)
        result = []
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                result.append(chr(a_inv * ((ord(ch) - base) - b) % m + base))
            else:
                result.append(ch)
        return ''.join(result)


class AtbashCipher:
    """Atbash Cipher: maps A->Z, B->Y, etc."""

    @staticmethod
    def encrypt(text: str, **kwargs) -> str:
        result = []
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                result.append(chr(base + 25 - (ord(ch) - base)))
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, **kwargs) -> str:
        return AtbashCipher.encrypt(text)


class RailFenceCipher:
    """Rail Fence Cipher: zig-zag transposition."""

    @staticmethod
    def encrypt(text: str, rails: int = 3) -> str:
        if rails < 2:
            return text
        fence = [[] for _ in range(rails)]
        rail = 0
        direction = 1
        for ch in text:
            fence[rail].append(ch)
            if rail == 0:
                direction = 1
            elif rail == rails - 1:
                direction = -1
            rail += direction
        return ''.join(''.join(row) for row in fence)

    @staticmethod
    def decrypt(text: str, rails: int = 3) -> str:
        if rails < 2:
            return text
        n = len(text)
        fence = [[''] * n for _ in range(rails)]
        rail = 0
        direction = 1
        for i in range(n):
            fence[rail][i] = '*'
            if rail == 0:
                direction = 1
            elif rail == rails - 1:
                direction = -1
            rail += direction
        idx = 0
        for r in range(rails):
            for c in range(n):
                if fence[r][c] == '*':
                    fence[r][c] = text[idx]
                    idx += 1
        result = []
        rail = 0
        direction = 1
        for c in range(n):
            result.append(fence[rail][c])
            if rail == 0:
                direction = 1
            elif rail == rails - 1:
                direction = -1
            rail += direction
        return ''.join(result)


class ColumnarTransposition:
    """Columnar Transposition Cipher."""

    @staticmethod
    def encrypt(text: str, key: str = "3214") -> str:
        if not key:
            raise ValueError("Key cannot be empty")
        num_cols = len(key)
        order = sorted(range(num_cols), key=lambda k: key[k])
        grid = []
        for i in range(0, len(text), num_cols):
            row = list(text[i:i + num_cols])
            while len(row) < num_cols:
                row.append('')
            grid.append(row)
        result = []
        for col in order:
            for row in grid:
                if row[col]:
                    result.append(row[col])
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, key: str = "3214") -> str:
        if not key:
            raise ValueError("Key cannot be empty")
        num_cols = len(key)
        num_rows = math.ceil(len(text) / num_cols)
        order = sorted(range(num_cols), key=lambda k: key[k])
        total = num_rows * num_cols
        empty = total - len(text)
        grid = [[''] * num_cols for _ in range(num_rows)]
        idx = 0
        for col in order:
            for row in range(num_rows):
                if row == num_rows - 1 and col >= num_cols - empty:
                    continue
                grid[row][col] = text[idx]
                idx += 1
        return ''.join(''.join(row) for row in grid)


class PlayfairCipher:
    """Playfair Cipher: digraph substitution using a 5x5 matrix."""

    @staticmethod
    def _prepare_key(key: str) -> list:
        key = key.upper().replace('J', 'I')
        seen = set()
        matrix = []
        for ch in key:
            if ch.isalpha() and ch not in seen:
                seen.add(ch)
                matrix.append(ch)
        for ch in 'ABCDEFGHIKLMNOPQRSTUVWXYZ':
            if ch not in seen:
                seen.add(ch)
                matrix.append(ch)
        return matrix

    @staticmethod
    def _get_pos(matrix, ch):
        idx = matrix.index(ch)
        return idx // 5, idx % 5

    @staticmethod
    def _prepare_text(text: str) -> str:
        text = text.upper().replace('J', 'I')
        result = []
        i = 0
        while i < len(text):
            a = text[i]
            if not a.isalpha():
                result.append(a)
                i += 1
                continue
            if i + 1 < len(text) and text[i + 1].isalpha():
                b = text[i + 1]
                result.append(a)
                if a == b:
                    result.append('X')
                    i += 1
                else:
                    result.append(b)
                    i += 2
            else:
                result.append(a)
                result.append('X')
                i += 1
        if len(result) % 2 != 0:
            result.append('X')
        return ''.join(result)

    @staticmethod
    def encrypt(text: str, key: str = "KEYWORD") -> str:
        matrix = PlayfairCipher._prepare_key(key)
        text = PlayfairCipher._prepare_text(text)
        result = []
        for i in range(0, len(text), 2):
            a, b = text[i], text[i + 1]
            if not a.isalpha() or not b.isalpha():
                result.extend([a, b])
                continue
            r1, c1 = PlayfairCipher._get_pos(matrix, a)
            r2, c2 = PlayfairCipher._get_pos(matrix, b)
            if r1 == r2:
                result.append(matrix[r1 * 5 + (c1 + 1) % 5])
                result.append(matrix[r2 * 5 + (c2 + 1) % 5])
            elif c1 == c2:
                result.append(matrix[((r1 + 1) % 5) * 5 + c1])
                result.append(matrix[((r2 + 1) % 5) * 5 + c2])
            else:
                result.append(matrix[r1 * 5 + c2])
                result.append(matrix[r2 * 5 + c1])
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, key: str = "KEYWORD") -> str:
        matrix = PlayfairCipher._prepare_key(key)
        text = text.upper().replace('J', 'I')
        result = []
        for i in range(0, len(text), 2):
            a, b = text[i], text[i + 1]
            if not a.isalpha() or not b.isalpha():
                result.extend([a, b])
                continue
            r1, c1 = PlayfairCipher._get_pos(matrix, a)
            r2, c2 = PlayfairCipher._get_pos(matrix, b)
            if r1 == r2:
                result.append(matrix[r1 * 5 + (c1 - 1) % 5])
                result.append(matrix[r2 * 5 + (c2 - 1) % 5])
            elif c1 == c2:
                result.append(matrix[((r1 - 1) % 5) * 5 + c1])
                result.append(matrix[((r2 - 1) % 5) * 5 + c2])
            else:
                result.append(matrix[r1 * 5 + c2])
                result.append(matrix[r2 * 5 + c1])
        return ''.join(result)


class HillCipher:
    """Hill Cipher using a 2x2 key matrix."""

    @staticmethod
    def _key_to_matrix(key: str) -> list:
        nums = [ord(c.upper()) - ord('A') for c in key if c.isalpha()][:4]
        while len(nums) < 4:
            nums.append(0)
        return [[nums[0], nums[1]], [nums[2], nums[3]]]

    @staticmethod
    def _mod_inverse_26(a: int) -> int:
        a = a % 26
        for x in range(1, 26):
            if (a * x) % 26 == 1:
                return x
        raise ValueError(f"No inverse for {a} mod 26")

    @staticmethod
    def encrypt(text: str, key: str = "HILL") -> str:
        matrix = HillCipher._key_to_matrix(key)
        det = (matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]) % 26
        if math.gcd(det, 26) != 1:
            raise ValueError(f"Key determinant {det} is not coprime with 26")
        text = ''.join(c for c in text.upper() if c.isalpha())
        if len(text) % 2 != 0:
            text += 'X'
        result = []
        for i in range(0, len(text), 2):
            a = ord(text[i]) - ord('A')
            b = ord(text[i + 1]) - ord('A')
            result.append(chr((matrix[0][0] * a + matrix[0][1] * b) % 26 + ord('A')))
            result.append(chr((matrix[1][0] * a + matrix[1][1] * b) % 26 + ord('A')))
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, key: str = "HILL") -> str:
        matrix = HillCipher._key_to_matrix(key)
        det = (matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]) % 26
        det_inv = HillCipher._mod_inverse_26(det)
        inv_matrix = [
            [(matrix[1][1] * det_inv) % 26, (-matrix[0][1] * det_inv) % 26],
            [(-matrix[1][0] * det_inv) % 26, (matrix[0][0] * det_inv) % 26],
        ]
        text = ''.join(c for c in text.upper() if c.isalpha())
        result = []
        for i in range(0, len(text), 2):
            a = ord(text[i]) - ord('A')
            b = ord(text[i + 1]) - ord('A')
            result.append(chr((inv_matrix[0][0] * a + inv_matrix[0][1] * b) % 26 + ord('A')))
            result.append(chr((inv_matrix[1][0] * a + inv_matrix[1][1] * b) % 26 + ord('A')))
        return ''.join(result)


class BaconCipher:
    """Bacon Cipher: encodes each letter as 5 binary characters (a/b)."""

    ALPHABET = {
        'A': 'aaaaa', 'B': 'aaaab', 'C': 'aaaba', 'D': 'aaabb', 'E': 'aabaa',
        'F': 'aabab', 'G': 'aabba', 'H': 'aabbb', 'I': 'abaaa', 'J': 'abaab',
        'K': 'ababa', 'L': 'ababb', 'M': 'abbaa', 'N': 'abbab', 'O': 'abbba',
        'P': 'abbbb', 'Q': 'baaaa', 'R': 'baaab', 'S': 'baaba', 'T': 'baabb',
        'U': 'babaa', 'V': 'babab', 'W': 'babba', 'X': 'babbb', 'Y': 'bbaaa',
        'Z': 'bbaab',
    }
    REVERSE = {v: k for k, v in ALPHABET.items()}

    @staticmethod
    def encrypt(text: str, **kwargs) -> str:
        return ' '.join(
            BaconCipher.ALPHABET.get(c, '') for c in text.upper() if c.isalpha()
        )

    @staticmethod
    def decrypt(text: str, **kwargs) -> str:
        parts = text.strip().split()
        return ''.join(BaconCipher.REVERSE.get(p, '?') for p in parts)


class PolybiusSquare:
    """Polybius Square: converts letters to 2-digit coordinates."""

    GRID = {
        'A': '11', 'B': '12', 'C': '13', 'D': '14', 'E': '15',
        'F': '21', 'G': '22', 'H': '23', 'I': '24', 'J': '24',
        'K': '25', 'L': '31', 'M': '32', 'N': '33', 'O': '34',
        'P': '35', 'Q': '41', 'R': '42', 'S': '43', 'T': '44',
        'U': '45', 'V': '51', 'W': '52', 'X': '53', 'Y': '54',
        'Z': '55',
    }
    REVERSE = {}
    for k, v in GRID.items():
        if v not in REVERSE:
            REVERSE[v] = k

    @staticmethod
    def encrypt(text: str, **kwargs) -> str:
        return ' '.join(
            PolybiusSquare.GRID.get(c.upper(), '') for c in text if c.isalpha()
        )

    @staticmethod
    def decrypt(text: str, **kwargs) -> str:
        parts = text.strip().split()
        return ''.join(PolybiusSquare.REVERSE.get(p, '?') for p in parts)


class BeaufortCipher:
    """Beaufort Cipher: C = (K - P) mod 26."""

    @staticmethod
    def encrypt(text: str, keyword: str = "KEY") -> str:
        keyword = ''.join(c for c in keyword if c.isalpha())
        if not keyword:
            raise ValueError("Keyword must contain letters")
        result = []
        key_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A')
                k = ord(keyword[key_idx % len(keyword)].upper()) - ord('A')
                result.append(chr((k - (ord(ch) - base)) % 26 + base))
                key_idx += 1
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, keyword: str = "KEY") -> str:
        return BeaufortCipher.encrypt(text, keyword)


class PortaCipher:
    """Porta Cipher: polyalphabetic cipher using a trithemius-like table."""

    @staticmethod
    def _porta_table(ch: int) -> list:
        table = [
            [1, 0], [3, 2], [5, 4], [7, 6], [9, 8],
            [11, 10], [13, 12], [15, 14], [17, 16], [19, 18],
            [21, 20], [23, 22], [25, 24],
        ]
        return table[ch // 2]

    @staticmethod
    def _process(text: str, keyword: str) -> str:
        keyword = keyword.upper()
        result = []
        key_idx = 0
        for ch in text:
            if ch.isalpha():
                k = ord(keyword[key_idx % len(keyword)]) - ord('A')
                row = PortaCipher._porta_table(k)
                c = ord(ch.upper()) - ord('A')
                val = row[1] if c >= row[0] else row[0] + (row[1] - row[0]) % 26
                result.append(chr(val % 26 + ord('A')))
                key_idx += 1
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def encrypt(text: str, keyword: str = "KEY") -> str:
        return PortaCipher._process(text, keyword)

    @staticmethod
    def decrypt(text: str, keyword: str = "KEY") -> str:
        return PortaCipher._process(text, keyword)


class AutokeyCipher:
    """Autokey Cipher: key stream starts with keyword then uses plaintext."""

    @staticmethod
    def encrypt(text: str, keyword: str = "KEY") -> str:
        keyword = ''.join(c for c in keyword if c.isalpha()).upper()
        if not keyword:
            raise ValueError("Keyword must contain letters")
        plaintext_alpha = [c.upper() for c in text if c.isalpha()]
        key_stream = list(keyword)
        for p in plaintext_alpha:
            key_stream.append(p)
        result = []
        alpha_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                k = ord(key_stream[alpha_idx]) - ord('A')
                result.append(chr((ord(ch.upper()) - ord('A') + k) % 26 + base))
                alpha_idx += 1
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, keyword: str = "KEY") -> str:
        keyword = ''.join(c for c in keyword if c.isalpha()).upper()
        if not keyword:
            raise ValueError("Keyword must contain letters")
        result = []
        key_stream = list(keyword)
        alpha_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                k = ord(key_stream[alpha_idx]) - ord('A')
                p = (ord(ch.upper()) - ord('A') - k) % 26
                result.append(chr(p + base))
                key_stream.append(chr(p + ord('A')))
                alpha_idx += 1
            else:
                result.append(ch)
        return ''.join(result)


class VernamCipher:
    """Vernam Cipher (One-Time Pad style with repeating key)."""

    @staticmethod
    def encrypt(text: str, key: str = "KEY") -> str:
        key = key.upper()
        if not key:
            raise ValueError("Key cannot be empty")
        result = []
        key_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                k = ord(key[key_idx % len(key)]) - ord('A')
                result.append(chr((ord(ch) - base + k) % 26 + base))
                key_idx += 1
            else:
                result.append(ch)
        return ''.join(result)

    @staticmethod
    def decrypt(text: str, key: str = "KEY") -> str:
        key = key.upper()
        if not key:
            raise ValueError("Key cannot be empty")
        result = []
        key_idx = 0
        for ch in text:
            if ch.isalpha():
                base = ord('A') if ch.isupper() else ord('a')
                k = ord(key[key_idx % len(key)]) - ord('A')
                result.append(chr((ord(ch) - base - k) % 26 + base))
                key_idx += 1
            else:
                result.append(ch)
        return ''.join(result)


class ScytaleCipher:
    """Scytale Cipher: wrapping transposition."""

    @staticmethod
    def encrypt(text: str, diameter: int = 3) -> str:
        if diameter < 1:
            raise ValueError("Diameter must be >= 1")
        cols = diameter
        rows = math.ceil(len(text) / cols)
        padded = text + ' ' * (rows * cols - len(text))
        result = []
        for col in range(cols):
            for row in range(rows):
                result.append(padded[row * cols + col])
        return ''.join(result).rstrip()

    @staticmethod
    def decrypt(text: str, diameter: int = 3) -> str:
        if diameter < 1:
            raise ValueError("Diameter must be >= 1")
        cols = diameter
        rows = math.ceil(len(text) / cols)
        padded = text + ' ' * (rows * cols - len(text))
        result = []
        for row in range(rows):
            for col in range(cols):
                result.append(padded[col * rows + row])
        return ''.join(result).rstrip()
