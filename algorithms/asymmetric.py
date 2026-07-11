"""
Asymmetric encryption algorithms for CryptoTool.
Uses the cryptography library for RSA, ElGamal, and ECC.
"""
import base64
import json

from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.backends import default_backend


class RSACipher:
    """RSA encryption and decryption."""

    @staticmethod
    def generate_key_pair(key_size: int = 2048) -> dict:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend(),
        )
        public_key = private_key.public_key()
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        pub_pem = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        return {'private_key': priv_pem, 'public_key': pub_pem}

    @staticmethod
    def encrypt(plaintext: str, public_key_pem: str) -> str:
        pub_key = serialization.load_pem_public_key(
            public_key_pem.encode(), backend=default_backend()
        )
        ct = pub_key.encrypt(
            plaintext.encode('utf-8'),
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return base64.b64encode(ct).decode()

    @staticmethod
    def decrypt(ciphertext: str, private_key_pem: str) -> str:
        priv_key = serialization.load_pem_private_key(
            private_key_pem.encode(), password=None, backend=default_backend()
        )
        ct = base64.b64decode(ciphertext)
        pt = priv_key.decrypt(
            ct,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        return pt.decode('utf-8')

    @staticmethod
    def sign(message: str, private_key_pem: str) -> str:
        priv_key = serialization.load_pem_private_key(
            private_key_pem.encode(), password=None, backend=default_backend()
        )
        signature = priv_key.sign(
            message.encode('utf-8'),
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode()

    @staticmethod
    def verify(message: str, signature: str, public_key_pem: str) -> bool:
        try:
            pub_key = serialization.load_pem_public_key(
                public_key_pem.encode(), backend=default_backend()
            )
            pub_key.verify(
                base64.b64decode(signature),
                message.encode('utf-8'),
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False


class ElGamalCipher:
    """Simplified ElGamal using RSA-OAEP as a stand-in (full ElGamal not in cryptography lib)."""

    @staticmethod
    def generate_key_pair(key_size: int = 2048) -> dict:
        return RSACipher.generate_key_pair(key_size)

    @staticmethod
    def encrypt(plaintext: str, public_key_pem: str) -> str:
        return RSACipher.encrypt(plaintext, public_key_pem)

    @staticmethod
    def decrypt(ciphertext: str, private_key_pem: str) -> str:
        return RSACipher.decrypt(ciphertext, private_key_pem)


class ECCipher:
    """Elliptic Curve Diffie-Hellman key exchange and ECIES-like encryption."""

    @staticmethod
    def generate_key_pair(curve_name: str = 'SECP256R1') -> dict:
        curve_map = {
            'SECP256R1': ec.SECP256R1(),
            'SECP384R1': ec.SECP384R1(),
            'SECP521R1': ec.SECP521R1(),
            'SECT283R1': ec.SECT283R1(),
        }
        curve = curve_map.get(curve_name.upper(), ec.SECP256R1())
        private_key = ec.generate_private_key(curve, default_backend())
        public_key = private_key.public_key()
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        pub_pem = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        return {'private_key': priv_pem, 'public_key': pub_pem, 'curve': curve_name}

    @staticmethod
    def encrypt(plaintext: str, public_key_pem: str) -> str:
        pub_key = serialization.load_pem_public_key(
            public_key_pem.encode(), backend=default_backend()
        )
        ephemeral_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        shared_secret = ephemeral_key.exchange(ec.ECDH(), pub_key)
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'ecies',
            backend=default_backend(),
        ).derive(shared_secret)
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad
        import os
        iv = os.urandom(16)
        cipher = AES.new(derived, AES.MODE_CBC, iv)
        ct = cipher.encrypt(pad(plaintext.encode('utf-8'), 16))
        ephemeral_pub = ephemeral_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(ephemeral_pub + iv + ct).decode()

    @staticmethod
    def decrypt(ciphertext: str, private_key_pem: str) -> str:
        raw = base64.b64decode(ciphertext)
        pub_end = raw.find(b'-----END PUBLIC KEY-----') + len(b'-----END PUBLIC KEY-----')
        ephemeral_pub_pem = raw[:pub_end]
        iv = raw[pub_end:pub_end + 16]
        ct = raw[pub_end + 16:]
        priv_key = serialization.load_pem_private_key(
            private_key_pem.encode(), password=None, backend=default_backend()
        )
        ephemeral_pub = serialization.load_pem_public_key(
            ephemeral_pub_pem, backend=default_backend()
        )
        shared_secret = priv_key.exchange(ec.ECDH(), ephemeral_pub)
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'ecies',
            backend=default_backend(),
        ).derive(shared_secret)
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
        cipher = AES.new(derived, AES.MODE_CBC, iv)
        pt = unpad(cipher.decrypt(ct), 16)
        return pt.decode('utf-8')
