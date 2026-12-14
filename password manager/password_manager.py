"""Core library for the CS 255 password manager."""

from hmac import compare_digest
from typing import Optional, Tuple

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

from util import (
    bytes_to_str,
    decode_bytes,
    dict_to_json_str,
    encode_bytes,
    json_str_to_dict,
    str_to_bytes,
)


PBKDF2_ITERATIONS = 100000
MAX_PASSWORD_LENGTH = 64
SALT_LENGTH = 16
KEY_LENGTH = 32
NONCE_LENGTH = 12
TAG_LENGTH = 16
PASSWORD_BYTES_LENGTH = MAX_PASSWORD_LENGTH * 4  # UTF-8 uses up to 4 bytes per character.
LENGTH_FIELD_SIZE = 2

DOMAIN_CONTEXT = b"domain:"
KEY_CHECK_CONTEXT = b"keychain verification"


class Keychain:
    def __init__(self, keychain_password: str, salt: bytes, kvs: dict):
        """Derive the in-memory keys and attach the encrypted dictionary."""
        root_key = PBKDF2(
            str_to_bytes(keychain_password),
            salt,
            dkLen=KEY_LENGTH,
            count=PBKDF2_ITERATIONS,
            hmac_hash_module=SHA256,
        )
        index_key = HMAC.new(root_key, b"keychain indexing", SHA256).digest()
        encryption_key = HMAC.new(root_key, b"keychain encryption", SHA256).digest()
        self.secrets = {"index": index_key, "encryption": encryption_key}
        self.data = {
            "salt": encode_bytes(salt),
            "key_check": encode_bytes(self._key_check().digest()),
            "kvs": kvs,
        }

    def _key_check(self):
        return HMAC.new(self.secrets["index"], KEY_CHECK_CONTEXT, SHA256)

    def _domain_index(self, domain: str) -> str:
        message = DOMAIN_CONTEXT + str_to_bytes(domain)
        return encode_bytes(HMAC.new(self.secrets["index"], message, SHA256).digest())

    def _record_cipher(self, index: str, nonce: bytes):
        cipher = AES.new(
            self.secrets["encryption"], AES.MODE_GCM, nonce=nonce, mac_len=TAG_LENGTH
        )
        # Bind the encrypted password to its dictionary slot without exposing the domain.
        cipher.update(str_to_bytes(index))
        return cipher

    @staticmethod
    def new(keychain_password: str) -> "Keychain":
        """Create an empty keychain with a fresh salt."""
        return Keychain(keychain_password, get_random_bytes(SALT_LENGTH), {})

    @staticmethod
    def load(
        keychain_password: str, repr: str, trusted_data_check: Optional[bytes] = None
    ) -> "Keychain":
        """Verify the optional trusted checksum and unlock the serialized keychain."""
        if trusted_data_check is not None:
            checksum = SHA256.new(str_to_bytes(repr)).digest()
            if not compare_digest(checksum, trusted_data_check):
                raise ValueError("Keychain checksum does not match.")

        data = json_str_to_dict(repr)
        try:
            salt = decode_bytes(data["salt"])
            key_check = decode_bytes(data["key_check"])
            kvs = data["kvs"]
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("Invalid keychain metadata.") from error
        if len(salt) != SALT_LENGTH or not isinstance(kvs, dict):
            raise ValueError("Invalid keychain metadata.")

        keychain = Keychain(keychain_password, salt, kvs)
        keychain._key_check().verify(key_check)
        return keychain

    def dump(self) -> Tuple[str, bytes]:
        """Return the serialized public data and its SHA-256 checksum."""
        serialized = dict_to_json_str(self.data)
        return serialized, SHA256.new(str_to_bytes(serialized)).digest()

    def get(self, domain: str) -> Optional[str]:
        """Return the authenticated password for the domain, or None if absent."""
        index = self._domain_index(domain)
        kvs = self.data["kvs"]
        if index not in kvs:
            return None

        try:
            record = decode_bytes(kvs[index])
        except (TypeError, ValueError) as error:
            raise ValueError("Invalid encrypted password record.") from error
        if len(record) != NONCE_LENGTH + TAG_LENGTH + LENGTH_FIELD_SIZE + PASSWORD_BYTES_LENGTH:
            raise ValueError("Invalid encrypted password record length.")
        nonce = record[:NONCE_LENGTH]
        tag = record[NONCE_LENGTH : NONCE_LENGTH + TAG_LENGTH]
        ciphertext = record[NONCE_LENGTH + TAG_LENGTH :]

        plaintext = self._record_cipher(index, nonce).decrypt_and_verify(ciphertext, tag)
        length = int.from_bytes(plaintext[:LENGTH_FIELD_SIZE], "big")
        return bytes_to_str(plaintext[LENGTH_FIELD_SIZE : LENGTH_FIELD_SIZE + length])

    def set(self, domain: str, password: str):
        """Insert or replace a password, concealing its UTF-8 length."""
        if len(password) > MAX_PASSWORD_LENGTH:
            raise ValueError("A password may contain at most 64 characters.")

        index = self._domain_index(domain)
        raw_password = str_to_bytes(password)
        length = len(raw_password).to_bytes(LENGTH_FIELD_SIZE, "big")
        plaintext = length + raw_password.ljust(PASSWORD_BYTES_LENGTH, b"\x00")

        nonce = get_random_bytes(NONCE_LENGTH)
        ciphertext, tag = self._record_cipher(index, nonce).encrypt_and_digest(plaintext)
        self.data["kvs"][index] = encode_bytes(nonce + tag + ciphertext)

    def remove(self, domain: str) -> bool:
        """Remove the domain and report whether it was present."""
        index = self._domain_index(domain)
        kvs = self.data["kvs"]
        if index not in kvs:
            return False
        del kvs[index]
        return True
