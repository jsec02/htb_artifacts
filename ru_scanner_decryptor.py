# ================================================================================
# =                             RU_SCANNER_DECRYPTOR                             =
# ================================================================================

# Decryptor I wrote while working on Hack The Box - Nest
# Partway through the box, we get access to VBScript source code for a proprietary project
# featuring an anti-pattern of password encryption instead of password hashing
# As a result, we can decrypt multiple passwords and dump the plaintext as seen here

import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive_key(encryption_password: bytes, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(),
        length=32,
        salt=salt,
        iterations=iterations,
    )

    key = kdf.derive(encryption_password)

    return key


def decrypt(key: bytes, init_vector: bytes, ciphertext: bytes) -> str:
    cipher = Cipher(algorithms.AES(key), modes.CBC(init_vector))
    decryptor = cipher.decryptor()
    decrypted_password = (decryptor.update(ciphertext) + decryptor.finalize()).decode()

    return decrypted_password


def run_decryptor(
    base64_ciphertext: bytes,
    encryption_password: bytes,
    salt: bytes,
    iterations: int,
    init_vector: bytes,
):
    ciphertext = base64.b64decode(base64_ciphertext)

    key = derive_key(encryption_password, salt, iterations)
    decrypted_password = decrypt(key, init_vector, ciphertext)

    return decrypted_password


def main() -> None:
    data = [
        {
            "username": "Administrator",
            "base64_ciphertext": b"yyEq0Uvvhq2uQOcWG8peLoeRQehqip/fKdeG/kjEVb4=",
            "encryption_password": b"667912",
            "salt": b"1313Rf99",
            "iterations": 3,
            "init_vector": b"1L1SA61493DRV53Z",
        },
        {
            "username": "C.Smith",
            "base64_ciphertext": b"fTEzAfYDoz1YzkqhQkH6GQFYKp1XY5hm7bjOP86yYxE=",
            "encryption_password": b"N3st22",
            "salt": b"88552299",
            "iterations": 2,
            "init_vector": b"464R5DFA5DL6LE28",
        },
    ]

    for dataset in data:
        plaintext = run_decryptor(
            dataset["base64_ciphertext"],
            dataset["encryption_password"],
            dataset["salt"],
            dataset["iterations"],
            dataset["init_vector"],
        )

        print(f"{dataset['username']}:{plaintext}")


if __name__ == "__main__":
    main()
