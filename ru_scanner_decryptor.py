# ================================================================================
# =                             RU_SCANNER_DECRYPTOR                             =
# ================================================================================

# Decryptor I wrote while working on Hack The Box - Nest
# Partway through the box, we get access to VBScript source code for a proprietary project
# featuring an anti-pattern of password encryption instead of password hashing
# As a result, we can decrypt the given password and dump the plaintext as seen here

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


def decrypt(key: bytes, init_vector: bytes, decoded_config_password: bytes) -> str:
    cipher = Cipher(algorithms.AES(key), modes.CBC(init_vector))
    decryptor = cipher.decryptor()
    decrypted_password = (
        decryptor.update(decoded_config_password) + decryptor.finalize()
    ).decode()

    return decrypted_password


def main() -> None:
    # Password as found in RU_Config.xml
    config_password = b"fTEzAfYDoz1YzkqhQkH6GQFYKp1XY5hm7bjOP86yYxE="

    # Data for derive_key()
    encryption_password = b"N3st22"
    salt = b"88552299"
    iterations = 2

    # Data for decrypt()
    init_vector = b"464R5DFA5DL6LE28"

    decoded_config_password = base64.b64decode(config_password)

    key = derive_key(encryption_password, salt, iterations)
    decrypted_password = decrypt(key, init_vector, decoded_config_password)

    print(f"Decrypted password: \033[91m{decrypted_password}\033[0m")


if __name__ == "__main__":
    main()
