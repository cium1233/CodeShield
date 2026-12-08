# expect: 密码学误用 确证
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def derive(password):
    kdf = PBKDF2HMAC(algorithm=hashlib.sha256(), length=32, salt=b"fixed-salt-1234", iterations=200000)
    return kdf.derive(password)
