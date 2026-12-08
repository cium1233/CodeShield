# expect: 密码学误用 确证
from Crypto.Cipher import ARC4

def encrypt(plain, key):
    cipher = ARC4.new(key)
    return cipher.encrypt(plain)
