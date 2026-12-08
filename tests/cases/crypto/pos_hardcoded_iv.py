# expect: 密码学误用 确证
from Crypto.Cipher import AES

def encrypt(plain, key):
    cipher = AES.new(key, iv=b"0123456789abcdef")
    return cipher.encrypt(plain)
