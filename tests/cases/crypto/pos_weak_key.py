# expect: 密码学误用 确证
from Crypto.Cipher import AES

def encrypt(plain):
    cipher = AES.new(b"short")
    return cipher.encrypt(plain)
