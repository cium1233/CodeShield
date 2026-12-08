# expect: 密码学误用 确证
from Crypto.Cipher import AES

def encrypt(plain, key):
    cipher = AES.new(key, mode=AES.MODE_ECB)
    return cipher.encrypt(plain)
