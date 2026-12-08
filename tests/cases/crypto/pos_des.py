# expect: 密码学误用 确证
from Crypto.Cipher import DES

def encrypt(plain, key):
    cipher = DES.new(key)
    return cipher.encrypt(plain)
