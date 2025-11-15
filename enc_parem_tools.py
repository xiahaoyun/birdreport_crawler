
import base64
import csv
import hashlib
import json
import random
import time
 
import requests
from Crypto.Cipher import PKCS1_v1_5, AES
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import unpad
def enc_params(params):
    """
    RSA 加密参数（支持长文本分段加密）
    基于 JS 中的 encryptLong 方法实现
    
    Args:
        params: 需要加密的字符串参数
    
    Returns:
        Base64 编码的加密结果
    """
    public_key = RSA.import_key(base64.b64decode(
        'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3PCwLdfIox03T91joBvjtoDqiQ5x3tTOfpHs3LtiqMMEafls6b0YWtgB1dse1W5m+FpeusVkCOkQxB4SZDH6tuerIknnmB/Hsq5wgEkIvO5Pff9biig6AyoAkdWpSek/1/B7zYIepYY0lxKQIDAQAB'))
    rsa = PKCS1_v1_5.new(public_key)
    
    # 获取密钥长度（位），计算单次加密的最大长度
    # RSA 1024位密钥：128字节 - 11字节(PKCS1填充) = 117字节
    key_size = public_key.size_in_bits()
    max_length = (key_size + 7) // 8 - 11  # 等同于 JS 中的 (bitLength + 7 >> 3) - 11
    
    try:
        text_bytes = params.encode('utf-8')
        text_length = len(text_bytes)
        
        # 如果文本长度超过最大长度，需要分段加密
        if text_length > max_length:
            encrypted_chunks = []
            # 按每 117 个字节分段（RSA 1024位密钥的加密块大小）
            for i in range(0, text_length, max_length):
                chunk = text_bytes[i:i + max_length]
                # 对每一段进行加密
                encrypted_chunk = rsa.encrypt(chunk)
                encrypted_chunks.append(encrypted_chunk)
            
            # 拼接所有加密段
            encrypted_data = b''.join(encrypted_chunks)
        else:
            # 文本长度在限制内，直接加密
            encrypted_data = rsa.encrypt(text_bytes)
        
        # 转换为 Base64 编码
        return base64.b64encode(encrypted_data).decode('utf-8')
    except Exception as e:
        print(f"加密错误: {e}")
        return None


def decrypt_long(encrypted_data_b64, private_key=None):
    """
    RSA 解密长文本（支持分段解密）
    基于 JS 中的 decryptLong 方法实现
    
    Args:
        encrypted_data_b64: Base64 编码的加密数据
        private_key: RSA 私钥（如果为 None，则无法解密，仅用于说明）
    
    Returns:
        解密后的原始文本，失败返回 None
    """
    if private_key is None:
        # 如果没有提供私钥，无法解密（公钥加密只能用私钥解密）
        return None
    
    try:
        # 将 Base64 编码转换为字节
        encrypted_data = base64.b64decode(encrypted_data_b64)
        rsa = PKCS1_v1_5.new(private_key)
        
        # 获取密钥长度（位），计算单次解密的最大长度
        # RSA 1024位密钥：128字节
        key_size = private_key.size_in_bits()
        max_length = (key_size + 7) // 8  # 等同于 JS 中的 bitLength + 7 >> 3
        
        encrypted_length = len(encrypted_data)
        
        # 如果密文长度超过最大长度，需要分段解密
        if encrypted_length > max_length:
            decrypted_chunks = []
            # 将密文按每 128 个字节分段（RSA 1024位密钥的密文块大小）
            for i in range(0, encrypted_length, max_length):
                chunk = encrypted_data[i:i + max_length]
                # 对每一段进行解密
                decrypted_chunk = rsa.decrypt(chunk, None)
                if decrypted_chunk:
                    decrypted_chunks.append(decrypted_chunk)
                else:
                    return None
            
            # 拼接所有解密段
            decrypted_data = b''.join(decrypted_chunks)
        else:
            # 密文长度在限制内，直接解密
            decrypted_data = rsa.decrypt(encrypted_data, None)
            if decrypted_data is None:
                return None
        
        return decrypted_data.decode('utf-8')
    except Exception as e:
        print(f"解密错误: {e}")
        return None


# def enc_params_mini(params):
#     public_key = RSA.import_key(base64.b64decode(
#         'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3PCwLdfIox03T91joBvjtoDqiQ5x3tTOfpHs3LtiqMMEafls6b0YWtgB1dse1W5m+FpeusVkCOkQxB4SZDH6tuerIknnmB/Hsq5wgEkIvO5Pff9biig6AyoAkdWpSek/1/B7zYIepYY0lxKQIDAQAB'))
#     rsa = PKCS1_v1_5.new(public_key)
#     enc_data = rsa.encrypt(params.encode('utf-8'))
#     return base64.b64encode(enc_data).decode('utf-8')

if __name__ == "__main__":
    res = enc_params('1')
    expect_val = 'BdbaADB0tETX1qM3+rcn6ECpv7OdbFH9WQ+uHfr0+zy3VzxAwRXDPbM7OqL7xv0c/4ONfN4yyzhGHHAYsdu5JvVlYf3Fnt8qp3CRu1juUwSKDGl+aUSiuk6edwqYsOMp4U9FPxfSyDNz0c/3UpaGXFSiDnz3CntAUklw05JYErg='

    print(f"实际输出: {res}")
    print(f"期望输出: {expect_val}")
    print(f"长度: 实际={len(res) if res else 0}, 期望={len(expect_val)}")
    if res == expect_val:
        print('success')
    else:
        print('failed')