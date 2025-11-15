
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
 
from urllib.parse import quote

from enc_parem_tools import enc_params 
 
def get_uuid():
    hex_digits = "0123456789abcdef"
    s = [random.choice(hex_digits) for _ in range(32)]
 
    s[14] = '4'
    s[19] = hex_digits[(ord(s[19]) & 3) | 8]
    s[8] = s[13] = s[18] = s[23]
 
    return ''.join(s)
 
def get_sign(params, request_id, timestamp):
    md5 = hashlib.md5()
    md5.update((params + request_id + timestamp).encode('utf-8'))
    return md5.hexdigest()
 
 
def dec_data(enc_data):
    key = "C8EB5514AF5ADDB94B2207B08C66601C".encode('utf-8')
    iv = '55DD79C6F04E1A67'.encode('utf-8')
    aes = AES.new(key, AES.MODE_CBC, iv=iv)
 
    dec_data = unpad(aes.decrypt(base64.b64decode(enc_data)), AES.block_size)
    return dec_data.decode('utf-8')
 
 
def dict_to_json_sorted(data):
    """
    将字典转换为 JSON 字符串，key 按照 ASCII 码序排列
    
    Args:
        data: 输入的字典
        
    Returns:
        JSON 字符串，key 按 ASCII 码序排列
    """
    return json.dumps(data, sort_keys=True, ensure_ascii=False)


def main():

    params = {'taxonid': '',
        'startTime': '2025-11-01',
        'endTime': '2025-11-08',
        'province': quote('北京市'),
        'city': quote('北京市'),
        'district': quote('朝阳区'),
        'pointname': '',
        'username': '',
        'serial_id': '',
        'ctime': '',
        'version': 'CH4',
        'state': '',
        'mode':"0",
        'taxon_month': '11',
        'outside_type':"0",
        'limit':"10",
        'page':"1"
 }


    timestamp = str(int(time.time() * 1000))

    params = dict_to_json_sorted(params).replace(' ','')
    request_id = get_uuid()
    sign = get_sign(params, request_id, timestamp)

    headers = {
        'Accept': 'application/json, text/javascript, */*; q=0.01',
        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6,zh-TW;q=0.5',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        'Origin': 'https://www.birdreport.cn',
        'Pragma': 'no-cache',
        'Referer': 'https://www.birdreport.cn/',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0',
        'requestId': request_id,
        'sign': sign,
        'timestamp': timestamp,
    }

    try:
        data = enc_params(params)
        # data = data_enc
        response = requests.post('https://api.birdreport.cn/front/record/activity/taxon', headers=headers, data=data)
        response.raise_for_status()  # Raise an error for bad responses
        enc_data = response.json().get('data', [])
        if enc_data:
            decrypted_data = dec_data(enc_data)
            print(decrypted_data)
            # extracted_data = extract_data(decrypted_data)
            # all_extracted_data.extend(extracted_data)  # 累积数据
            print(f'页面数据提取完成')
        else:
            print(f"页面没有返回数据")
    except Exception as e:
        print(f"页面发生错误: {e}") 
if __name__ == "__main__":
    main()