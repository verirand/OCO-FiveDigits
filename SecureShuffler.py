# coding=utf-8

import hmac
import hashlib
import struct

class SecureShuffler:
    def __init__(self, seed: bytes):
        self.n = 10
        self.num = 5
        self.is_shuffle = 1
        self.hash_func = hashlib.sha256
        self.key = b'\x00' * 64  # SHA-256的块大小64字节
        self.v = b'\x01' * 32  # SHA-256输出32字节
        self.reseed_counter = 1
        self.reseed_interval = 10000  # 根据NIST标准设定
        # 使用种子更新内部状态
        self._update(seed)

    def _update(self, provided_data: bytes):
        """更新内部状态，符合HMAC-DRBG的更新步骤"""
        # 步骤1: 计算新Key和V的第一部分
        hmac_data = self.v + b'\x00' + provided_data
        new_key = hmac.new(self.key, hmac_data, self.hash_func).digest()
        new_v = hmac.new(new_key, self.v, self.hash_func).digest()

        # 步骤2: 如果存在provided_data，进行第二次更新
        if provided_data:
            hmac_data = new_v + b'\x01' + provided_data
            new_key = hmac.new(new_key, hmac_data, self.hash_func).digest()
            new_v = hmac.new(new_key, new_v, self.hash_func).digest()

        self.key, self.v = new_key, new_v

    def _generate_random_bits(self, num_bytes: int) -> bytes:
        """生成指定字节的随机数据"""
        if self.reseed_counter >= self.reseed_interval:
            raise RuntimeError("Reseed required")

        output = b''
        remaining = num_bytes
        while remaining > 0:
            self.v = hmac.new(self.key, self.v, self.hash_func).digest()
            output += self.v[:min(remaining, len(self.v))]
            remaining -= len(self.v)

        # 生成后更新状态
        self._update(b'')
        self.reseed_counter += 1
        return output

    def _csprng(self) -> int:
        """生成32位无符号整数"""
        random_bytes = self._generate_random_bits(4)
        return struct.unpack(">I", random_bytes)[0]

    def shuffle(self) -> list:
        """Fisher-Yates洗牌算法"""
        arr = list(range(self.n))
        for i in reversed(range(1, self.n)):
            j = self._csprng() % (i + 1)
            arr[i], arr[j] = arr[j], arr[i]
        return arr

    def generate_mapping(self) -> list:
        """生成索引映射关系"""
        result = []
        if self.is_shuffle == 1:
            for k in range(self.num):
                shuffled = self.shuffle()
                result.append(shuffled[0])
        else:
            if self.num in [3,10]:
                shuffled = self.shuffle()
                for k in range(self.num):
                    result.append(shuffled[k]+1)
            else:
                shuffled = self.shuffle()
                for k in range(self.num):
                    result.append(shuffled[k])
        return result
        # return list(zip(range(self.n), shuffled))


if __name__ == '__main__':
    print(SecureShuffler("abcdefg12345".encode('utf-8')).generate_mapping())
