#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEN Crypto —— 给 BEN 链加固的抗量子密码层。

先说清楚一件事，免得你被名字骗了：
    比特币用的 secp256k1 + ECDSA **不是**抗量子的。量子计算机跑 Shor 算法，
    能在多项式时间内从公钥反推出私钥——也就是说，未来的量子机器可以把
    BTC 地址里的钱直接提走。所以"在 BTC 的算法上加一层"才是正确做法：
    BTC 那套原样保留（兼容、验证老交易），再叠一层后量子签名。

本文件提供三样东西：

1) 双重签名（Hybrid Signature）
   · 第一重  secp256k1 / ECDSA   —— 比特币同款，256 位椭圆曲线
   · 第二重  ML-DSA-87           —— NIST FIPS 204 后量子标准，Level 5（最高）
   · 验证时必须**两重都过**。量子机器能破第一重，但破不了第二重；
     经典机器两重都破不了。这叫"双保险"，任何一层失守都还有另一层。

2) 抗量子密钥库（Keystore）
   · Argon2id（内存硬 KDF，抗 GPU/ASIC 暴力）派生 256 位密钥
   · AES-256-GCM 认证加密（防篡改、防伪造）
   · Argon2id 基于内存硬函数，Grover 只能把搜索量开根号，
     256 位密钥在量子下仍有 128 位强度，够用到宇宙冷却。

3) 自检命令，随时确认这套东西没坏。

用法：
  python ben_crypto.py selftest
  python ben_crypto.py keygen   --out mykey.json
  python ben_crypto.py seal     --in wallets.json --out wallets.vault --password "口令"
  python ben_crypto.py unseal   --in wallets.vault --out wallets.json --password "口令"

诚实的安全边界：
  · ML-DSA 的安全性建立在"格问题"难解之上，目前没有已知量子算法能有效攻击；
    但后量子密码是 2024 年才标准化，长期风险仍在评估中——所以这里没有
    抛弃 ECDSA，而是两套并存，赌任何一套都不至于同时崩。
  · "无法破解"这句话在密码学里不存在。能做的是：让已知最强的攻击手段都失效，
    并且把密钥保管好。密钥泄露，任何算法都救不了。
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import time

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from dilithium_py.ml_dsa import ML_DSA_87
from ecdsa import SECP256k1, SigningKey, VerifyingKey, BadSignatureError
from ecdsa.util import sigdecode_string, sigencode_string

# ---------------- 参数 --------------
PQ_ALG = "ML-DSA-87"          # FIPS 204，NIST 安全等级 5（最高）
PQ_LEVEL = 5
ARGON_TIME = 4                # 迭代次数
ARGON_MEM_MB = 256            # 内存 256 MiB（默认；可用 --memory-mb 调）
ARGON_PARALLEL = 4
MAGIC = b"BENVAULT1"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------------- 双重密钥 ----------------
class HybridKey:
    """
    一把钥匙 = 两条私钥：
      · ECDSA secp256k1（比特币曲线）
      · ML-DSA-87（后量子）
    地址 = SHA-256(ECDSA公钥 || ML-DSA公钥) 的前 38 位，前缀 BEN。
    """

    def __init__(self, ecdsa_sk_hex: str | None = None, mldsa_sk_hex: str | None = None):
        if ecdsa_sk_hex:
            self._ecdsa_sk = SigningKey.from_string(bytes.fromhex(ecdsa_sk_hex), curve=SECP256k1)
        else:
            self._ecdsa_sk = SigningKey.generate(curve=SECP256k1)

        if mldsa_sk_hex:
            self.mldsa_sk = bytes.fromhex(mldsa_sk_hex)
            self.mldsa_pub = ML_DSA_87.pk_from_sk(self.mldsa_sk)
        else:
            self.mldsa_pub, self.mldsa_sk = ML_DSA_87.keygen()

        self.ecdsa_pub = self._ecdsa_sk.verifying_key.to_string().hex()
        self.pq_pub = self.mldsa_pub.hex()
        self.address = self.address_of(self.ecdsa_pub, self.pq_pub)

    # ---- 地址 ----
    @staticmethod
    def address_of(ecdsa_pub_hex: str, pq_pub_hex: str) -> str:
        digest = hashlib.sha256(bytes.fromhex(ecdsa_pub_hex) + bytes.fromhex(pq_pub_hex)).hexdigest()
        return "BEN" + digest[:38]

    # ---- 签名（两重） ----
    def sign(self, message: str) -> dict:
        """对 message 同时做 ECDSA 和 ML-DSA-87 签名。"""
        msg_bytes = message.encode("utf-8")
        ecdsa_sig = self._ecdsa_sk.sign_deterministic(
            msg_bytes, hashfunc=hashlib.sha256, sigencode=sigencode_string
        ).hex()
        pq_sig = ML_DSA_87.sign(self.mldsa_sk, msg_bytes).hex()
        return {"ecdsa": ecdsa_sig, "mldsa": pq_sig}

    @staticmethod
    def verify(ecdsa_pub_hex: str, pq_pub_hex: str, message: str, signature: dict) -> tuple[bool, str]:
        """两重都通过才算通过；返回 (是否通过, 失败原因)。"""
        if not isinstance(signature, dict) or "ecdsa" not in signature or "mldsa" not in signature:
            return False, "签名字段残缺（必须是 ecdsa + mldsa 两重）"
        msg_bytes = message.encode("utf-8")

        try:
            vk = VerifyingKey.from_string(bytes.fromhex(ecdsa_pub_hex), curve=SECP256k1)
            ok_ecdsa = vk.verify(
                bytes.fromhex(signature["ecdsa"]), msg_bytes,
                hashfunc=hashlib.sha256, sigdecode=sigdecode_string,
            )
        except (BadSignatureError, ValueError):
            ok_ecdsa = False
        if not ok_ecdsa:
            return False, "ECDSA 签名无效"

        try:
            ok_pq = ML_DSA_87.verify(bytes.fromhex(pq_pub_hex), msg_bytes, bytes.fromhex(signature["mldsa"]))
        except (ValueError, TypeError):
            ok_pq = False
        if not ok_pq:
            return False, "ML-DSA-87 抗量子签名无效"

        return True, "ECDSA ✓ + ML-DSA-87 ✓"

    # ---- 导出 / 导入 ----
    def export_secret(self) -> dict:
        return {
            "alg": PQ_ALG,
            "level": PQ_LEVEL,
            "address": self.address,
            "ecdsa_secret": self._ecdsa_sk.to_string().hex(),
            "mldsa_secret": self.mldsa_sk.hex(),
            "ecdsa_pub": self.ecdsa_pub,
            "pq_pub": self.pq_pub,
        }

    @classmethod
    def from_secret(cls, data: dict) -> "HybridKey":
        return cls(data["ecdsa_secret"], data["mldsa_secret"])

    def public(self) -> dict:
        return {"address": self.address, "ecdsa_pub": self.ecdsa_pub, "pq_pub": self.pq_pub, "alg": PQ_ALG}


# ---------------- 抗量子密钥库 ----------------
def _derive_key(password: str, salt: bytes, mem_mb: int, t: int, p: int) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=mem_mb * 1024,
        parallelism=p,
        hash_len=32,
        type=Type.ID,
    )


def seal(plaintext: bytes, password: str, mem_mb: int = ARGON_MEM_MB,
         t: int = ARGON_TIME, p: int = ARGON_PARALLEL, aead: str = "aes-256-gcm") -> bytes:
    """口令 + Argon2id + AES-256-GCM（或 ChaCha20-Poly1305）加密任意字节串。"""
    if not password:
        raise ValueError("口令不能为空——空口令等于没锁")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    header = {
        "v": 1,
        "kdf": "argon2id",
        "mem_mb": mem_mb, "t": t, "p": p,
        "salt": salt.hex(),
        "aead": aead,
        "nonce": nonce.hex(),
        "aad": "BENVAULT/1",
    }
    key = _derive_key(password, salt, mem_mb, t, p)
    aad = canonical(header).encode("utf-8")
    if aead == "aes-256-gcm":
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    elif aead == "chacha20-poly1305":
        ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    else:
        raise ValueError("不支持的 AEAD：" + aead)
    hdr_bytes = canonical(header).encode("utf-8")
    return MAGIC + len(hdr_bytes).to_bytes(4, "big") + hdr_bytes + ct


def unseal(blob: bytes, password: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("不是 BEN 密钥库文件（魔数不符）")
    off = len(MAGIC)
    hlen = int.from_bytes(blob[off:off + 4], "big")
    off += 4
    header = json.loads(blob[off:off + hlen].decode("utf-8"))
    off += hlen
    ct = blob[off:]

    key = _derive_key(password, bytes.fromhex(header["salt"]),
                      header["mem_mb"], header["t"], header["p"])
    aad = canonical(header).encode("utf-8")
    nonce = bytes.fromhex(header["nonce"])
    if header["aead"] == "aes-256-gcm":
        return AESGCM(key).decrypt(nonce, ct, aad)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


# ---------------- CLI ----------------
def cmd_selftest(_args):
    print("=" * 68)
    print("  BEN Crypto 自检")
    print("=" * 68)

    t0 = time.time()
    key = HybridKey()
    print(f"\n[1] 双重密钥生成        {time.time()-t0:.2f}s")
    print(f"    地址                {key.address}")
    print(f"    ECDSA 公钥          {len(key.ecdsa_pub)} hex chars (secp256k1, 64B)")
    print(f"    ML-DSA 公钥         {len(key.pq_pub)} hex chars ({len(key.mldsa_pub)}B)")
    print(f"    ML-DSA 私钥         {len(key.mldsa_sk)}B")

    msg = "BEN-转账：Alice→Bob 1×10^75 BEN"
    t0 = time.time()
    sig = key.sign(msg)
    print(f"\n[2] 双重签名            {time.time()-t0:.2f}s")
    print(f"    ECDSA 签名          {len(sig['ecdsa'])} hex chars")
    print(f"    ML-DSA 签名         {len(sig['mldsa'])} hex chars ({len(sig['mldsa'])//2}B)")

    t0 = time.time()
    ok, why = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, sig)
    print(f"[3] 双验通过            {ok} ({why})  {time.time()-t0:.2f}s")

    ok2, why2 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg + " ", sig)
    print(f"[4] 改一个字            {ok2} ({why2})   ← 必须 False")

    bad = dict(sig)
    flip = "0" if sig["mldsa"][0] != "0" else "1"
    bad["mldsa"] = flip + sig["mldsa"][1:]
    ok3, why3 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, bad)
    print(f"[5] 伪造抗量子签名      {ok3} ({why3})  ← 必须 False")

    sig2 = key.sign("另一条消息")
    forged = {"ecdsa": sig2["ecdsa"], "mldsa": sig["mldsa"]}
    ok4, why4 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg, forged)
    print(f"[6] 换用别处的抗量子签名 {ok4} ({why4}) ← 必须 False")

    # 量子攻击模拟：假设 Shor 已破 ECDSA，拿到 ECDSA 私钥
    print(f"\n[7] 量子攻击模拟（Shor 破 ECDSA）")
    ecdsa_only_sig = key._ecdsa_sk.sign_deterministic(
        msg.encode(), hashfunc=hashlib.sha256, sigencode=sigencode_string).hex()
    pq_random = secrets.token_bytes(4627).hex()
    ok5, why5 = HybridKey.verify(key.ecdsa_pub, key.pq_pub, msg,
                                 {"ecdsa": ecdsa_only_sig, "mldsa": pq_random})
    print(f"    只有 ECDSA 有效签名 + 伪造 ML-DSA → {ok5} ({why5}) ← 必须 False")

    # 密钥库
    print(f"\n[8] 抗量子密钥库（Argon2id 64MiB + AES-256-GCM，测试用小参数）")
    payload = canonical(key.export_secret()).encode("utf-8")
    t0 = time.time()
    vault = seal(payload, "CorrectHorseBatteryStaple", mem_mb=64)
    print(f"    封存                {time.time()-t0:.2f}s，{len(payload)}B → {len(vault)}B")
    t0 = time.time()
    back = unseal(vault, "CorrectHorseBatteryStaple")
    print(f"    解封                {time.time()-t0:.2f}s，还原一致 {back == payload}")

    try:
        unseal(vault, "wrong-password")
        print("    错口令             竟然解开了 ❌")
    except Exception as e:
        print(f"    错口令             被拒绝 ✅ ({type(e).__name__})")

    tampered = bytearray(vault)
    tampered[-1] ^= 0x01
    try:
        unseal(bytes(tampered), "CorrectHorseBatteryStaple")
        print("    篡改密文           竟然解开了 ❌")
    except Exception as e:
        print(f"    篡改密文           被拒绝 ✅ ({type(e).__name__})")

    print(f"\n全部自检完成。")
    return 0


def cmd_keygen(args):
    key = HybridKey()
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(key.export_secret(), f, ensure_ascii=False, indent=2)
    print(f"已生成双重密钥 → {args.out}")
    print(f"地址 {key.address}")
    print("警告：这个文件里是明文私钥，请立刻用 seal 封存，或放到离线介质。")


def cmd_seal(args):
    if not os.path.exists(args.infile):
        print(f"输入文件不存在：{args.infile}")
        return 1
    data = open(args.infile, "rb").read()
    t0 = time.time()
    blob = seal(data, args.password, mem_mb=args.memory_mb, aead=args.aead)
    with open(args.out, "wb") as f:
        f.write(blob)
    print(f"已封存 {args.infile} → {args.out}（{len(data)}B → {len(blob)}B，{time.time()-t0:.2f}s）")
    return 0


def cmd_unseal(args):
    if not os.path.exists(args.infile):
        print(f"输入文件不存在：{args.infile}")
        return 1
    blob = open(args.infile, "rb").read()
    t0 = time.time()
    try:
        data = unseal(blob, args.password)
    except Exception as e:
        print(f"解封失败：{type(e).__name__} —— 口令错误或文件被篡改")
        return 2
    with open(args.out, "wb") as f:
        f.write(data)
    print(f"已解封 → {args.out}（{len(blob)}B → {len(data)}B，{time.time()-t0:.2f}s）")
    return 0


def main():
    p = argparse.ArgumentParser(description="BEN Crypto —— 双重签名 + 抗量子密钥库")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("selftest").set_defaults(func=cmd_selftest)

    kg = sub.add_parser("keygen"); kg.add_argument("--out", default="ben_key.json"); kg.set_defaults(func=cmd_keygen)

    sl = sub.add_parser("seal")
    sl.add_argument("--in", dest="infile", required=True)
    sl.add_argument("--out", required=True)
    sl.add_argument("--password", required=True)
    sl.add_argument("--memory-mb", type=int, default=ARGON_MEM_MB)
    sl.add_argument("--aead", default="aes-256-gcm", choices=["aes-256-gcm", "chacha20-poly1305"])
    sl.set_defaults(func=cmd_seal)

    us = sub.add_parser("unseal")
    us.add_argument("--in", dest="infile", required=True)
    us.add_argument("--out", required=True)
    us.add_argument("--password", required=True)
    us.set_defaults(func=cmd_unseal)

    args = p.parse_args()
    if not getattr(args, "func", None):
        p.print_help()
        return 0
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
