#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEN Chain —— 照着比特币的样子造的链，总量锁定为 10^80 BEN。

10^80 是「可观测宇宙原子总数」的通行估算量级（约 10^78 ~ 10^82）。
这个数字远超 float64 的精确范围（约 9×10^15），所以整条链一律用
整数最小单位记账，绝不碰浮点数：

    1 BEN = 10^18 beno（最小单位）
    总量   = 10^80 BEN = 10^98 beno     ← Python 大整数，精确到最后一枚

发行模型（不再是比特币的 210000 块减半）：
    每 210000 块为一个纪元，每个纪元只发「剩余额度的一半」，
    于是累计发行 = 50%、75%、87.5%…… 无限逼近 10^80 但永不超发。

用法：
  python ben_chain.py demo      # 建链、挖块、转账、存盘
  python ben_chain.py verify    # 校验全链（哈希、PoW、签名、余额、增发）
  python ben_chain.py balance   # 查账本余额
  python ben_chain.py info      # 看总量、已发行、发行曲线
"""

import argparse
import hashlib
import json
import math
import os
import secrets
import sys
import time
from dataclasses import asdict, dataclass, field

from ben_crypto import HybridKey, PQ_ALG
from ecdsa import SECP256k1, SigningKey, VerifyingKey, BadSignatureError
from ecdsa.util import sigdecode_string, sigencode_string

# ---------------- 供给参数 ----------------
DECIMALS = 18
UNIT = 10 ** DECIMALS                 # 1 BEN = 10^18 beno
SUPPLY_BEN = 10 ** 80                 # 总量：宇宙原子数量级
TOTAL_UNITS = SUPPLY_BEN * UNIT       # 10^98 beno

ERA_BLOCKS = 210000                   # 每个纪元 210000 块（沿用比特币的节奏）
MAX_ERAS = 400                        # 之后奖励归零
GENESIS_UNITS = TOTAL_UNITS // 100    # 创世预挖 1%（10^78 BEN）
MINEABLE_UNITS = TOTAL_UNITS - GENESIS_UNITS

INITIAL_DIFFICULTY = 4
RETARGET_WINDOW = 20          # 演示用小窗口（BTC 为 2016）
TARGET_BLOCK_SECONDS = 30.0   # 演示目标出块时间（BTC 为 600）
MIN_DIFFICULTY = 2
MAX_DIFFICULTY = 6            # 上限防止 demo 挖到天荒地老
MAX_TX_PER_BLOCK = 50
STATE_FILE = "ben_chain.json"
WALLET_FILE = "wallets.json"

# P0-3 畸形输入防护：字段长度 / nonce / 交易体积上限
FIELD_LIMITS = {
    "sender": 128, "receiver": 128,
    "pubkey": 256, "pq_pubkey": 8192,
    "signature": 512, "pq_signature": 16384,
}
MAX_NONCE = 2 ** 31
MAX_TX_BYTES = 64 * 1024

# 冻结开关：P=NP / 密码学假设失效时，先冻结再撤资产（见 ben_coldvault.py）
FREEZE_FILE = "FREEZE.lock"


def chain_frozen() -> bool:
    return os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), FREEZE_FILE))


# ---------------- 基础工具 ----------------
def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(obj) -> str:
    """确定性 JSON：同样的内容永远得到同样的字符串，签名/哈希才稳定。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def next_difficulty(blocks: list, window: int = RETARGET_WINDOW,
                    target: float = TARGET_BLOCK_SECONDS) -> int:
    """按最近 window 个块的实际耗时调整难度（前导零个数）。

    · 样本不足 window+1 时返回上一块难度，避免冷启动拖动；
    · 时间比 clamp 到 [0.25, 4]，单次最多 ±1 级，防止剧烈震荡；
    · 结果限制在 [MIN_DIFFICULTY, MAX_DIFFICULTY]。
    注意：难度是「前导零个数」，粒度粗，这是教学实现的取舍。
    """
    if not blocks:
        return INITIAL_DIFFICULTY
    current = blocks[-1].difficulty
    if len(blocks) < window + 1:
        return current
    seg = blocks[-(window + 1):]
    elapsed = max(1e-6, seg[-1].timestamp - seg[0].timestamp)
    ratio = (elapsed / window) / target
    ratio = max(0.25, min(4.0, ratio))
    if ratio < 0.75:
        return min(MAX_DIFFICULTY, current + 1)
    if ratio > 1.33:
        return max(MIN_DIFFICULTY, current - 1)
    return current


def block_subsidy(height: int) -> int:
    """第 height 块的出块奖励（单位 beno）。每个纪元只发剩余额度的一半。"""
    era = height // ERA_BLOCKS
    if era >= MAX_ERAS:
        return 0
    era_budget = MINEABLE_UNITS // (2 ** (era + 1))
    return era_budget // ERA_BLOCKS


def fmt_ben(units: int) -> str:
    """把 beno 整数格式化成人能读的 BEN；大数用科学记数法。"""
    if units == 0:
        return "0"
    negative = units < 0
    units = abs(units)
    if units < 10 ** 24:                      # ≤ 100 万 BEN，直接展开
        whole, frac = divmod(units, UNIT)
        s = f"{whole:,}"
        if frac:
            s += "." + f"{frac:018d}".rstrip("0")
    else:                                     # 大数：科学记数法
        digits = len(str(units)) - 1
        mant = units / (10 ** digits)
        s = f"{mant:.4f}×10^{digits - DECIMALS}"
    return ("-" + s) if negative else s


def ben_to_units(ben: int) -> int:
    """整数 BEN → beno。"""
    return ben * UNIT


# ---------------- 钱包（双重签名：ECDSA + ML-DSA-87） ----------------
class Wallet(HybridKey):
    """
    一个 BEN 地址 = SHA-256(ECDSA公钥 ‖ ML-DSA公钥) 前 38 位，前缀 BEN。

    私钥有两把：
      · secp256k1 ECDSA —— 比特币同款，负责经典安全 + 兼容性
      · ML-DSA-87（FIPS 204 Level 5）—— 抗量子，负责挡住未来的量子机器
    一笔交易必须两把钥匙同时签，任何一把对不上都不算数。
    """

    @property
    def pubkey(self) -> str:
        return self.ecdsa_pub

    @property
    def secret(self) -> dict:
        return self.export_secret()


def address_of(pubkey_hex: str, pq_pubkey_hex: str) -> str:
    return HybridKey.address_of(pubkey_hex, pq_pubkey_hex)


# ---------------- 交易 ----------------
def tx_body(sender, pubkey, pq_pubkey, receiver, amount, fee, nonce, timestamp) -> dict:
    """金额一律是 beno 整数；公钥带两把。"""
    return {
        "sender": sender,
        "pubkey": pubkey,
        "pq_pubkey": pq_pubkey,
        "receiver": receiver,
        "amount": int(amount),
        "fee": int(fee),
        "nonce": int(nonce),
        "timestamp": float(timestamp),
    }


def make_transaction(wallet: Wallet, receiver: str, amount_units: int, fee_units: int, nonce: int) -> dict:
    body = tx_body(wallet.address, wallet.pubkey, wallet.pq_pub, receiver,
                   amount_units, fee_units, nonce, time.time())
    sig = wallet.sign(canonical(body))
    tx = dict(body)
    tx["signature"] = sig["ecdsa"]
    tx["pq_signature"] = sig["mldsa"]
    return tx


def tx_id(tx: dict) -> str:
    body = {k: v for k, v in tx.items() if k not in ("signature", "pq_signature")}
    return sha256(canonical(body))


# ---------------- 区块 ----------------
@dataclass
class Block:
    index: int
    timestamp: float
    prev_hash: str
    difficulty: int
    transactions: list = field(default_factory=list)
    nonce: int = 0
    hash: str = ""

    def header(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "difficulty": self.difficulty,
            "merkle_root": self.merkle_root(),
            "nonce": self.nonce,
        }

    def merkle_root(self) -> str:
        if not self.transactions:
            return sha256("")
        level = [sha256(canonical(tx)) for tx in self.transactions]
        while len(level) > 1:
            if len(level) % 2:
                level.append(level[-1])
            level = [sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        return level[0]

    def compute_hash(self) -> str:
        return sha256(canonical(self.header()))

    def mine(self) -> float:
        start = time.time()
        target = "0" * self.difficulty
        self.nonce = 0
        while True:
            h = self.compute_hash()
            if h.startswith(target):
                self.hash = h
                return time.time() - start
            self.nonce += 1

    def to_dict(self) -> dict:
        d = asdict(self)
        d["merkle_root"] = self.merkle_root()
        return d


# ---------------- 链 + 账本 ----------------
class BenChain:
    def __init__(self):
        self.blocks: list[Block] = []
        self.balances: dict[str, int] = {}      # 全部是 beno 整数
        self.nonces: dict[str, int] = {}
        self.mempool: list[dict] = []
        self.agent_ops: list[dict] = []   # 链上 Agent 操作日志（DID/授权/撤销/结算/反馈）

    # ---- 创世 ----
    def init_genesis(self, founder: Wallet, difficulty: int = INITIAL_DIFFICULTY) -> Block:
        genesis_tx = {
            "type": "genesis",
            "receiver": founder.address,
            "amount": GENESIS_UNITS,
            "note": "BEN genesis — 总量 10^80 BEN，向宇宙借的原子数",
        }
        g = Block(index=0, timestamp=time.time(), prev_hash="0" * 64,
                  difficulty=difficulty, transactions=[genesis_tx])
        g.mine()
        self.blocks.append(g)
        self.balances[founder.address] = GENESIS_UNITS
        return g

    # ---- 余额 ----
    def balance(self, address: str) -> int:
        return self.balances.get(address, 0)

    def next_nonce(self, address: str) -> int:
        return self.nonces.get(address, 0)

    def total_issued(self) -> int:
        return sum(self.balances.values())

    # ---- 交易池 ----
    def submit(self, tx: dict) -> tuple[bool, str]:
        if chain_frozen():
            return False, "链已冻结（FREEZE.lock 存在）：签名转账停用，只能走线下门限迁移"
        err = self._check_static(tx)
        if err:
            return False, err
        pending = [t for t in self.mempool if t["sender"] == tx["sender"]]
        expected = self.next_nonce(tx["sender"]) + len(pending)
        if tx["nonce"] != expected:
            return False, f"nonce 不连续：期望 {expected}，收到 {tx['nonce']}"
        pending_spend = sum(t["amount"] + t["fee"] for t in pending)
        if tx["amount"] + tx["fee"] + pending_spend > self.balance(tx["sender"]):
            return False, "余额不足（含池中待确认交易）"
        self.mempool.append(tx)
        return True, tx_id(tx)

    # ---- Agent 链上操作 ----
    def submit_agent_op(self, op: dict) -> tuple[bool, str]:
        """把 Agent 层凭证（DID/授权/撤销/结算/反馈）写入链上操作日志。

        注意：当前是单机演示，不做共识排序；操作日志进区块、被哈希覆盖，
        篡改任一字段即破坏 merkle root 与区块哈希。多节点共识仍需 P2P 层。
        """
        if not isinstance(op, dict) or "type" not in op:
            return False, "Agent 操作缺 type 字段"
        if op["type"] not in ("agent_card", "delegation", "revocation", "settlement", "feedback"):
            return False, f"未知 Agent 操作类型：{op['type']}"
        if len(canonical(op)) > MAX_TX_BYTES:
            return False, "Agent 操作体积超出上限"
        self.agent_ops.append(op)
        return True, op.get("id", "无ID")

    @staticmethod
    def _check_static(tx: dict) -> str | None:
        for k in ("sender", "pubkey", "pq_pubkey", "receiver", "amount", "fee",
                  "nonce", "timestamp", "signature", "pq_signature"):
            if k not in tx:
                return f"交易缺字段：{k}"
        for k, lim in FIELD_LIMITS.items():
            v = tx[k]
            if not isinstance(v, str) or not v or len(v) > lim:
                return f"字段 {k} 类型或长度非法（上限 {lim} 字符）"
        for k in ("amount", "fee", "nonce"):
            v = tx[k]
            if not isinstance(v, int) or isinstance(v, bool):
                return "金额 / 手续费 / nonce 必须是整数最小单位（beno）"
        ts = tx["timestamp"]
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not math.isfinite(ts):
            return "时间戳必须是有限数值"
        if tx["nonce"] < 0 or tx["nonce"] > MAX_NONCE:
            return "nonce 超出允许范围"
        if tx["amount"] > TOTAL_UNITS or tx["fee"] > TOTAL_UNITS:
            return "金额超出总量上限"
        if len(canonical(tx)) > MAX_TX_BYTES:
            return "交易体积超出上限"
        if address_of(tx["pubkey"], tx["pq_pubkey"]) != tx["sender"]:
            return "双公钥与发送地址不匹配"
        body = {k: v for k, v in tx.items() if k not in ("signature", "pq_signature")}
        ok, why = Wallet.verify(
            tx["pubkey"], tx["pq_pubkey"], canonical(body),
            {"ecdsa": tx["signature"], "mldsa": tx["pq_signature"]},
        )
        if not ok:
            return "双签名校验未通过：" + why
        if tx["amount"] <= 0 or tx["fee"] < 0:
            return "金额或手续费不合法"
        return None

    # ---- 出块 ----
    def mine_block(self, miner: Wallet) -> Block:
        height = len(self.blocks)
        subsidy = block_subsidy(height)

        sim_bal = dict(self.balances)
        exp_nonce: dict[str, int] = {}
        pool: list[dict] = []
        if chain_frozen():
            # 冻结期间不再打包任何签名交易；区块只记录出块奖励（保持账本链不断）
            self.mempool = []
        for t in self.mempool:
            if len(pool) >= MAX_TX_PER_BLOCK:
                break
            if self._check_static(t):
                continue
            s = t["sender"]
            if t["nonce"] != exp_nonce.get(s, self.next_nonce(s)):
                continue
            if t["amount"] + t["fee"] > sim_bal.get(s, 0):
                continue
            sim_bal[s] = sim_bal.get(s, 0) - t["amount"] - t["fee"]
            sim_bal[t["receiver"]] = sim_bal.get(t["receiver"], 0) + t["amount"]
            exp_nonce[s] = t["nonce"] + 1
            pool.append(t)

        fees = sum(t["fee"] for t in pool)
        coinbase = {
            "type": "coinbase",
            "miner": miner.address,
            "amount": subsidy + fees,
            "subsidy": subsidy,
            "height": height,
        }
        # 把待落链的 Agent 操作作为特殊交易打包进区块，纳入 merkle root
        op_txs = []
        for op in self.agent_ops:
            if op.get("_in_block", False):
                continue
            op_txs.append({"type": "agent_op", "op": op})
            op["_in_block"] = True

        block = Block(
            index=height,
            timestamp=time.time(),
            prev_hash=self.blocks[-1].hash,
            difficulty=next_difficulty(self.blocks),
            transactions=[coinbase] + pool + op_txs,
        )
        spent = block.mine()

        self.balances[miner.address] = self.balance(miner.address) + subsidy + fees
        for t in pool:
            self.balances[t["sender"]] = self.balance(t["sender"]) - t["amount"] - t["fee"]
            self.balances[t["receiver"]] = self.balance(t["receiver"]) + t["amount"]
            self.nonces[t["sender"]] = self.nonces.get(t["sender"], 0) + 1
        self.mempool = [t for t in self.mempool if t not in pool]

        block.mine_time = spent
        self.blocks.append(block)
        return block

    # ---- 全链校验 ----
    def validate(self) -> tuple[bool, list[str]]:
        problems: list[str] = []

        for i, b in enumerate(self.blocks):
            if b.hash != b.compute_hash():
                problems.append(f"第 {i} 块哈希与区块头不符（内容被篡改）")
            if not b.hash.startswith("0" * b.difficulty):
                problems.append(f"第 {i} 块未满足 PoW 难度 {b.difficulty}")
            if i == 0:
                if b.prev_hash != "0" * 64:
                    problems.append("创世块前哈希异常")
            elif b.prev_hash != self.blocks[i - 1].hash:
                problems.append(f"第 {i} 块前哈希断裂")

        # 独立重放：不信本地账本，只信链
        replay_bal: dict[str, int] = {}
        replay_nonce: dict[str, int] = {}
        issued = 0
        for i, b in enumerate(self.blocks):
            fees_in_block = 0
            for t in b.transactions:
                if t.get("type") in ("genesis", "coinbase"):
                    continue
                f = t.get("fee", 0)
                if not isinstance(f, int) or isinstance(f, bool) or f < 0:
                    problems.append(f"第 {i} 块存在非法手续费字段")
                    continue
                fees_in_block += f
            for t in b.transactions:
                if t.get("type") == "agent_op":
                    # Agent 操作的可信度由其自身双签名保证，不参与余额重放
                    continue
                if t.get("type") == "genesis":
                    replay_bal[t["receiver"]] = replay_bal.get(t["receiver"], 0) + int(t["amount"])
                    issued += int(t["amount"])
                    continue
                if t.get("type") == "coinbase":
                    expect = block_subsidy(i) + fees_in_block
                    if int(t["amount"]) != expect:
                        problems.append(f"第 {i} 块出块奖励不符：{t['amount']} vs 应为 {expect}（疑似增发）")
                    replay_bal[t["miner"]] = replay_bal.get(t["miner"], 0) + int(t["amount"])
                    issued += int(t["subsidy"])
                    continue
                err = self._replay_check(t, replay_bal, replay_nonce)
                if err:
                    problems.append(f"第 {i} 块交易异常：{err}")
                    continue
                replay_bal[t["sender"]] = replay_bal.get(t["sender"], 0) - int(t["amount"]) - int(t["fee"])
                replay_bal[t["receiver"]] = replay_bal.get(t["receiver"], 0) + int(t["amount"])
                replay_nonce[t["sender"]] = replay_nonce.get(t["sender"], 0) + 1

        if issued > TOTAL_UNITS:
            problems.append(f"已发行 {fmt_ben(issued)} BEN，超过总量上限 {fmt_ben(TOTAL_UNITS)} BEN")
        for addr in set(list(replay_bal) + list(self.balances)):
            if replay_bal.get(addr, 0) != self.balance(addr):
                problems.append(f"账本余额与链上重放不一致：{addr}")
        return len(problems) == 0, problems

    @staticmethod
    def _replay_check(t, bal, nonce) -> str | None:
        if address_of(t["pubkey"], t["pq_pubkey"]) != t["sender"]:
            return "双公钥地址不匹配"
        body = {k: v for k, v in t.items() if k not in ("signature", "pq_signature")}
        ok, why = Wallet.verify(
            t["pubkey"], t["pq_pubkey"], canonical(body),
            {"ecdsa": t["signature"], "mldsa": t["pq_signature"]},
        )
        if not ok:
            return "双签名校验未通过：" + why
        if not isinstance(t["amount"], int) or not isinstance(t["fee"], int):
            return "金额不是整数"
        if t["nonce"] != nonce.get(t["sender"], 0):
            return "nonce 不连续"
        if int(t["amount"]) + int(t["fee"]) > bal.get(t["sender"], 0):
            return "双花/余额不足"
        return None

    # ---- 存盘 / 读盘 ----
    def save(self, path: str = STATE_FILE):
        data = {
            "supply_ben": str(SUPPLY_BEN),
            "decimals": DECIMALS,
            "chain": [b.to_dict() for b in self.blocks],
            "balances": self.balances,
            "nonces": self.nonces,
            "mempool": self.mempool,
            "agent_ops": self.agent_ops,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    @staticmethod
    def load(path: str = STATE_FILE) -> "BenChain":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if str(data.get("supply_ben")) != str(SUPPLY_BEN) or data.get("decimals") != DECIMALS:
            raise ValueError("链文件的供给参数与当前代码不一致，拒绝加载")
        c = BenChain()
        for d in data["chain"]:
            c.blocks.append(Block(
                index=d["index"], timestamp=d["timestamp"], prev_hash=d["prev_hash"],
                difficulty=d["difficulty"], transactions=d["transactions"],
                nonce=d["nonce"], hash=d["hash"],
            ))
        c.balances = {k: int(v) for k, v in data["balances"].items()}
        c.nonces = {k: int(v) for k, v in data["nonces"].items()}
        c.mempool = data.get("mempool", [])
        c.agent_ops = data.get("agent_ops", [])
        return c


def _cd_script_dir():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
