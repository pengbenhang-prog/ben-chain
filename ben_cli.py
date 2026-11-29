#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BEN 命令行入口：demo / verify / balance / info。

主链逻辑在 ben_chain.py，这里只负责把命令接上去。
"""

import argparse
import hashlib
import json
import os
import secrets
import sys
import time

from ecdsa import SECP256k1, VerifyingKey
from ecdsa.util import sigdecode_string, sigencode_string

from ben_chain import (
    BenChain, Wallet, block_subsidy, canonical, fmt_ben, make_transaction, tx_body,
    DECIMALS, ERA_BLOCKS, GENESIS_UNITS, MINEABLE_UNITS, PQ_ALG, STATE_FILE,
    TOTAL_UNITS, WALLET_FILE, _cd_script_dir,
)


def cmd_demo(_args):
    _cd_script_dir()
    print("=" * 72)
    print("  BEN Chain  ·  总量 10^80（宇宙原子数量级）")
    print("=" * 72)
    print(f"  总量      {fmt_ben(TOTAL_UNITS)} BEN（精确整数，记账单位 beno）")
    print(f"  创世预挖  {fmt_ben(GENESIS_UNITS)} BEN = 总量的 1%")
    print(f"  可挖部分  {fmt_ben(MINEABLE_UNITS)} BEN")
    print(f"  首纪元每块奖励 {fmt_ben(block_subsidy(0))} BEN")
    print(f"  签名算法   secp256k1 ECDSA（比特币同款）+ {PQ_ALG}（FIPS 204 · Level 5）")

    founder, miner, alice, bob = Wallet(), Wallet(), Wallet(), Wallet()
    print(f"\n[钱包] 创始人 {founder.address}")

    chain = BenChain()
    t0 = time.time()
    g = chain.init_genesis(founder)
    print(f"[创世] 块 #0  hash {g.hash}")

    plan = [(miner, GENESIS_UNITS // 20), (alice, GENESIS_UNITS // 10), (bob, GENESIS_UNITS // 20)]
    for i, (who, amt) in enumerate(plan):
        tx = make_transaction(founder, who.address, amt, 0, i)
        ok, info = chain.submit(tx)
        print(f"[交易] 创始人 → {who.address[3:19]}…  {fmt_ben(amt)} BEN  {'✓' if ok else info}")

    b1 = chain.mine_block(miner)
    print(f"\n[挖矿] 块 #{b1.index}  难度 {b1.difficulty}  nonce={b1.nonce}  "
          f"{getattr(b1, 'mine_time', 0):.2f}s  含 {len(b1.transactions)} 笔")
    print(f"       出块奖励 {fmt_ben(b1.transactions[0]['subsidy'])} BEN")
    print(f"       hash {b1.hash}")

    amount = GENESIS_UNITS // 1000
    tx = make_transaction(alice, bob.address, amount, 0, 0)
    chain.submit(tx)
    b2 = chain.mine_block(miner)
    print(f"\n[挖矿] 块 #{b2.index}  nonce={b2.nonce}  {getattr(b2, 'mine_time', 0):.2f}s")
    print(f"       Alice → Bob  {fmt_ben(amount)} BEN")

    ok, problems = chain.validate()
    issued = chain.total_issued()
    print(f"\n[校验] 全链 {'通过 ✅' if ok else '失败 ❌'}  {problems or ''}")
    print(f"[账本] 已发行 {fmt_ben(issued)} BEN  占总量 {issued / TOTAL_UNITS * 100:.6f}%")
    print(f"       精确值 {issued} / {TOTAL_UNITS} beno（不是近似，是逐位相等）")
    for name, w in [("创始人", founder), ("矿工", miner), ("Alice", alice), ("Bob", bob)]:
        print(f"       {name:<4} {w.address[:20]}…  {fmt_ben(chain.balance(w.address)):>18} BEN")

    chain.save(STATE_FILE)
    secrets_blob = json.dumps({k: w.secret for k, w in
                               [("founder", founder), ("miner", miner),
                                ("alice", alice), ("bob", bob)]},
                              ensure_ascii=False, indent=2).encode("utf-8")
    password = os.environ.get("BEN_WALLET_PASSWORD", "")
    if password:
        from ben_crypto import seal as _seal
        with open("wallets.vault", "wb") as f:
            f.write(_seal(secrets_blob, password))
        print(f"\n[存盘] {STATE_FILE} / wallets.vault（加密）   （累计耗时 {time.time()-t0:.2f}s）")
        print("       明文私钥未落盘；解封：python ben_crypto.py unseal --in wallets.vault --out wallets.json --password ...")
    else:
        with open(WALLET_FILE, "wb") as f:
            f.write(secrets_blob)
        print(f"\n[存盘] {STATE_FILE} / {WALLET_FILE}   （累计耗时 {time.time()-t0:.2f}s）")
        print("       ⚠ 明文私钥已落盘！设置环境变量 BEN_WALLET_PASSWORD 后重跑可改为加密封存。")

    # ---- 篡改演示：改 1 个 beno ----
    tampered = BenChain.load(STATE_FILE)
    if len(tampered.blocks) > 1 and len(tampered.blocks[1].transactions) > 1:
        tampered.blocks[1].transactions[1]["amount"] += 1
        ok2, probs2 = tampered.validate()
        print(f"\n[篡改] 手改块 #1 一笔转账，金额 +1 beno（十亿分之一的十亿分之一）")
        print(f"       校验 {'失败 → 链当场识破 ✅' if not ok2 else '通过 ❌'}")
        for p in probs2[:2]:
            print("       · " + p)

    # ---- 增发演示：矿工偷加 1 BEN ----
    inflate = BenChain.load(STATE_FILE)
    inflate.blocks[1].transactions[0]["amount"] += 10 ** DECIMALS
    ok3, probs3 = inflate.validate()
    print(f"\n[增发] 矿工把出块奖励偷偷加 1 BEN")
    print(f"       校验 {'失败 → 总量上限生效 ✅' if not ok3 else '通过 ❌'}")
    for p in probs3[:2]:
        print("       · " + p)

    # ---- 量子攻击演示：假设 Shor 算法已破解 ECDSA ----
    atk = BenChain.load(STATE_FILE)
    body = tx_body(alice.address, alice.ecdsa_pub, alice.pq_pub, bob.address,
                   GENESIS_UNITS // 100, 0, atk.next_nonce(alice.address), time.time())
    msg_bytes = canonical(body).encode("utf-8")
    ecdsa_sig = alice._ecdsa_sk.sign_deterministic(
        msg_bytes, hashfunc=hashlib.sha256, sigencode=sigencode_string).hex()
    forged = dict(body)
    forged["signature"] = ecdsa_sig
    forged["pq_signature"] = secrets.token_bytes(4627).hex()   # 量子机没有 ML-DSA 私钥

    vk = VerifyingKey.from_string(bytes.fromhex(alice.ecdsa_pub), curve=SECP256k1)
    ecdsa_alone_ok = vk.verify(bytes.fromhex(ecdsa_sig), msg_bytes,
                              hashfunc=hashlib.sha256, sigdecode=sigdecode_string)
    err = atk._check_static(forged)
    print(f"\n[量子攻击] 攻击者拿到 Alice 的 ECDSA 私钥（Shor 破 ECC），伪造一笔转账")
    print(f"       ECDSA 单独验证：{'通过 ← 只有一个签名时确实会被偷走' if ecdsa_alone_ok else '失败'}")
    print(f"       双重签名验证：{'被拒绝 ✅ ' + err if err else '竟然通过 ❌'}")


def cmd_verify(_args):
    _cd_script_dir()
    if not os.path.exists(STATE_FILE):
        print("还没有链，先跑 python ben_cli.py demo")
        return
    chain = BenChain.load()
    ok, problems = chain.validate()
    print(f"块数 {len(chain.blocks)}   交易池 {len(chain.mempool)}")
    print(f"已发行 {fmt_ben(chain.total_issued())} BEN / 总量 {fmt_ben(TOTAL_UNITS)} BEN")
    print("校验结果：" + ("全部通过 ✅" if ok else "发现问题 ❌"))
    for p in problems:
        print("  - " + p)


def cmd_balance(_args):
    _cd_script_dir()
    if not os.path.exists(STATE_FILE):
        print("还没有链，先跑 python ben_cli.py demo")
        return
    chain = BenChain.load()
    print(f"{'地址':<44}{'余额(BEN)'}")
    for addr, bal in sorted(chain.balances.items(), key=lambda x: -x[1]):
        print(f"{addr:<44}{fmt_ben(bal):>20}")


def cmd_info(_args):
    _cd_script_dir()
    print(f"总量        {fmt_ben(TOTAL_UNITS)} BEN")
    print(f"总量精确值  1×10^80 BEN = {TOTAL_UNITS} beno")
    print(f"最小单位    1 beno = 10^-18 BEN")
    print(f"创世预挖    {fmt_ben(GENESIS_UNITS)} BEN（1%）")
    print(f"可挖        {fmt_ben(MINEABLE_UNITS)} BEN（99%）")
    print(f"纪元长度    {ERA_BLOCKS} 块")
    print(f"\n{'纪元':<6}{'累计发行(占总量)':<22}{'每块奖励(BEN)'}")
    cum = GENESIS_UNITS
    for era in range(0, 8):
        subsidy = block_subsidy(era * ERA_BLOCKS)
        cum += subsidy * ERA_BLOCKS
        print(f"  {era:<4}{cum / TOTAL_UNITS * 100:>16.8f}%      {fmt_ben(subsidy)}")
    print("\n创世预挖 1%，之后每纪元只发「剩余 99% 的一半」：")
    print("累计发行 50.5% → 75.25% → 87.625% … 永远逼近 10^80，永不超发。")
    print("代价是每块奖励高达 2.36×10^74 BEN 这种量级，")
    print("1 BEN 在这个尺度下等于不存在——所以 demo 里的转账都按总量的比例走。")
    if os.path.exists(STATE_FILE):
        chain = BenChain.load()
        print(f"\n本地链      {len(chain.blocks)} 块，已发行 {fmt_ben(chain.total_issued())} BEN")


def main():
    parser = argparse.ArgumentParser(description="BEN Chain —— 总量 10^80 的链")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("demo", help="建链、挖块、转账、存盘").set_defaults(func=cmd_demo)
    sub.add_parser("verify", help="校验全链").set_defaults(func=cmd_verify)
    sub.add_parser("balance", help="查看账本余额").set_defaults(func=cmd_balance)
    sub.add_parser("info", help="查看供给参数与发行曲线").set_defaults(func=cmd_info)
    args = parser.parse_args()
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
