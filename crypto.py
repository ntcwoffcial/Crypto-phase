#!/usr/bin/env python3
"""
NTCW: Generate mnemonics and show only those which were previously used (evidence found).

Usage: python3 crypto.py
This script runs interactively (select word count and how many to generate).

Important:
 - Run locally on a secure machine.
 - Do NOT share generated mnemonics publicly.
"""

import sys
import time
import argparse
from mnemonic import Mnemonic
from bip_utils import Bip39SeedGenerator, Bip39MnemonicValidator, Bip44, Bip44Coins, Bip44Changes
import requests
import random

# --- Configurable endpoints & defaults ---
ETH_RPC = "https://cloudflare-eth.com"            # public ETH JSON-RPC
BSC_RPC = "https://bsc-dataseed.binance.org"      # public BSC RPC
BLOCKSTREAM_API = "https://blockstream.info/api"  # Bitcoin explorer API

DEFAULT_ADDR_PER_SEED = 5
RATE_LIMIT_DELAY = 0.3  # seconds between RPC calls to avoid hammering public endpoints
MAX_GENERATE = 10000

# --- Helpers for chain queries ---
def eth_get_balance_rpc(rpc_url, address):
    payload = {"jsonrpc":"2.0","method":"eth_getBalance","params":[address, "latest"], "id":1}
    try:
        r = requests.post(rpc_url, json=payload, timeout=10)
        r.raise_for_status()
        j = r.json()
        if "result" in j and j["result"]:
            return int(j["result"], 16)
    except Exception:
        return None
    return None

def eth_get_txcount_rpc(rpc_url, address):
    payload = {"jsonrpc":"2.0","method":"eth_getTransactionCount","params":[address, "latest"], "id":1}
    try:
        r = requests.post(rpc_url, json=payload, timeout=10)
        r.raise_for_status()
        j = r.json()
        if "result" in j and j["result"]:
            return int(j["result"], 16)
    except Exception:
        return None
    return None

def btc_get_info_blockstream(address):
    try:
        url = f"{BLOCKSTREAM_API}/address/{address}"
        r = requests.get(url, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None

# --- Derivation helper ---
def derive_addresses_from_mnemonic(mnemonic, coin, addr_count=DEFAULT_ADDR_PER_SEED):
    seed_bytes = Bip39SeedGenerator(mnemonic).Generate()
    addresses = []
    if coin in ("eth", "bsc"):
        bip44_def = Bip44.FromSeed(seed_bytes, Bip44Coins.ETHEREUM)
        for i in range(addr_count):
            addr = bip44_def.Change(Bip44Changes.CHAIN_EXT).AddressIndex(i).PublicKey().ToAddress()
            addresses.append(addr)
    elif coin == "btc":
        bip44_def = Bip44.FromSeed(seed_bytes, Bip44Coins.BITCOIN)
        for i in range(addr_count):
            addr = bip44_def.Change(Bip44Changes.CHAIN_EXT).AddressIndex(i).PublicKey().ToAddress()
            addresses.append(addr)
    return addresses

# --- Check one mnemonic for "used" evidence ---
def check_mnemonic_used(mnemonic, addr_per_seed=DEFAULT_ADDR_PER_SEED, check_eth=True, check_bsc=True, check_btc=True):
    result = {"mnemonic": mnemonic, "used": False, "evidence": []}
    # Validate mnemonic
    validator = Bip39MnemonicValidator()
    try:
        validator.Validate(mnemonic)
    except Exception as e:
        result["evidence"].append(("error", "", "invalid_mnemonic", str(e)))
        return result

    # ETH
    if check_eth:
        eth_addresses = derive_addresses_from_mnemonic(mnemonic, "eth", addr_per_seed)
        for addr in eth_addresses:
            bal = eth_get_balance_rpc(ETH_RPC, addr)
            txc = eth_get_txcount_rpc(ETH_RPC, addr)
            # if network returned None for both, we skip that address (but record rpc_error)
            if bal is None and txc is None:
                result["evidence"].append(("eth", addr, "rpc_error", "couldn't query"))
            else:
                if bal is not None and bal > 0:
                    result["used"] = True
                    result["evidence"].append(("eth", addr, "balance_wei", str(bal)))
                if txc is not None and txc > 0:
                    result["used"] = True
                    result["evidence"].append(("eth", addr, "txcount", str(txc)))
            time.sleep(RATE_LIMIT_DELAY)

    # BSC (same derivation as ETH)
    if check_bsc:
        bsc_addresses = derive_addresses_from_mnemonic(mnemonic, "bsc", addr_per_seed)
        for addr in bsc_addresses:
            bal = eth_get_balance_rpc(BSC_RPC, addr)
            txc = eth_get_txcount_rpc(BSC_RPC, addr)
            if bal is None and txc is None:
                result["evidence"].append(("bsc", addr, "rpc_error", "couldn't query"))
            else:
                if bal is not None and bal > 0:
                    result["used"] = True
                    result["evidence"].append(("bsc", addr, "balance_wei", str(bal)))
                if txc is not None and txc > 0:
                    result["used"] = True
                    result["evidence"].append(("bsc", addr, "txcount", str(txc)))
            time.sleep(RATE_LIMIT_DELAY)

    # BTC
    if check_btc:
        btc_addresses = derive_addresses_from_mnemonic(mnemonic, "btc", addr_per_seed)
        for addr in btc_addresses:
            info = btc_get_info_blockstream(addr)
            if info is None:
                result["evidence"].append(("btc", addr, "rpc_error", "couldn't query"))
            else:
                chain_stats = info.get("chain_stats") or {}
                txcount = chain_stats.get("tx_count", 0)
                funded = chain_stats.get("funded_txo_sum", 0)
                spent = chain_stats.get("spent_txo_sum", 0)
                if txcount > 0 or funded > spent:
                    result["used"] = True
                    result["evidence"].append(("btc", addr, "txcount", str(txcount)))
                    result["evidence"].append(("btc", addr, "funded_sum", str(funded)))
            time.sleep(RATE_LIMIT_DELAY)

    return result

# --- Main interactive flow ---
def main():
    print("\nNTCW — Generate & Check (local only)")
    print("Security: Run on a secure machine. DO NOT share the mnemonics.\n")

    # Interactive inputs
    while True:
        try:
            wc = int(input("কত শব্দের mnemonic চান? (12 / 18 / 24) [default 12]: ") or "12")
            if wc not in (12,18,24):
                print("শুধুমাত্র 12, 18 বা 24 নির্বাচন করুন.")
                continue
            break
        except Exception:
            print("সংখ্যা লিখুন (12/18/24).")

    while True:
        try:
            count = int(input(f"কতটি mnemonic জেনারেট করবেন? (1 - {MAX_GENERATE}) [default 1]: ") or "1")
            if count < 1 or count > MAX_GENERATE:
                print(f"সংখ্যা 1 থেকে {MAX_GENERATE} এর মধ্যে হতে হবে.")
                continue
            break
        except Exception:
            print("একটি বৈধ সংখ্যা লিখুন.")

    # addresses per seed (how many addresses to check for each mnemonic)
    while True:
        try:
            addr_per = int(input(f"প্রতি mnemonic থেকে কতটি address চেক করবেন? (ডিফল্ট {DEFAULT_ADDR_PER_SEED}): ") or str(DEFAULT_ADDR_PER_SEED))
            if addr_per < 1 or addr_per > 200:
                print("খুব বেশি না — 1 থেকে 200 এর মধ্যে নির্বাচন করুন.")
                continue
            break
        except Exception:
            print("একটি বৈধ সংখ্যা লিখুন.")

    # confirm
    print("\nনোট: mnemonics লোকালি তৈরি হবে এবং লোকালি ডেরাইভ করে public addresses-এ balance/txcount চেক করা হবে.")
    confirm = input("চলুন শুরু করি? (y/N): ").strip().lower()
    if confirm != "y":
        print("বাতিল করা হলো।")
        sys.exit(0)

    # generate mnemonics
    mobj = Mnemonic("english")
    strength_map = {12:128, 18:192, 24:256}
    generated = []
    print("\nGenerating mnemonics...")
    for i in range(count):
        # slight entropy variance (internally uses os.urandom)
        mnemonic = mobj.generate(strength=strength_map[wc])
        generated.append(mnemonic)
        if (i+1) % 20 == 0:
            print(f"  generated {i+1}/{count} ...")
    print(f"Generated {len(generated)} mnemonics.\n")

    # check each mnemonic and collect only those used
    used_list = []
    idx = 0
    for mn in generated:
        idx += 1
        # print masked progress
        first = mn.split()[0]
        last = mn.split()[-1]
        print(f"[{idx}/{len(generated)}] Checking mnemonic: {first} ... {last}")
        res = check_mnemonic_used(mn, addr_per_seed=addr_per, check_eth=True, check_bsc=True, check_btc=True)
        if res["used"]:
            used_list.append(res)
            print("  -> EVIDENCE FOUND (marked used).")
        else:
            print("  -> no evidence found.")
        # tiny random sleep to reduce patterns hitting endpoints
        time.sleep(0.1 + random.random()*0.2)

    # Show results (only used ones)
    print("\n\n=== RESULTS: Only mnemonics with evidence of prior use ===\n")
    if not used_list:
        print("কোনো generated mnemonic-ই পূর্বে ব্যবহৃত পাওয়া যায়নি।")
    else:
        for i, r in enumerate(used_list, start=1):
            print(f"--- {i} ---")
            print("MNEMONIC:", r["mnemonic"])
            print("EVIDENCE:")
            for e in r["evidence"]:
                print(f"  - {e[0].upper()} | {e[1]} | {e[2]} = {e[3]}")
            print()

    print("সম্পন্ন। নিরাপদ থাকো — যদি কোন mnemonic ব্যবহার করতে চাও, সেটি অবশ্যই নিজের নিরাপদ ডিভাইসে import করো.")
    return

if __name__ == "__main__":
    main()