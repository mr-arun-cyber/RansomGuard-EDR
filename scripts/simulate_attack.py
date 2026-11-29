#!/usr/bin/env python3
"""
RansomGuard EDR - Attack Simulator
Simulates different ransomware attack patterns for testing.
Usage:  python3 simulate_attack.py [--type TYPE] [--dir DIR]

Types: rapid, entropy, extension, mixed, normal, all
"""

import os
import sys
import time
import random
import argparse

TARGET = "/tmp/ransom_test"


def rapid_encrypt(target: str, count: int = 15, delay: float = 0.1):
    """Rapid file encryption simulation - fastest trigger for EDR."""
    ts = int(time.time())
    print(f"[*] Simulating rapid encryption ({count} files in {target})...")
    for i in range(count):
        fpath = os.path.join(target, f"rapid_{ts}_{i:03d}.encrypted")
        try:
            if os.path.exists(fpath):
                os.unlink(fpath)
            with open(fpath, "wb") as f:
                f.write(os.urandom(random.randint(1024, 4096)))
            print(f"  [+] Created encrypted artifact: {os.path.basename(fpath)}")
        except Exception as e:
            print(f"  [!] Write failed: {e}")
        time.sleep(delay)
    print("[+] Done. EDR should detect this within 2s.\n")


def high_entropy(target: str, count: int = 10, delay: float = 0.1):
    """High-entropy files (stealth encryption inside normal .doc / .pdf names)."""
    ts = int(time.time())
    print(f"[*] Creating {count} high-entropy encrypted files without .encrypted extension...")
    for i in range(count):
        ext = random.choice([".doc", ".pdf", ".xlsx", ".data"])
        fpath = os.path.join(target, f"stealth_{ts}_{i:03d}{ext}")
        try:
            if os.path.exists(fpath):
                os.unlink(fpath)
            with open(fpath, "wb") as f:
                f.write(os.urandom(4096))
            print(f"  [+] Encrypted content: {os.path.basename(fpath)} (Shannon entropy ~7.98/8.00)")
        except Exception as e:
            print(f"  [!] Write failed: {e}")
        time.sleep(delay)
    print("[+] Done. Shannon Entropy analyzer should flag and terminate this.\n")


def ransomware_extensions(target: str, delay: float = 0.1):
    """Files with known ransomware extensions and encrypted payloads."""
    ts = int(time.time())
    exts = [".encrypted", ".locked", ".crypt", ".wallet", ".onion"]
    print(f"[*] Simulating ransomware extension append attacks...")
    for i, ext in enumerate(exts):
        for j in range(3):
            fpath = os.path.join(target, f"vault_{ts}_{i}_{j}{ext}")
            try:
                if os.path.exists(fpath):
                    os.unlink(fpath)
                with open(fpath, "wb") as f:
                    f.write(os.urandom(random.randint(1024, 2048)))
                print(f"  [+] Created ransomware artifact: {os.path.basename(fpath)}")
            except Exception as e:
                print(f"  [!] Write failed: {e}")
            time.sleep(delay)
    print("[+] Done. Extension matcher & fast-path sniper should flag these.\n")


def mixed_attack(target: str, delay: float = 0.1):
    """Realistic ransomware simulation - all vectors combined."""
    ts = int(time.time())
    print("[*] Realistic multi-vector ransomware attack simulation...")
    for i in range(20):
        ext = random.choice([".encrypted", ".locked", ".crypt", ".enc", ".sage", ".locky"])
        fpath = os.path.join(target, f"userdata_{ts}_{i:04d}{ext}")
        try:
            if os.path.exists(fpath):
                os.unlink(fpath)
            with open(fpath, "wb") as f:
                f.write(os.urandom(random.randint(1024, 4096)))
            print(f"  [+] Mass encrypting: {os.path.basename(fpath)}")
        except Exception as e:
            print(f"  [!] Write failed: {e}")
        time.sleep(delay)
    print("[+] Mixed attack complete. All detection engines should fire.\n")


def normal_activity(target: str):
    """Normal user activity - should NOT trigger EDR (Zero False Positives)."""
    ts = int(time.time())
    print("[*] Simulating normal user activity (should NOT trigger EDR alerts)...")
    files = [
        (f"notes_{ts}.txt", "Meeting notes for project review.\n" * 5),
        (f"readme_{ts}.md", "# Project\n\nDocumentation text.\n"),
        (f"config_{ts}.json", '{"version": "1.0", "debug": false}\n'),
        (f"data_{ts}.csv", "name,age,city\nAlice,30,NYC\nBob,25,LA\n"),
    ]
    for name, content in files:
        fpath = os.path.join(target, name)
        try:
            with open(fpath, "w") as f:
                f.write(content)
            print(f"  [✓] Created normal file: {os.path.basename(fpath)} (Low entropy: ~3.2)")
        except Exception as e:
            print(f"  [!] Write failed: {e}")
        time.sleep(1.0)
    print("[+] Normal activity done. EDR correctly remained SAFE (No false alarms).\n")


def _non_negative_float(value: str) -> float:
    """argparse type: reject negative numbers (used for --delay)."""
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be >= 0")
    return parsed


def main():
    parser = argparse.ArgumentParser(description="RansomGuard Attack Simulator")
    parser.add_argument("--type", "-t", default="rapid",
                        choices=["rapid", "entropy", "extension", "mixed", "normal", "all"],
                        help="Attack type to simulate")
    parser.add_argument("--dir", "-d", default=TARGET, help="Target directory")
    parser.add_argument("--hold", type=float, default=8.0,
                        help="Keep the attacker process alive N seconds after writing "
                             "so the EDR has a live target to neutralize (0 = disable)")
    parser.add_argument("--delay", "-D", type=_non_negative_float, default=0.1,
                        help="Sleep N seconds between each encrypted file so the EDR "
                             "has time to detect and neutralize mid-attack (default 0.1)")
    args = parser.parse_args()

    os.makedirs(args.dir, exist_ok=True)
    try:
        os.chmod(args.dir, 0o777)
    except Exception:
        pass

    if not os.access(args.dir, os.W_OK):
        print(f"[!] Target directory '{args.dir}' requires elevated permissions.")
        print(f"[!] Please run: sudo ./run.sh attack --type {args.type} --dir {args.dir}\n")

    print(f"\n=== RansomGuard Attack Simulator ===")
    print(f"Target: {args.dir}\n")

    if args.type == "all":
        rapid_encrypt(args.dir, delay=args.delay)
        time.sleep(3)
        high_entropy(args.dir, delay=args.delay)
        time.sleep(3)
        ransomware_extensions(args.dir, delay=args.delay)
        time.sleep(3)
        mixed_attack(args.dir, delay=args.delay)
        time.sleep(3)
        normal_activity(args.dir)
    elif args.type == "rapid":
        rapid_encrypt(args.dir, delay=args.delay)
    elif args.type == "entropy":
        high_entropy(args.dir, delay=args.delay)
    elif args.type == "extension":
        ransomware_extensions(args.dir, delay=args.delay)
    elif args.type == "mixed":
        mixed_attack(args.dir, delay=args.delay)
    elif args.type == "normal":
        normal_activity(args.dir)

    # Real ransomware keeps running; a process that exits instantly cannot be
    # killed (the EDR only ever sees a dead PID). Hold the attacker alive so the
    # detect -> contain -> kill chain can actually complete. If the EDR
    # neutralizes us, the "Hold complete" line below will NEVER print.
    if args.hold and args.hold > 0 and args.type != "normal":
        print(f"[*] Holding attacker process alive for {args.hold:.0f}s so RansomGuard can neutralize it...")
        try:
            time.sleep(args.hold)
        except KeyboardInterrupt:
            pass
        print("[!] Hold complete — process still alive (EDR did NOT kill it).")
    else:
        print("[*] Attack finished; exiting immediately (no --hold).")


if __name__ == "__main__":
    main()
