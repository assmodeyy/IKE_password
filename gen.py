import argparse
import hashlib
import hmac
import sys


def make_hash(algo: str, psk: bytes, Ni: bytes, Nr: bytes,
              gx: bytes, gy: bytes, Ci: bytes, Cr: bytes,
              SAi: bytes, IDr: bytes) -> bytes:

    if algo == "md5":
        hfunc = hashlib.md5
    elif algo == "sha1":
        hfunc = hashlib.sha1
    else:
        raise ValueError("Поддерживаются только md5 и sha1")

    skeyid = hmac.new(psk, Ni + Nr, hfunc).digest()
    return hmac.new(skeyid, gx + gy + Ci + Cr + SAi + IDr, hfunc).digest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Генератор заданий IKEv1 Aggressive")
    ap.add_argument("-m", "--mode", required=True, choices=["md5", "sha1"],
                    help="алгоритм хеширования (md5 или sha1)")
    ap.add_argument("-p", "--password", required=True,
                    help="пароль (PSK)")
    ap.add_argument("-o", "--output", default="test_file.txt",
                    help="выходной файл (по умолчанию test_file.txt)")
    args = ap.parse_args()

    algo = args.mode.lower()
    psk = args.password.encode("utf-8")

    Ni = bytes.fromhex("55eba8025a4de4cdd8dca07300bae6d75ba462eae63dc090dcaee66631f6e0ba")  # nonce инициатора
    Nr = bytes.fromhex("98ee50b00f35e1346dda8e8ae742a9f4b3dc1e5ec242237884c35a7574466168")  # nonce ответчика
    Ci = bytes.fromhex("e7efb785d6d70a87aed6d592f3441a55")  # cookie инициатора
    Cr = bytes.fromhex("86f68e149cd35091f1dc098d3ad9abfe")  # cookie ответчика
    SAi = bytes.fromhex("940f147229b7c3c7e21ae7ed9501d64f")  # SA инициатора
    IDr = bytes.fromhex("2693642aaa74e173d46de3f3965ee1d3")  # ID инициатора

    gx = bytes.fromhex("de40799e1a91ef9cbab071e3976dbbc67121f2b3df60675f6d20cc970be18c23f68c43631e9d77f255ce90b2ae57ad3f07110e3c47bb8c3e2d142134999cb41175cf9a8d176ef4351645e1f615b204c29c34d3a813fc4fa94498f33f664027ac1e7d96cadca141ad6e8968d83b86918ddbe66ec9329480e476c751e974e8f36f")
    gy = bytes.fromhex("0f96edb340645cc37ccd603632271cc393bcd1a749efa40daa0a2ca4afe98293a3a06658234bafdb91e2a525f62ceb44c8c9ab415ad9be334ac6978cb9457b7a0da2ee75634541c43255bcbe3bae6d25401a7d430209f8736574611169305fe27ae1f78884f88564202159c521a59042a8272d63823d2f323a18e8f625a857ec")

    HASH = make_hash(algo, psk, Ni, Nr, gx, gy, Ci, Cr, SAi, IDr)

    fields = [Ni, Nr, gx, gy, Ci, Cr, SAi, IDr, HASH]
    line = "*".join(f.hex() for f in fields)

    with open(args.output, "w", encoding="utf-8") as f:
        f.write(line + "\n")

    print(f"[+] Алгоритм : {algo.upper()} (HASH = {len(HASH)} байт)")
    print(f"[+] Пароль   : {args.password}")
    print(f"[+] Файл     : {args.output}")
    print(f"[+] HASH     : {HASH.hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
