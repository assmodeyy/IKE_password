import argparse
import hashlib
import hmac
import itertools
import sys
import time


DIGITS = "0123456789"
LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALNUM = DIGITS + LOWER + UPPER

ALPHABETS = {
    "a": ALNUM,
    "d": DIGITS,
    "1": LOWER,
    "u": UPPER,
}


def parse_mask(mask: str):
    alphabets = []
    for ch in mask:
        if ch not in ALPHABETS:
            raise ValueError(f"Неизвестный символ маски: {ch!r}")
        alphabets.append(ALPHABETS[ch])
    return alphabets


def detect_algo(hash_bytes: bytes):
    if len(hash_bytes) == 16:
        return "MD5", hashlib.md5
    if len(hash_bytes) == 20:
        return "SHA1", hashlib.sha1
    raise ValueError(f"Неизвестный размер HASH: {len(hash_bytes)} байт")


def load_task(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        line = f.read().strip()
    parts = line.split("*")
    if len(parts) != 9:
        raise ValueError(f"Ожидалось 9 полей, получено {len(parts)}")
    names = ["Ni", "Nr", "gx", "gy", "Ci", "Cr", "SAi", "IDi", "HASH"]
    return {name: bytes.fromhex(val) for name, val in zip(names, parts)}


def compute_hash(psk: bytes, task: dict, hfunc) -> bytes:
    skeyid = hmac.new(psk, task["Ni"] + task["Nr"], hfunc).digest()
    data = (task["gx"] + task["gy"] + task["Ci"] + task["Cr"] +
            task["SAi"] + task["IDi"])
    return hmac.new(skeyid, data, hfunc).digest()


def crack(task: dict, mask: str, hfunc, algo_name: str):
    alphabets = parse_mask(mask)

    total = 1
    for a in alphabets:
        total *= len(a)

    print(f"[*] Файл       : OK")
    print(f"[*] Алгоритм   : {algo_name} (по размеру HASH = {len(task['HASH'])} байт)")
    print(f"[*] Маска      : {mask} (длина {len(mask)})")
    print(f"[*] Пространство: {total:,} вариантов")
    print("[*] Перебор...")

    t0 = time.time()
    checked = 0
    target = task["HASH"]

    for tup in itertools.product(*alphabets):
        psk = "".join(tup).encode("utf-8")
        if hmac.compare_digest(compute_hash(psk, task, hfunc), target):
            elapsed = time.time() - t0
            print(f"[+] ПАРОЛЬ НАЙДЕН: {psk.decode()!r}")
            print(f"[+] Проверено {checked + 1:,} вариантов за {elapsed:.2f} с")
            return psk.decode()

        checked += 1
        if checked % 100000 == 0:
            elapsed = time.time() - t0
            speed = checked / elapsed if elapsed > 0 else 0
            pct = 100.0 * checked / total
            print(f"[*] {checked:,}/{total:,} ({pct:.2f}%) — {speed:,.0f} пар/с")

    elapsed = time.time() - t0
    print(f"[-] Пароль НЕ найден (проверено {checked:,} за {elapsed:.2f} с)")
    return None


def normalize_argv(argv):
    repl = {"–": "-", "—": "-", "−": "-", "‐": "-"}
    out = []
    for a in argv:
        if a.startswith(tuple(repl)):
            a = repl[a[0]] + a[1:]
        out.append(a)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Восстановление пароля IKEv1 Aggressive Mode")
    ap.add_argument("-m", "--mask", required=True,
                    help="маска алфавитов, например aaadd")
    ap.add_argument("file", help="файл задания")
    args = ap.parse_args(normalize_argv(sys.argv[1:]))

    try:
        task = load_task(args.file)
    except Exception as e:
        print(f"[-] Ошибка чтения файла: {e}")
        return 1

    try:
        algo_name, hfunc = detect_algo(task["HASH"])
    except Exception as e:
        print(f"[-] {e}")
        return 1

    crack(task, args.mask, hfunc, algo_name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
