#!/usr/bin/env python3
# local_recover.py
# Byte-at-a-time timing attack against a local `./challenge` binary.
# Assumptions:
#  - challenge reads a 51-byte candidate from stdin (newline-terminated).
#  - it encrypts the input and compares to stored ciphertext byte-by-byte, short-circuiting on mismatch.
#  - flag length = 51 bytes; flag starts with "CS2107{" and is printable ASCII.

import subprocess
import time
import statistics
import string
import sys

BINARY = "./challenge"
LENGTH = 51
KNOWN_PREFIX = b"CS2107{"   # given hint
FILLER_BYTE = b"A"
TRIALS_PER_CAND = 8         # increase for more stable averages (noisy machines)
TIMEOUT_SEC = 1.5           # per-run timeout
SLEEP_BETWEEN = 0.02        # small pause between runs
USE_PRINTABLE = True

# Candidate set: printable ASCII (space .. ~)
if USE_PRINTABLE:
    CAND_BYTES = [bytes([i]) for i in range(0x20, 0x7f)]
else:
    CAND_BYTES = [bytes([i]) for i in range(256)]

def run_local(payload: bytes, timeout: float = TIMEOUT_SEC) -> (float, bytes, bytes):
    """
    Run the local binary with `payload` as stdin (payload will be padded/truncated to LENGTH and a newline appended).
    Returns (elapsed_seconds, stdout_bytes, stderr_bytes). If timeout, returns (timeout, b'', b'') with elapsed ~= timeout.
    """
    if len(payload) < LENGTH:
        payload = payload + FILLER_BYTE * (LENGTH - len(payload))
    payload = payload[:LENGTH] + b"\n"

    t0 = time.perf_counter()
    try:
        p = subprocess.run([BINARY],
                           input=payload,
                           stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE,
                           timeout=timeout)
        t1 = time.perf_counter()
        return (t1 - t0, p.stdout, p.stderr)
    except subprocess.TimeoutExpired:
        t1 = time.perf_counter()
        # treat timeout as a large elapsed time (may indicate program took long due to long-match)
        return (timeout, b"", b"")

def median_time_for_candidate(prefix: bytes, cand: bytes) -> (float, list):
    """Return median time and raw times list for trials of prefix + cand."""
    times = []
    for _ in range(TRIALS_PER_CAND):
        test = prefix + cand + FILLER_BYTE * (LENGTH - len(prefix) - 1)
        elapsed, out, err = run_local(test)
        times.append(elapsed)
        time.sleep(SLEEP_BETWEEN)
    med = statistics.median(times)
    return med, times

def choose_best_byte(prefix: bytes, pos:int):
    """Try every candidate byte for position pos, return best byte and diagnostics (top-8)."""
    results = {}
    for cand in CAND_BYTES:
        med, samples = median_time_for_candidate(prefix, cand)
        results[cand] = (med, samples)
    # sort by median descending (larger median = likely progressed further)
    sorted_by_med = sorted(results.items(), key=lambda kv: kv[1][0], reverse=True)
    best = sorted_by_med[0]
    top8 = sorted_by_med[:8]
    return best[0], best[1], top8

def recover():
    prefix = bytearray(KNOWN_PREFIX)
    print(f"Local attack on {BINARY}; known prefix = {KNOWN_PREFIX!r}; total length = {LENGTH}")
    print(f"Trial params: TRIALS_PER_CAND={TRIALS_PER_CAND}, TIMEOUT_SEC={TIMEOUT_SEC}\n")

    for pos in range(len(prefix), LENGTH):
        print(f"[*] Recovering pos {pos}  (prefix so far: {bytes(prefix)!r})")
        best_byte, best_stats, top8 = choose_best_byte(bytes(prefix), pos)

        print("Top candidates (median, samples):")
        for i, (c, (med, samples)) in enumerate(top8):
            ch = chr(c[0]) if 0x20 <= c[0] <= 0x7e else f"\\x{c[0]:02x}"
            print(f" [{i}] {ch!r}  median={med:.5f}  samples={[f'{s:.4f}' for s in samples]}")
        prefix.append(best_byte[0])
        try:
            preview = prefix.decode('utf-8')
        except UnicodeDecodeError:
            preview = prefix.decode('latin1')
        print(f"[+] chosen byte for pos {pos}: {chr(best_byte[0]) if 0x20<=best_byte[0]<=0x7e else best_byte}  prefix now: {preview}\n")

        # Optionally, quick-check if program declares success in stdout for this prefix (run once):
        # (This can detect exact success message earlier if present.)
        check_payload = bytes(prefix) + FILLER_BYTE * (LENGTH - len(prefix))
        elapsed, out, err = run_local(check_payload, timeout=0.5)
        if out:
            try:
                out_s = out.decode(errors='ignore')
                if "flag" in out_s.lower() or "correct" in out_s.lower() or "congrat" in out_s.lower():
                    print("Service output suggests success! stdout:")
                    print(out_s)
                    break
            except:
                pass

    full = bytes(prefix)
    print("\n=== Recovered raw bytes ===")
    print(full)
    try:
        print("As UTF-8:", full.decode())
    except:
        print("As latin1:", full.decode('latin1'))

if __name__ == "__main__":
    # quick sanity: ensure binary exists and is executable
    import os
    if not os.path.isfile(BINARY):
        print(f"Error: {BINARY} not found in cwd.", file=sys.stderr)
        sys.exit(1)
    if not os.access(BINARY, os.X_OK):
        print(f"Error: {BINARY} is not executable. run: chmod +x {BINARY}", file=sys.stderr)
        sys.exit(1)

    recover()
