#!/usr/bin/env python3
"""
Testeur de matrice de flux TCP en Python 3 stdlib (aucune dépendance externe).
Lit un fichier texte contenant une cible par ligne au format :
  host:port [label optionnel]
Ignore les lignes vides et les commentaires (#).
"""

import argparse
import concurrent.futures
import csv
import socket
import sys
import time
from typing import List, Optional, Tuple


def parse_matrix_file(path: str) -> List[Tuple[str, int, str]]:
    entries: List[Tuple[str, int, str]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            target = parts[0]
            label = parts[1].strip() if len(parts) > 1 else ""
            if ":" not in target:
                print(f"[WARN] Ligne {lineno} ignorée (format attendu host:port) : {line}", file=sys.stderr)
                continue
            host, port_str = target.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                print(f"[WARN] Ligne {lineno} ignorée (port invalide) : {line}", file=sys.stderr)
                continue
            entries.append((host, port, label))
    return entries


def check_tcp(entry: Tuple[str, int, str], timeout: float) -> Tuple[str, int, str, str, float, str]:
    host, port, label = entry
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            return (host, port, label, "OK", elapsed_ms, "")
    except socket.timeout:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
        return (host, port, label, "TIMEOUT", elapsed_ms, "timeout")
    except ConnectionRefusedError:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
        return (host, port, label, "REFUSED", elapsed_ms, "connection refused")
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
        return (host, port, label, "ERROR", elapsed_ms, str(exc))


def main() -> int:
    parser = argparse.ArgumentParser(description="Valide une matrice de flux TCP depuis un fichier host:port.")
    parser.add_argument("matrix_file", help="Fichier texte listant 'host:port [label]'")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout TCP en secondes (défaut: 2.0)")
    parser.add_argument("--workers", type=int, default=20, help="Nombre de threads parallèles (défaut: 20)")
    parser.add_argument("--csv", dest="csv_out", help="Chemin optionnel d'export CSV")
    args = parser.parse_args()

    entries = parse_matrix_file(args.matrix_file)
    if not entries:
        print("Aucune cible valide trouvée.", file=sys.stderr)
        return 1

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda e: check_tcp(e, args.timeout), entries))

    ok_count = 0
    for host, port, label, status, ms, detail in results:
        if status == "OK":
            ok_count += 1
        tag = f" ({label})" if label else ""
        err = f" | {detail}" if detail else ""
        print(f"[{status:<7}] {host}:{port}{tag} - {ms} ms{err}")

    print(f"\nRésultat : {ok_count}/{len(results)} flux ouverts.")

    if args.csv_out:
        with open(args.csv_out, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["host", "port", "label", "status", "latency_ms", "detail"])
            writer.writerows(results)
        print(f"CSV écrit : {args.csv_out}")

    return 0 if ok_count == len(results) else 2


if __name__ == "__main__":
    sys.exit(main())
