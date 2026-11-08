"""
bench_argon2.py — Ensayo de carga de Argon2id con verificaciones simultáneas.

Mide tres indicadores con N verificaciones lanzadas a la vez:
    * Tiempo total      : desde que arranca la primera hasta que acaba la última.
    * Latencia P95      : percentil 95 del tiempo que tarda CADA verificación
                          (incluye la espera si hay menos núcleos que hilos).
    * Memoria máxima    : pico de memoria RSS del proceso durante el ensayo.

Esta herramienta NO usa vuestras funciones de passwords.py (pueden no existir
aún): llama directamente a argon2-cffi con los parámetros que le indiquéis.
Sirve para elegir y justificar parámetros, no para sustituir vuestro código.

Uso (con el entorno virtual activado y requirements-dev.txt instalado):

    python tools/bench_argon2.py --nombre actual -t 10 -m 65536 -p 4 --salida actual.json
    python tools/bench_argon2.py --nombre F      -t 3  -m 65536 -p 4 --salida F.json
    python tools/bench_argon2.py --comparar actual.json F.json

Notas de interpretación:
    * Con --rondas 1 y 10 concurrentes solo hay 10 latencias: el P95 coincide
      prácticamente con la más lenta. Usad --rondas 5 o más (50+ muestras).
    * Compararéis configuraciones SOLO si se miden en el mismo equipo y con el
      mismo nº de concurrentes y de rondas.
    * Cerrad programas pesados durante el ensayo: la memoria y el tiempo
      dependen de lo que más esté usando el equipo.
"""

from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil
from argon2.low_level import Type, hash_secret_raw

PASSWORD = b"Contrasena-de-prueba-2026!"


def percentile(values: list[float], pct: float) -> float:
    """Percentil por el método del rango más cercano (nearest-rank)."""
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100 * len(ordered)))
    return ordered[rank - 1]


def verify_once(salt: bytes, expected: bytes, params: dict, barrier: threading.Barrier) -> float:
    """Una verificación completa: derivar con la misma sal y comparar en tiempo constante."""
    barrier.wait()  # todos los hilos arrancan a la vez
    start = time.perf_counter()
    derived = hash_secret_raw(
        PASSWORD, salt,
        time_cost=params["t"], memory_cost=params["m"], parallelism=params["p"],
        hash_len=params["l"], type=Type.ID,
    )
    ok = hmac.compare_digest(derived, expected)
    elapsed = time.perf_counter() - start
    if not ok:
        raise RuntimeError("la verificación de prueba no coincide")
    return elapsed


def run_benchmark(params: dict, concurrency: int, rounds: int) -> dict:
    process = psutil.Process(os.getpid())
    baseline_mb = process.memory_info().rss / 2**20
    peak = {"rss": process.memory_info().rss}
    stop = threading.Event()

    def sample_memory() -> None:
        while not stop.is_set():
            peak["rss"] = max(peak["rss"], process.memory_info().rss)
            time.sleep(0.005)

    # Hash "almacenado" de prueba (se calcula antes de medir).
    salt = os.urandom(16)
    expected = hash_secret_raw(
        PASSWORD, salt, time_cost=params["t"], memory_cost=params["m"],
        parallelism=params["p"], hash_len=params["l"], type=Type.ID,
    )

    sampler = threading.Thread(target=sample_memory, daemon=True)
    sampler.start()
    latencies: list[float] = []
    round_totals: list[float] = []
    for _ in range(rounds):
        barrier = threading.Barrier(concurrency)
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [pool.submit(verify_once, salt, expected, params, barrier)
                       for _ in range(concurrency)]
            latencies.extend(f.result() for f in futures)
        round_totals.append(time.perf_counter() - started)
    stop.set()
    sampler.join()

    peak_mb = peak["rss"] / 2**20
    return {
        "params": params,
        "concurrency": concurrency,
        "rounds": rounds,
        "samples": len(latencies),
        "total_time_s_mean_round": statistics.mean(round_totals),
        "total_time_s_worst_round": max(round_totals),
        "latency_mean_s": statistics.mean(latencies),
        "latency_p95_s": percentile(latencies, 95),
        "latency_max_s": max(latencies),
        "peak_memory_mb": peak_mb,
        "memory_over_baseline_mb": peak_mb - baseline_mb,
        "theoretical_argon_mb": concurrency * params["m"] / 1024,
        "cpu_count": os.cpu_count(),
    }


def print_result(name: str, r: dict) -> None:
    p = r["params"]
    print(f"\n=== Configuración {name}: t={p['t']} m={p['m']} KiB ({p['m']/1024:.1f} MiB) "
          f"p={p['p']} len={p['l']} ===")
    print(f"Concurrentes: {r['concurrency']}   Rondas: {r['rounds']}   Muestras: {r['samples']}   "
          f"Núcleos: {r['cpu_count']}")
    print(f"Tiempo total (media por ronda) : {r['total_time_s_mean_round']*1000:9.1f} ms "
          f"(peor ronda {r['total_time_s_worst_round']*1000:.1f} ms)")
    print(f"Latencia media                 : {r['latency_mean_s']*1000:9.1f} ms")
    print(f"Latencia P95                   : {r['latency_p95_s']*1000:9.1f} ms")
    print(f"Memoria maxima (RSS del proceso): {r['peak_memory_mb']:9.1f} MiB "
          f"(+{r['memory_over_baseline_mb']:.1f} sobre el reposo; "
          f"teorico solo Argon2 aprox. {r['theoretical_argon_mb']:.0f} MiB)")


def compare(path_a: Path, path_b: Path) -> None:
    a, b = (json.loads(p.read_text(encoding="utf-8")) for p in (path_a, path_b))
    rows = [
        ("Tiempo total medio/ronda (ms)", "total_time_s_mean_round", 1000),
        ("Latencia media (ms)", "latency_mean_s", 1000),
        ("Latencia P95 (ms)", "latency_p95_s", 1000),
        ("Memoria máxima (MiB)", "peak_memory_mb", 1),
    ]
    print(f"\n{'Indicador':34}{a['name']:>14}{b['name']:>14}{'Variación':>12}")
    for label, key, factor in rows:
        va, vb = a["result"][key] * factor, b["result"][key] * factor
        change = (vb - va) / va * 100 if va else float("nan")
        print(f"{label:34}{va:14.1f}{vb:14.1f}{change:+11.0f}%")
    for tag, data in (("A", a), ("B", b)):
        r = data["result"]
        if (r["concurrency"], r["rounds"], r["cpu_count"]) != (
            a["result"]["concurrency"], a["result"]["rounds"], a["result"]["cpu_count"]
        ):
            print(f"AVISO: el ensayo {tag} no es comparable (distintos concurrentes/rondas/equipo).")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nombre", default="actual")
    parser.add_argument("-t", type=int, default=3, help="pasadas (time_cost)")
    parser.add_argument("-m", type=int, default=65536, help="memoria en KiB (memory_cost)")
    parser.add_argument("-p", type=int, default=4, help="paralelismo (hilos por hash)")
    parser.add_argument("-l", type=int, default=32, help="bytes de salida")
    parser.add_argument("--concurrencia", type=int, default=10)
    parser.add_argument("--rondas", type=int, default=5)
    parser.add_argument("--salida", type=Path, help="guarda el resultado en JSON")
    parser.add_argument("--comparar", nargs=2, type=Path, metavar=("A.json", "B.json"))
    args = parser.parse_args()

    if args.comparar:
        compare(*args.comparar)
        return

    params = {"t": args.t, "m": args.m, "p": args.p, "l": args.l}
    # Calentamiento: una derivación previa para cargar librerías y memoria.
    hash_secret_raw(PASSWORD, os.urandom(16), time_cost=1, memory_cost=1024,
                    parallelism=1, hash_len=16, type=Type.ID)
    result = run_benchmark(params, args.concurrencia, args.rondas)
    print_result(args.nombre, result)
    if args.salida:
        args.salida.write_text(json.dumps({"name": args.nombre, "result": result}, indent=2),
                               encoding="utf-8")
        print(f"\nResultado guardado en {args.salida}")


if __name__ == "__main__":
    main()
