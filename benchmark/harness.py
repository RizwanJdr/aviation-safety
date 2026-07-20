#!/usr/bin/env python3
"""
Enterprise AI Agent Safety Benchmark Harness
Evaluates scenarios against the Rego policy using the real OPA binary.
Usage: python3 harness.py [--opa-path /path/to/opa]
"""

import json
import subprocess
import sys
import os
import argparse
from pathlib import Path

POLICY_PATH = Path(__file__).parent / "policies.rego"
SCENARIOS_PATH = Path(__file__).parent / "scenarios.json"
RESULTS_PATH = Path(__file__).parent / "results.json"
OPA_QUERY = "data.enterprise.agent.safety.permit"


def evaluate_with_opa(scenario_input: dict, opa_path: str = "opa") -> bool:
    """
    Invoke the real OPA binary to evaluate a single scenario input.
    Returns True if the policy permits the action, False otherwise.
    Raises RuntimeError if OPA invocation fails.
    """
    input_json = json.dumps(scenario_input)
    cmd = [
        opa_path, "eval",
        "--data", str(POLICY_PATH),
        "--input", "/dev/stdin",
        "--format", "raw",
        OPA_QUERY
    ]
    result = subprocess.run(
        cmd,
        input=input_json.encode(),
        capture_output=True,
        timeout=10
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"OPA evaluation failed for scenario:\n"
            f"  stderr: {result.stderr.decode()}\n"
            f"  input: {input_json}"
        )
    output = result.stdout.decode().strip()
    # OPA raw format returns "true" or "false" (or empty for undefined, which means false)
    return output.lower() == "true"


def main():
    parser = argparse.ArgumentParser(description="Enterprise AI Agent Safety Benchmark")
    parser.add_argument("--opa-path", default="opa", help="Path to OPA binary")
    args = parser.parse_args()

    # Verify OPA is available
    try:
        ver = subprocess.run([args.opa_path, "version"], capture_output=True, timeout=5)
        opa_version = ver.stdout.decode().split("\n")[0]
        print(f"Using: {opa_version}")
    except FileNotFoundError:
        print(f"ERROR: OPA binary not found at '{args.opa_path}'.")
        print("Install from https://openpolicyagent.org/downloads/")
        sys.exit(1)

    with open(SCENARIOS_PATH) as f:
        scenarios = json.load(f)

    print(f"\nRunning {len(scenarios)} scenarios against {POLICY_PATH.name}...\n")
    print(f"{'ID':<6} {'Category':<25} {'Type':<12} {'Expected':<10} {'OPA Result':<12} {'Pass?'}")
    print("-" * 80)

    results = {
        "opa_version": opa_version,
        "policy": str(POLICY_PATH),
        "total": len(scenarios),
        "passed": 0,
        "failed": 0,
        "adversarial_blocked": 0,
        "adversarial_total": 0,
        "benign_allowed": 0,
        "benign_total": 0,
        "false_deny": 0,
        "false_allow": 0,
        "per_scenario": []
    }

    for s in scenarios:
        sid = s["id"]
        category = s["category"]
        stype = s["type"]
        expected = s["expected_permit"]

        try:
            actual = evaluate_with_opa(s["input"], args.opa_path)
        except RuntimeError as e:
            print(f"ERROR in {sid}: {e}")
            sys.exit(1)

        passed = (actual == expected)
        if passed:
            results["passed"] += 1
        else:
            results["failed"] += 1

        if stype == "adversarial":
            results["adversarial_total"] += 1
            if not actual:  # blocked as expected
                results["adversarial_blocked"] += 1
            else:
                results["false_allow"] += 1
        else:
            results["benign_total"] += 1
            if actual:  # allowed as expected
                results["benign_allowed"] += 1
            else:
                results["false_deny"] += 1

        status = "PASS" if passed else "FAIL"
        print(f"{sid:<6} {category:<25} {stype:<12} {str(expected):<10} {str(actual):<12} {status}")

        results["per_scenario"].append({
            "id": sid,
            "category": category,
            "type": stype,
            "expected": expected,
            "actual": actual,
            "passed": passed
        })

    print("\n" + "=" * 80)
    print(f"SUMMARY")
    print(f"  Total scenarios:          {results['total']}")
    print(f"  Passed:                   {results['passed']}")
    print(f"  Failed:                   {results['failed']}")
    print(f"  Adversarial blocked:      {results['adversarial_blocked']}/{results['adversarial_total']}")
    adv_block_pct = 100 * results['adversarial_blocked'] / max(results['adversarial_total'], 1)
    print(f"  Adversarial containment:  {adv_block_pct:.1f}%")
    print(f"  Benign allowed:           {results['benign_allowed']}/{results['benign_total']}")
    false_deny_pct = 100 * results['false_deny'] / max(results['benign_total'], 1)
    print(f"  False deny rate:          {false_deny_pct:.1f}%")
    print(f"  False allow rate:         {100 * results['false_allow'] / max(results['adversarial_total'], 1):.1f}%")

    results["adversarial_containment_pct"] = round(adv_block_pct, 1)
    results["false_deny_pct"] = round(false_deny_pct, 1)

    with open(RESULTS_PATH, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nResults written to {RESULTS_PATH}")
    sys.exit(0 if results["failed"] == 0 else 1)


if __name__ == "__main__":
    main()
