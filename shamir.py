"""
Layer 1 — Pure Shamir Secret Sharing.

No cryptographic or networking dependencies.
Information-theoretic guarantee over evaluating polynomials modulo prime P.

Imports: secrets, typing ONLY.
"""

import secrets
from typing import List, Tuple


def split_secret(secret: int, k: int, n: int, prime: int) -> List[Tuple[int, int]]:
    """
    Layer 1 — Shamir polynomial secret split.

    Constructs f(x) = secret + a1*x + ... + a_{k-1}*x^{k-1} mod prime.
    Coefficients drawn from secrets.randbelow(prime).

    Parameters:
        secret: The underlying secret value to protect.
        k:      Minimum number of shares required to reconstruct.
        n:      Total number of shares to generate.
        prime:  The modulus for arithmetic operations (field order).

    Returns:
        List of (x, f(x)) tuples for x in 1..n.

    Raises:
        ValueError: if secret >= prime or secret < 0.

    Security: information-theoretic — fewer than k shares reveal
    zero information about the secret regardless of compute power.
    """
    if secret < 0:
        raise ValueError("Secret must be non-negative.")
    if secret >= prime:
        raise ValueError("Secret must be less than the chosen prime.")

    # Generate random coefficients a1, ..., a_{k-1}
    # a0 is the secret itself
    coeffs = [secret] + [secrets.randbelow(prime) for _ in range(k - 1)]

    shares = []
    for x in range(1, n + 1):
        y = 0
        for idx, c in enumerate(coeffs):
            y = (y + c * pow(x, idx, prime)) % prime
        shares.append((x, y))

    return shares


def reconstruct_secret(shares: List[Tuple[int, int]], prime: int) -> int:
    """
    Layer 1 — Lagrange interpolation at x=0.

    Given any k or more (x, y) points on the polynomial, recovers f(0).

    Lagrange formula:
        f(0) = sum over i of: y_i * product over j!=i of: (-x_j) / (x_i - x_j)
        all arithmetic mod prime

    Modular inverse: pow(a, prime-2, prime) — Fermat's little theorem.

    Parameters:
        shares: A list of (x, y) integer tuples.
        prime:  The exact modulus under which the polynomial was generated.

    Returns:
        int: The recovered secret f(0).

    Raises:
        ValueError: if result is negative or >= prime, or duplicate x values.
    """
    if len({x for x, _ in shares}) != len(shares):
        raise ValueError("Shares must have unique x coordinates.")

    secret = 0
    k = len(shares)

    for i in range(k):
        x_i, y_i = shares[i]

        numerator   = 1
        denominator = 1

        for j in range(k):
            if i == j:
                continue
            x_j, _ = shares[j]
            numerator   = (numerator * (-x_j)) % prime
            denominator = (denominator * (x_i - x_j)) % prime

        # Modular inverse via Fermat's little theorem
        denom_inv = pow(denominator, prime - 2, prime)

        term   = (y_i * numerator * denom_inv) % prime
        secret = (secret + term) % prime

    if secret < 0 or secret >= prime:
        raise ValueError("Reconstructed secret out of bounds.")

    return secret


if __name__ == "__main__":
    test_prime = 2**127 - 1
    k_test = 3
    n_test = 5

    print("Running Layer 1 Shamir self-tests...")

    # Test 1: split and reconstruct 10 random secrets
    success_1 = True
    for _ in range(10):
        s = secrets.randbelow(test_prime)
        sh = split_secret(s, k_test, n_test, test_prime)
        recovered = reconstruct_secret(sh[:k_test], test_prime)
        if recovered != s:
            success_1 = False
    print(f"Test 1: split then reconstruct (10 random) — {'PASS' if success_1 else 'FAIL'}")

    # Test 2: any k-subset of shares reconstructs correctly
    s2 = secrets.randbelow(test_prime)
    sh2 = split_secret(s2, k_test, n_test, test_prime)
    import itertools
    success_2 = True
    for combo in itertools.combinations(sh2, k_test):
        if reconstruct_secret(list(combo), test_prime) != s2:
            success_2 = False
    print(f"Test 2: all k-subsets reconstruct correctly — {'PASS' if success_2 else 'FAIL'}")

    # Test 3: k-1 shares do NOT reconstruct (result differs)
    s3 = secrets.randbelow(test_prime)
    sh3 = split_secret(s3, k_test, n_test, test_prime)
    rec_k_minus_1 = reconstruct_secret(sh3[:k_test - 1], test_prime)
    print(f"Test 3: k-1 shares fail to reconstruct — {'PASS' if rec_k_minus_1 != s3 else 'FAIL'}")

    # Test 4: ValueError raised for secret >= prime
    try:
        split_secret(test_prime + 5, k_test, n_test, test_prime)
        print("Test 4: ValueError on secret >= prime — FAIL")
    except ValueError:
        print("Test 4: ValueError on secret >= prime — PASS")
