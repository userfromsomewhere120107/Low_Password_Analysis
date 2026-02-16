#!/usr/bin/env python3
"""
password_audit.py
Analyse basique des mots de passe : longueur, types de caractères, motifs communs,
estimation d'entropie (Shannon), score simple et classification (Weak/Medium/Strong).

Usage:
    python password_audit.py passwords.txt
Le fichier passwords.txt contient un mot de passe par ligne (ne pas utiliser de vrais mots de passe).
"""

import sys
import math
import re
from collections import Counter

# Petite liste de mots de passe "communs" (à enrichir)
COMMON_PASSWORDS = {
    "0000","O0OOO","123456","password","12345678","qwerty","abc123","111111","123456789",
    "12345","1234","iloveyou","admin","welcome","monkey","letmein","shadow"
}

SPECIAL_CHARS = r"""!@#$%^&*()-_=+[{]}\|;:'",<.>/?`~"""

def shannon_entropy(s: str) -> float:
    """Estime l'entropie de Shannon (bits) pour la chaîne s."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy * length  # entropy in bits (per symbol * length)

def char_classes(password: str):
    """Retourne booléens pour présence de minuscules, majuscules, chiffres, spéciaux."""
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in SPECIAL_CHARS for c in password)
    return has_lower, has_upper, has_digit, has_special

def common_patterns(password: str) -> list:
    """Détecte patterns basiques : séquences numériques, répétitions, dates, common words."""
    patterns = []
    # digits only or mostly digits
    if password.isdigit():
        patterns.append("digits_only")
    # repeated char sequences like 'aaaa' or 'ababab'
    if re.search(r'(.)\1\1', password):
        patterns.append("repeated_chars")
    # sequential digits 1234 or 4321
    if re.search(r'0123|1234|2345|3456|4567|5678|6789|9876|8765|7654|6543|5432', password):
        patterns.append("sequential_digits")
    # common passwords
    if password.lower() in COMMON_PASSWORDS:
        patterns.append("common_password")
    # year-like (1980-2025)
    if re.search(r'(19|20)\d{2}', password):
        patterns.append("year_pattern")
    # keyboard patterns (qwerty, asdf)
    if re.search(r'qwerty|asdf|zxcv', password.lower()):
        patterns.append("keyboard_pattern")
    return patterns

def score_password(pw: str) -> dict:
    """Retourne un dictionnaire avec métriques et classification."""
    length = len(pw)
    has_lower, has_upper, has_digit, has_special = char_classes(pw)
    entropy = shannon_entropy(pw)
    patterns = common_patterns(pw)

    # Score simple : base points
    score = 0
    # longueur
    if length >= 8:
        score += 2
    elif length >= 6:
        score += 1

    # classes de caractères
    score += sum([has_lower, has_upper, has_digit, has_special])

    # bonus entropy
    if entropy >= 50:
        score += 2
    elif entropy >= 28:
        score += 1

    # malus patterns
    if "common_password" in patterns:
        score -= 3
    if "digits_only" in patterns:
        score -= 2
    if "repeated_chars" in patterns:
        score -= 2
    if "sequential_digits" in patterns:
        score -= 1
    if "year_pattern" in patterns:
        score -= 1
    if "keyboard_pattern" in patterns:
        score -= 1

    # classification
    if score <= 1:
        classification = "WEAK"
    elif score <= 4:
        classification = "MEDIUM"
    else:
        classification = "STRONG"

    return {
        "password": pw,
        "length": length,
        "lower": has_lower,
        "upper": has_upper,
        "digit": has_digit,
        "special": has_special,
        "entropy": round(entropy, 1),
        "patterns": patterns,
        "score": score,
        "classification": classification
    }

def analyze_file(path: str):
    results = []
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            pw = raw.rstrip("\n\r")
            if not pw:
                continue
            results.append(score_password(pw))
    return results

def pretty_print(results):
    # Header
    print(f"{'PW':<20} {'Len':<3} {'E-Bits':<6} {'L/U/D/S':<7} {'Patterns':<30} {'Score':<5} {'Class':<6}")
    print("-"*95)
    for r in results:
        classes = f"{int(r['lower'])}{int(r['upper'])}{int(r['digit'])}{int(r['special'])}"
        pat = ",".join(r['patterns']) if r['patterns'] else "-"
        pw_display = (r['password'][:17] + "...") if len(r['password'])>20 else r['password']
        print(f"{pw_display:<20} {r['length']:<3} {r['entropy']:<6} {classes:<7} {pat:<30} {r['score']:<5} {r['classification']:<6}")

def main():
    if len(sys.argv) != 2:
        print("Usage: python password_audit.py passwords.txt")
        sys.exit(1)
    path = sys.argv[1]
    results = analyze_file(path)
    pretty_print(results)

if __name__ == "__main__":
    main()
