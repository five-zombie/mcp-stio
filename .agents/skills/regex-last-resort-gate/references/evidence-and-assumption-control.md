# Evidence and Assumption Control

1. Never skip evaluating the four simpler non-regex alternatives (`exact_string`, `stdlib_parser`, `ast_or_grammar`, `lexer_or_state_machine`) or fabricate vague rejection reasons.
2. Ground every regex approval in concrete output from `scripts/regex_gate.py` (`exit 0`, `>= 90.0%` accuracy, `0` false confirmations, `0` capture mismatches, `0` critical/ReDoS hazards).
3. Include real adversarial false-confirmation traps (substrings, trailing `\n`, Unicode digits/letters, unescaped dots, comments/quotes) rather than only happy-path positive tests.
4. Keep observed test outcomes, static AST warnings, empirical ReDoS probe timings, and unverified engine portability assumptions visibly separate.
5. Never bypass non-zero exit codes (`1`, `10`, `20`, `21`, `22`, `23`) or weaken `--min-accuracy` / ReDoS thresholds with non-finite values.
