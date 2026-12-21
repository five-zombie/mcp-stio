# Evidence and Assumption Control

1. Never invent, fabricate, or guess commit SHAs, verification check outcomes, `user_intent_locked: true`, or `approved_by_user: true`.
2. Ground every `completed_actions` entry, capability parity calculation, and `removed_explanations` justification in verified git output, schema snapshots, and live `--run-check` results.
3. Keep verified facts, executed checks, self-reported manifest entries, and open assumptions visibly separate in gate reports.
4. Record every unconfirmed assumption with its severity (`low`, `medium`, `high`) and divert changes to an `emergency/` branch whenever assumptions remain unconfirmed or confidence is below `99.0%`.
5. Never bypass non-zero exit codes (`1`, `10`, `20`, `21`, `22`); fix the underlying hygiene, explanation, or verification defect first.
