# Single Responsibility Discipline

## The rule

Every function, method, class, and module has exactly **one reason to
change**: one responsibility, owned by one actor, at one abstraction level.
The gate enforces this at declaration time because retrofitting SRP onto
written code costs far more than declaring it first.

## Declaring the responsibility

Write one sentence per unit before writing the unit. The sentence must name:

1. **one verb** — what the unit does;
2. **one domain object** — what it acts on;
3. **one outcome** — what callers get.

## Abstraction-level mixing

The most common hidden SRP violation is not two features in one function but
two **abstraction levels**. Mixed-level smells inside one unit:

- parsing or serialization next to business decisions;
- I/O (network, disk, database) next to calculation;
- orchestration (calling other units) interleaved with implementation detail.

Split mixed levels into a coordinator that orchestrates single-level units.
The coordinator's responsibility is orchestration only — that is a legitimate
single responsibility.

## Consumers own contracts

Split wide interfaces into small contracts owned by their consumers. A
consumer should not implement eleven methods to use two. Prefer several
narrow interfaces over one interface with mode flags.

## The overengineering counterbalance

SRP enforced without judgment produces indirection spaghetti. These are
**also** violations, and the gate blocks them when unjustified:

- **Single-implementation interfaces** with no layering, testability, or
  extension reason — speculative generality.
- **Pass-through wrappers** that only forward arguments — indirection, not
  structure.
- **Flag-parameter growth** (`isAdmin`, `skipValidation`, `mode`) — the
  function secretly has two responsibilities and callers pick one with a
  boolean. Split it instead.
- **Single-use helper extraction** — a helper with exactly one caller,
  extracted for tidiness, forces readers to chase indirection for no reuse
  benefit.

Duplication between bounded contexts that merely resembles each other is
**intentional duplication**: keep it separate. Unify only rules with a single
source of truth — see `reuse-and-lib-extraction.md` for the decision matrix.

## Phrasing traps the gate rejects

- `;`-joined clauses: "Parse the payload; validate each field" — two units.
- Coordinating markers: `and then`, `and also`, `as well as`,
  `additionally` — two units.
- A bare `and` joining two verb phrases: "Validate input and persist it" —
  two units. ("Validate input and return field errors" is one unit: errors
  are the outcome of validation, not a second action.)
- Outcome smuggling: "Load config and start the server" — loading config is
  preparation; starting the server is the responsibility.

If no honest single sentence exists, the correct action is to split first —
the gate returns exit code `10` and each resulting unit is gated separately.
