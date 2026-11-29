# Библиотека знаний (Auto-Generated from AST)

Файл генерируется автоматически скриптом `scripts/build_kb.py`. Не редактируйте вручную.

## `src/__init__.py`
Root package for the Olympiad Contingent System.


## `src/core/__init__.py`
Layer 1: Minimal Core (Auth, Manifest Gate, gid<->local_id, SQL Gate, Log Port).


## `src/core/contracts.py`
Typed boundary DTOs shared across Core endpoints and validated by Pydantic v2.

- **class `CohortQueryRequest`** — Module request to fetch blind local_id records matching manifest-approved filters.
- **class `BlindSubjectRecord`** — Event-scoped subject view returned to a module without gid or PII.
- **class `FactWriteItem`** — Single append-only fact or status submitted by a module for a local_id.
- **class `LogPortEvent`** — Sanitized event record streamed to the Core Log Port for rotation and external audit.

## `src/drivers/__init__.py`
Layer 2: Privileged Shell Drivers (Notifier, File Vault, Blanks/Export).


## `src/modules/__init__.py`
Layer 3: Independent Event Modules (zero direct DB or PII access).
