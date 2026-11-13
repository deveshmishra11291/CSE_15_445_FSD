# CSE 15 445 Study Notes

## 1. Node.js Event Loop

- `process.nextTick()` callbacks run before the next event loop phase.
- Promise microtasks execute immediately after `process.nextTick()`.
- `setTimeout(..., 0)` runs in the timers phase; `setImmediate()` runs in the check phase.
