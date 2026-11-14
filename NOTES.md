# CSE 15 445 Study Notes

## 1. Node.js Event Loop

- `process.nextTick()` callbacks run before the next event loop phase.
- Promise microtasks execute immediately after `process.nextTick()`.
- `setTimeout(..., 0)` runs in the timers phase; `setImmediate()` runs in the check phase.

## 2. File System & HTTP Modules

- Always prefer async `fs` APIs (`fs.promises`) in server handlers to avoid blocking requests.
- `http.createServer((req, res) => ...)` sets headers via `res.writeHead(status, headers)` and completes with `res.end()`.

## 3. Express.js Middleware & Routing

- `express.json()` parses incoming JSON request bodies.
- Route-level middleware (such as ObjectId validation) keeps handlers focused and prevents unnecessary DB calls.
- Error-handling middleware takes four arguments: `(err, req, res, next)`.
