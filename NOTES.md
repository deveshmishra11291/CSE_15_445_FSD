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

## 4. GraphQL & Mongoose Quick Tips

- GraphQL uses strongly typed schemas (`type User`, `type Query`) and resolvers for data fetching.
- In Mongoose `findByIdAndUpdate`, pass `{ new: true, runValidators: true }` to return updated docs and enforce schema validation.
- Duplicate unique index errors report `err.code === 11000`, which can be mapped to HTTP `409 Conflict`.
