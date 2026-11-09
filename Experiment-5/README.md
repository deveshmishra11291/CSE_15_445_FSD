# Experiment 5 – HTTP Routes in Node.js

## Aim

To implement GET, POST, PUT, and DELETE routes using Node.js and Express.js.

## Objective

To understand how different HTTP methods are used to perform operations on resources.

## Technologies Used

* Node.js
* Express.js

## Files

* `exp-5` – Experiment 5 implementation file
* `get_method.js` – GET method route practice
* `question.js` – Additional route exercise
* `getpost.js` – Existing GET and POST practice
* `reqMethod.js` – Existing request-method practice

## Description

The application maintains a list of users and provides routes for performing CRUD operations.

### GET

Used to retrieve users.

```text
GET /users
GET /users/:id
```

### POST

Used to create a new user.

```text
POST /users
```

Example JSON:

```json
{
    "name": "Rahul",
    "email": "rahul@gmail.com"
}
```

### PUT

Used to update an existing user.

```text
PUT /users/:id
```

Example JSON:

```json
{
    "name": "Rahul Updated",
    "email": "rahulupdated@gmail.com"
}
```

### DELETE

Used to delete a user.

```text
DELETE /users/:id
```

## How to Run

From the `JS` directory:

```bash
node Experiment-5/exp5.js
```

The server will run at:

```text
http://localhost:3000
```

## Testing

### GET

Open:

```text
http://localhost:3000/users
```

### POST

Send a POST request to:

```text
http://localhost:3000/users
```

with JSON data.

### PUT

Send a PUT request to:

```text
http://localhost:3000/users/1
```

### DELETE

Send a DELETE request to:

```text
http://localhost:3000/users/1
```

## Expected Result

The server performs create, read, update, and delete operations on the user data.

## Learning Outcome

This experiment demonstrates how HTTP methods and Express.js routes are used to implement CRUD-style operations in a Node.js application.

## Sample curl Commands

```bash
curl http://localhost:3000/users
curl -X POST http://localhost:3000/users -H "Content-Type: application/json" -d '{"name":"Rahul","email":"rahul@gmail.com"}'
curl -X DELETE http://localhost:3000/users/1
```
