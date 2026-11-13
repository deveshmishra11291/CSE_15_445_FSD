# CSE 15 445 – Full Stack Development

Repository containing lab experiments, practice assignments, and Express/MongoDB coursework for CSE 15 445 (Full Stack Development).

## Repository Structure

- `Experiment-1/` – Node.js Events and Event Loop
- `Experiment-2/` – File System CRUD Operations
- `Experiment-3/` – Basic HTTP Server
- `Experiment-4/` – Basic GraphQL API
- `Experiment-5/` – HTTP Routes in Node.js
- `Assignment/` – Practice exercises on core Node.js modules, async JS, and Express
- `server.js` & `students.js` – Express + Mongoose Student CRUD API

## Prerequisites

- Node.js (v18+ recommended)
- npm
- MongoDB (for the Student CRUD API in `server.js`)

## Running Experiments

Run any script directly using Node.js:

```bash
node <path-to-file>.js
```

## Student CRUD API (`server.js` & `students.js`)

An Express + Mongoose REST API for managing student records with centralized validation and error handling.

### Environment Variables

- `PORT` (defaults to `3000`)
- `MONGO_URI` (defaults to `mongodb://127.0.0.1:27017/studentdb`)

### Endpoints

| Method | Route | Description |
| --- | --- | --- |
| `POST` | `/students` | Create a new student |
| `GET` | `/students` | Retrieve all students (newest first) |
| `PUT` | `/students/:id` | Update a student by ObjectId |
| `DELETE` | `/students/:id` | Delete a student by ObjectId |
