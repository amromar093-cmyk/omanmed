# OMANMED Backend

Backend API for **OMANMED**, a course platform for medical students. It handles user accounts, course enrollment, and payments.

## Features

- User registration & login with hashed passwords (bcrypt)
- JWT-based authentication
- Role-based access (e.g. student)
- Course listing & enrollment endpoints
- Stripe integration for payments
- MySQL database

## Tech Stack

- Node.js
- Express
- MySQL (mysql2)
- JSON Web Tokens (jsonwebtoken)
- bcryptjs
- Stripe

## Getting Started

### Prerequisites

- Node.js installed
- A MySQL database

### Installation

```
git clone https://github.com/amromar093-cmyk/omanmed.git
cd omanmed
npm install
```

### Configuration

Set up your database connection details (see `db.js`) and Stripe API keys before running the server.

### Run the server

```
node index.js
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | Health check |
| POST | `/register` | Create a new user account |
| POST | `/login` | Authenticate and receive a JWT |
| GET | `/my-courses` | Get enrolled courses (auth required) |

## License

ISC
