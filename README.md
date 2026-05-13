# Secure Communication Suite

Python-based cryptography project for CSE451 at Ain Shams University. The project demonstrates confidentiality, integrity, and secure session-key exchange using AES-256, RSA-2048, SHA-256, and a threaded encryption workflow.

## Features

- AES-256 in EAX mode for authenticated encryption
- RSA-2048 for wrapping the AES session key
- SHA-256 hashing for message integrity verification
- `EncryptionWorker` built with `threading` and `queue`
- File-based RSA key save/load support
- File-based username/password authentication
- CLI demo for key generation and secure message exchange
- Unit tests for modules and end-to-end integration

## Project Structure

```text
Secure-Communication-Cryptography-Application/
├── data/
│   └── users.txt
├── app/
│   ├── cli.py
│   ├── main.py
│   └── worker.py
├── core/
│   ├── auth.py
│   └── key_manager.py
├── modules/
│   ├── asymmetric.py
│   ├── hashing.py
│   └── symmetric.py
├── tests/
│   ├── test_app.py
│   ├── test_asymmetric.py
│   ├── test_hashing.py
│   └── test_symmetric.py
├── keys/
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.10+
- `pycryptodome`
- `typer`

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## How to Run

Start the CLI:

```bash
python -m app.cli
```

List commands:

```bash
python -m app.cli --help
```

Generate a recipient key pair:

```bash
python -m app.cli generate-keys bob
```

Register a new user:

```bash
python -m app.cli register-user
```

Send a secure message:

```bash
python -m app.cli send-message --sender alice --password 123 --recipient bob --message "Hello Bob"
```

Run the interactive demo:

```bash
python -m app.cli demo
```

## Authentication

Usernames and passwords are stored in:

```text
data/users.txt
```

Format:

```text
username:salt_hex:password_hash_hex
```

Default demo users:

- `alice:secret`
- `bob:secret123`

Passwords are verified with salted PBKDF2-HMAC-SHA256 hashes and are not stored in plain text.

## Local Client/Server Demo

You can also run the project as two separate processes on the same laptop.

Start the server in the first terminal:

```bash
python server.py
```

Start the client in the second terminal:

```bash
python client.py --username alice --password secret --message "Hello from client"
```

What happens:

- The server opens a GUI dashboard and waits on `127.0.0.1:5000`
- The client opens a GUI dashboard and connects to the server
- The server sends its RSA public key to the client
- The client hashes the message, encrypts the message and hash with AES, wraps the AES key with RSA, and sends the payload
- The server decrypts the payload, verifies the hash, and returns a delivery receipt
- Both GUI windows show the encrypted-channel diagram and event log

Optional arguments:

```bash
python server.py --host 127.0.0.1 --port 5000
python client.py --host 127.0.0.1 --port 5000 --username alice --password secret --message "Custom text"
```

### Demo Workflow

1. Run `generate-keys` for a recipient identity such as `bob`.
2. Run `send-message` with sender credentials, recipient identity, and plaintext message.
3. The application:
   - authenticates the sender using the placeholder auth service
   - hashes the message with SHA-256
   - encrypts the message and hash with AES-256/EAX inside `EncryptionWorker`
   - wraps the AES session key using the recipient's RSA public key
   - decrypts the envelope with the recipient's RSA private key for demo output

## Testing

Run the full test suite with `pytest`:

```bash
python -m pytest -vv tests
```

Run the same suite using the bundled test runner:

```bash
python run_tests.py
```

## Security Notes

- The authentication layer is intentionally a placeholder for academic use.
- Private keys are saved as PEM files in the local `keys/` directory.
- The CLI demo decrypts the message immediately to show the full workflow. In a real deployment, sender and recipient would run on separate systems.

## Submission Notes

This project satisfies the requested architecture:

- `modules/` contains symmetric, asymmetric, and hashing logic
- `core/` contains key management and authentication
- `app/` contains the threaded integration workflow
- `tests/` contains unit and integration tests
