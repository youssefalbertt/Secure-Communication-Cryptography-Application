# Design Document

## 1. Introduction

### 1.1 Purpose
This document describes the software design of the Secure Communication Suite: A Cryptography Application in Python. It explains the architecture, module interactions, data flow, protocol behavior, and major design decisions used in the implementation.

### 1.2 Design Goals
The main design goals are:

- modular separation of cryptographic responsibilities
- clear integration between authentication, encryption, and networking
- simple client/server workflow suitable for demonstration
- maintainable code structure for testing and extension
- security-focused design decisions within academic project scope

## 2. High-Level Architecture

The application is divided into five main areas:

- `modules/`: low-level cryptographic primitives
- `core/`: authentication and key-management services
- `app/`: workflow, transport, GUI, and threaded processing
- `client.py` and `server.py`: runtime entry points for the demo
- `tests/`: verification of unit and integrated behavior

### 2.1 Layered View

```mermaid
flowchart TD
    User["User / GUI"] --> Entry["client.py / server.py"]
    Entry --> App["app/"]
    App --> Core["core/"]
    App --> Modules["modules/"]
    Core --> Files["Filesystem"]
    Modules --> Files
    Entry --> Net["Network"]
```

### 2.2 Main Architectural Style
The system follows a modular layered architecture with a simple message-passing workflow:

- the GUI collects user input and shows status
- the client and server manage network communication
- the `app` layer coordinates encryption, decryption, transport, and session flow
- the `core` layer handles authentication and key management
- the `modules` layer provides reusable cryptographic operations

## 3. Module Design

### 3.1 `modules/symmetric.py`
Responsibility:

- AES key generation
- AES encryption
- AES decryption

Design notes:

- AES is used as the symmetric encryption algorithm
- the implementation works with raw bytes and also provides text helpers
- ciphertext is represented using a structured `AESCiphertext` data class

Key abstractions:

- `AESCiphertext`
- `generate_aes_key()`
- `encrypt_bytes()`
- `decrypt_bytes()`

### 3.2 `modules/asymmetric.py`
Responsibility:

- RSA keypair generation
- wrapping the AES session key with the recipient public key
- unwrapping the AES session key with the recipient private key
- saving and loading PEM keys

Design notes:

- RSA is used for session-key protection
- public/private key data is represented through `RSAKeyPair`
- file-based persistence supports academic demonstration and testing

Key abstractions:

- `RSAKeyPair`
- `generate_rsa_keypair()`
- `wrap_session_key()`
- `unwrap_session_key()`
- `save_key()`
- `load_key()`

### 3.3 `modules/hashing.py`
Responsibility:

- SHA-256 digest generation
- SHA-256 digest verification

Design notes:

- SHA-256 is used to verify message integrity
- the digest is stored as a hex string for simplicity in logs and transport

### 3.4 `core/key_manager.py`
Responsibility:

- application-facing key generation and key loading API

Design notes:

- this module isolates the app layer from lower-level key functions
- it acts as a thin facade over the cryptographic modules

### 3.5 `core/auth.py`
Responsibility:

- user registration
- password hashing
- password verification
- user store management

Design notes:

- passwords are stored using salted PBKDF2-HMAC-SHA256
- users are stored in a text file for simplicity
- the file format is `username:salt_hex:password_hash_hex`

Key design choices:

- no plaintext passwords are stored
- authentication is reused by both client-side input validation and server-side session login verification

## 4. Application Layer Design

### 4.1 `app/worker.py`
Responsibility:

- background encryption pipeline
- building encrypted envelopes
- decrypting encrypted envelopes

Design notes:

- encryption work is delegated to a worker thread
- communication between the app layer and the worker uses queues
- this follows the project skeleton idea from the specification

Core data classes:

- `EncryptionRequest`
- `EncryptedEnvelope`
- `DecryptedEnvelope`
- `WorkerError`

#### EncryptedEnvelope Structure
The encrypted envelope contains:

- wrapped AES session key
- encrypted sender
- encrypted password for login requests
- encrypted message
- encrypted hash
- plaintext hash copy for comparison

This structure supports both:

- login requests
- secure message transmission

### 4.2 `app/main.py`
Responsibility:

- orchestration of authentication, encryption, and decryption
- worker lifecycle management

Design notes:

- `SecureCommunicationSuite` is the main integration class
- it provides methods for:
  - authenticated message submission
  - session-message submission
  - decryption
  - authenticated server-side receive checks

Key methods:

- `submit_message()`
- `submit_session_message()`
- `receive_message()`
- `receive_authenticated_message()`

### 4.3 `app/transport.py`
Responsibility:

- socket-level JSON message exchange
- serialization and deserialization of encrypted objects

Design notes:

- byte values are converted to Base64 for transport
- JSON is used for readability and simplicity
- message types are explicitly labeled to support login, secure messages, and logout

Protocol payload categories:

- `server_hello`
- `session_login`
- `session_login_result`
- `secure_message`
- `delivery_receipt`
- `logout`
- `logout_ack`

### 4.4 `app/gui.py`
Responsibility:

- shared user interface for both client and server dashboards

Design notes:

- one reusable dashboard class serves both client and server modes
- the GUI uses event queues to avoid directly mutating Tkinter widgets from background threads
- the interface exposes:
  - status panel
  - connection diagram
  - client controls
  - timestamped activity log

Client controls:

- Login
- Send Secure Message
- Logout

## 5. Client Design

### 5.1 `client.py`
Responsibility:

- client session management
- server public-key verification
- login, secure send, and logout flow

Design notes:

- the client uses a `ClientSession` object
- the session keeps the socket open after login
- subsequent messages reuse the session without re-entering credentials
- logout closes the connection explicitly

### 5.2 Trusted Server Key Verification
Before login, the client:

1. receives the server public key
2. loads the trusted local `keys/server_public.pem`
3. compares the received key with the trusted copy
4. aborts the connection if they do not match

This implements public-key pinning and protects against blindly trusting a substituted server key.

### 5.3 Client Session Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Connecting: start client
    Connecting --> VerifyingKey: receive server_hello
    VerifyingKey --> Connecting: key mismatch
    VerifyingKey --> Authenticating: key verified
    Authenticating --> SessionOpen: login success
    Authenticating --> Connecting: login failure
    SessionOpen --> SessionOpen: send secure_message
    SessionOpen --> Closing: logout
    Closing --> [*]: connection closes
```

## 6. Server Design

### 6.1 `server.py`
Responsibility:

- listening for client connections
- sending the server public key
- validating login requests
- maintaining authenticated session state
- receiving and processing secure messages
- acknowledging logout

### 6.2 Session Logic
Each accepted socket connection has an associated session state:

- before login: unauthenticated
- after valid login: authenticated with a single username
- after logout: closed

The server only accepts secure messages after successful login.

```mermaid
flowchart TD
    U["Unauthenticated"] -->|valid login| A["Authenticated"]
    U -->|invalid login| U
    A -->|secure message| A
    A -->|logout| C["Closed"]
```

### 6.3 Sender Validation
The outer `sender` field in the secure message packet is not trusted by itself.

The server:

- decrypts the envelope
- extracts the sender stored inside the encrypted payload
- checks that it matches the authenticated session user

This prevents simple sender spoofing.

## 7. Data Flow Design

### 7.1 Login Flow

```mermaid
sequenceDiagram
    actor User
    participant Client
    participant Server

    User->>Client: Enter username and password
    Client->>Server: TCP Connection
    Server-->>Client: server_hello[Public key]
    Client->>Client: Verify pinned trusted key
    Client->>Server: Encrypted session_login
    Server->>Server: Decrypt and authenticate
    Server-->>Client: session_login_result
```

### 7.2 Secure Message Flow

```mermaid
sequenceDiagram
    actor User
    participant Client
    participant Worker
    participant Server

    User->>Client: Enter secure message
    Client->>Worker: EncryptionRequest
    Worker->>Worker: Compute SHA-256 hash
    Worker->>Worker: Generate AES session key
    Worker->>Worker: AES encrypt sender, message, and hash
    Worker->>Worker: Encrypt AES key with server public key
    Worker-->>Client: EncryptedEnvelope
    Client->>Server: secure_message
    Server->>Server: Decrypt AES key using Private key
    Server->>Server: Decrypt payload using AES key
    Server->>Server: Verify integrity and sender
    Server-->>Client: delivery_receipt
```

### 7.3 Logout Flow

```mermaid
sequenceDiagram
    actor User
    participant Client
    participant Server

    User->>Client: Click logout
    Client->>Server: logout
    Server-->>Client: logout_ack
    Client->>Client: Close connection
```

## 8. File and Data Design

### 8.1 User Store
File:

- `data/users.txt`

Format:

```text
username:salt_hex:password_hash_hex
```

### 8.2 Key Files
Directory:

- `keys/`

Examples:

- `server_private.pem`
- `server_public.pem`
- `<identity>_private.pem`
- `<identity>_public.pem`

### 8.3 Testing Files
Temporary test files may be created inside `tests/` for isolated validation.

## 9. Error Handling Design

The design includes explicit error reporting for:

- failed authentication
- invalid message input
- worker-thread failures
- missing key files
- public-key verification failure
- invalid session state
- sender mismatch
- connection closure

Errors are surfaced through:

- raised exceptions
- delivery receipt error fields
- GUI status updates
- GUI event logs

## 10. Security Design Considerations

### Implemented

- AES-based message confidentiality
- RSA-based session-key protection
- SHA-256 integrity verification
- hashed password storage
- server-side session authentication
- public-key pinning for server identity verification
- session sender validation

### Not Fully Addressed

- encrypted private-key storage with passphrase
- certificate-based trust chain
- production-grade transport security
- multi-user concurrent secure session scaling

These are acceptable future improvements for a university project but are outside the current scope.

## 11. Testing and Validation Design

The design is validated through:

- unit tests for each cryptographic module
- application-layer tests for integration workflow
- network tests for:
  - valid login and delivery
  - spoofed sender rejection
  - untrusted server key rejection
  - login/session/logout flow

## 12. Rationale for Design Decisions

### Why AES + RSA + SHA-256?
These algorithms directly satisfy the project requirements and are standard, well-known cryptographic primitives.

### Why a worker thread?
The project specification included a threaded encryption worker skeleton, so the implementation preserves that architecture and keeps encryption handling separated from the higher-level application logic.

### Why file-based storage?
It keeps the project simple, transparent, and easy to demonstrate and test.

### Why session-based login?
It improves usability and aligns better with real client/server behavior than asking for credentials for every message.

### Why public-key pinning?
It is the simplest practical way in this project to authenticate the server public key without implementing a full certificate infrastructure.

## 13. Conclusion
The Secure Communication Suite uses a modular layered design that separates cryptographic primitives, authentication, workflow orchestration, transport, and UI. The design supports secure session-based communication for academic demonstration while remaining maintainable, testable, and aligned with the project specification.
