# Software Requirements Specification

## 1. Introduction

### 1.1 Purpose
This Software Requirements Specification defines the functional and non-functional requirements for the Secure Communication Suite: A Cryptography Application in Python. The document describes the system scope, user needs, module behavior, interfaces, constraints, and validation requirements.

### 1.2 Scope
The Secure Communication Suite is a Python application that demonstrates secure communication using cryptographic techniques. The system provides:

- symmetric encryption for message confidentiality
- asymmetric encryption for secure session-key exchange
- hashing for message integrity verification
- key generation, loading, and storage
- user authentication
- secure client/server messaging with session login and logout
- GUI-based demonstration of the communication workflow

The project is academic in nature and is intended to demonstrate core security concepts rather than serve as a production-grade secure messaging platform.

### 1.3 Definitions and Abbreviations

- AES: Advanced Encryption Standard
- RSA: Rivest-Shamir-Adleman public-key cryptosystem
- SHA-256: Secure Hash Algorithm 256-bit
- PBKDF2: Password-Based Key Derivation Function 2
- GUI: Graphical User Interface
- PEM: Privacy-Enhanced Mail key file format
- SRS: Software Requirements Specification

### 1.4 References

- CSE451 Project Specification
- PyCryptodome documentation
- Python standard library documentation

## 2. Overall Description

### 2.1 Product Perspective
The system is a standalone Python-based secure communication application. It is organized into modular components:

- `modules/` for cryptographic functions
- `core/` for authentication and key management
- `app/` for workflow orchestration, transport, worker thread, and GUI
- `client.py` and `server.py` for networked communication
- `tests/` for unit and integration testing

### 2.2 Product Functions
The system shall:

- encrypt plaintext messages using a symmetric block cipher
- generate and use RSA keypairs for session-key protection
- hash messages using SHA-256
- authenticate users using stored hashed passwords
- generate, save, and load cryptographic keys
- allow a client to log in once and send multiple secure messages in a session
- allow a client to log out and terminate the session
- verify the server public key against a trusted local copy
- display the workflow through a GUI dashboard and event log

### 2.3 User Classes and Characteristics

- Student user:
  Uses the client/server demo to send encrypted messages and observe the workflow.

- Developer or evaluator:
  Reviews the code structure, tests, and system behavior for academic assessment.

### 2.4 Operating Environment

- Python 3.10 or later
- Windows, Linux, or macOS
- Localhost TCP networking
- PyCryptodome library
- Tkinter for graphical interface

### 2.5 Constraints

- The system uses localhost networking for demonstration
- Key storage is file-based
- User storage is file-based
- The application is designed for educational use
- The server trust model uses a pinned server public key on the client side

### 2.6 Assumptions and Dependencies

- The required Python packages are installed
- The `keys/` and `data/` directories are accessible
- The trusted server public key exists on the client side
- Users authenticate with usernames and passwords stored in the text-based user store

## 3. System Features and Functional Requirements

### 3.1 Symmetric Encryption Module

#### Description
The system must provide message confidentiality using a symmetric block cipher.

#### Functional Requirements

- FR-1: The system shall generate a random AES session key.
- FR-2: The system shall encrypt plaintext messages using AES.
- FR-3: The system shall decrypt ciphertext using the correct AES key.
- FR-4: The symmetric encryption module shall reject invalid AES key sizes.

### 3.2 Asymmetric Encryption Module

#### Description
The system must protect the session key using public-key cryptography.

#### Functional Requirements

- FR-5: The system shall generate RSA keypairs.
- FR-6: The system shall encrypt the AES session key using the recipient public key.
- FR-7: The system shall decrypt the AES session key using the recipient private key.
- FR-8: The system shall support saving and loading RSA keys from PEM files.

### 3.3 Hashing Module

#### Description
The system must provide message integrity support.

#### Functional Requirements

- FR-9: The system shall compute a SHA-256 digest for each plaintext message.
- FR-10: The system shall verify message integrity by comparing the decrypted hash and the recomputed hash.

### 3.4 Authentication Module

#### Description
The system must authenticate users before allowing secure access.

#### Functional Requirements

- FR-11: The system shall register users with usernames and passwords.
- FR-12: The system shall store passwords as salted PBKDF2-HMAC-SHA256 hashes.
- FR-13: The system shall authenticate valid usernames and passwords.
- FR-14: The system shall reject invalid or empty credentials.
- FR-15: The server shall validate user identity during session login.

### 3.5 Key Management Module

#### Description
The system must handle cryptographic key creation and local persistence.

#### Functional Requirements

- FR-16: The system shall generate AES session keys.
- FR-17: The system shall generate RSA public/private keypairs.
- FR-18: The system shall save private and public keys to files.
- FR-19: The system shall load private and public keys from files.
- FR-20: The client shall verify the received server public key against a trusted local copy before starting a session.

### 3.6 Session and Secure Messaging

#### Description
The system shall support an authenticated client/server messaging session.

#### Functional Requirements

- FR-21: The client shall connect to the server over TCP.
- FR-22: The server shall send its public key to the client after connection.
- FR-23: The client shall verify the received server public key before login.
- FR-24: The client shall authenticate once per session.
- FR-25: The server shall create an authenticated session after successful login.
- FR-26: The client shall send multiple secure messages during an open session.
- FR-27: The server shall only accept messages from the authenticated session user.
- FR-28: The client shall explicitly log out to terminate the session.
- FR-29: The server shall reject messages sent before successful login.
- FR-30: The server shall reject spoofed sender identity that does not match the authenticated session user.

### 3.7 Worker and Integration Flow

#### Description
The application shall integrate cryptographic operations through a worker-based pipeline.

#### Functional Requirements

- FR-31: The system shall use a worker thread for encryption processing.
- FR-32: The system shall pass encryption requests through queues.
- FR-33: The worker shall return encrypted envelopes to the application layer.
- FR-34: The application shall handle worker errors and report failures.

### 3.8 Graphical User Interface

#### Description
The system shall provide a user-friendly interface for demonstration.

#### Functional Requirements

- FR-35: The client GUI shall allow the user to enter username and password.
- FR-36: The client GUI shall provide `Login`, `Send Secure Message`, and `Logout` controls.
- FR-37: The GUI shall display current session status.
- FR-38: The GUI shall show a log of events and communication steps.
- FR-39: The server GUI shall show connection and message activity.

## 4. External Interface Requirements

### 4.1 User Interface

- The client UI shall provide fields for username, password, and message input.
- The client UI shall enable sending only after successful login.
- The client UI shall provide visual feedback for status changes and errors.
- The server UI shall display connection status, received messages, and session events.

### 4.2 Hardware Interface
No special hardware is required beyond a computer capable of running Python.

### 4.3 Software Interface

- Python runtime
- PyCryptodome package
- Tkinter GUI toolkit
- local filesystem for keys and user store

### 4.4 Communication Interface

- TCP socket communication over localhost
- JSON-based message exchange between client and server

## 5. Non-Functional Requirements

### 5.1 Security Requirements

- NFR-1: Passwords shall not be stored in plaintext.
- NFR-2: Messages shall be encrypted before transmission.
- NFR-3: Session keys shall be protected using RSA.
- NFR-4: Message integrity shall be verified using SHA-256.
- NFR-5: The client shall reject untrusted server public keys.
- NFR-6: The server shall not trust only the outer claimed sender field.

### 5.2 Performance Requirements

- NFR-7: The application shall respond fast enough for interactive localhost demonstration.
- NFR-8: Encryption and decryption shall complete within practical user-demo time.

### 5.3 Usability Requirements

- NFR-9: The GUI shall be understandable for non-expert academic users.
- NFR-10: Status messages and event logs shall help users follow the workflow.

### 5.4 Reliability Requirements

- NFR-11: The system shall handle invalid input without crashing.
- NFR-12: The system shall report connection, authentication, and encryption errors clearly.

### 5.5 Maintainability Requirements

- NFR-13: The system shall be organized into modular files and packages.
- NFR-14: The system shall include automated tests for important behaviors.

## 6. Use Cases

### Use Case 1: User Logs In

- Actor: Client user
- Precondition: Server is running and trusted server public key is available locally
- Main flow:
  - user enters username and password
  - client connects to server
  - client receives server public key
  - client verifies the public key
  - client sends encrypted login payload
  - server authenticates credentials
  - session is opened
- Postcondition: Authenticated client session is active

### Use Case 2: User Sends a Secure Message

- Actor: Authenticated client user
- Precondition: Session is active
- Main flow:
  - user enters a message
  - client encrypts the message and hash
  - client sends the secure payload
  - server decrypts and verifies integrity
  - server returns a delivery receipt
- Postcondition: Message is delivered and logged

### Use Case 3: User Logs Out

- Actor: Authenticated client user
- Precondition: Session is active
- Main flow:
  - user clicks logout
  - client sends logout request
  - server acknowledges logout
  - connection closes
- Postcondition: Session is terminated

## 7. Acceptance Criteria
The system will be considered acceptable if:

- all required modules are implemented
- secure message exchange works correctly on localhost
- login, multi-message session, and logout operate correctly
- the client verifies the server public key before login
- spoofed sender identity is not trusted by the server
- automated tests pass successfully

## 8. Test Requirements

The system shall be tested using:

- unit tests for symmetric, asymmetric, hashing, authentication, and transport modules
- integration tests for encryption workflow
- network tests for login, secure messaging, logout, spoofed sender rejection, and trusted server key verification

## 9. Future Improvements

- certificate-based server authentication
- encrypted private-key storage with passphrase protection
- stronger access control and user management
- multi-client support
- message history persistence
- stronger production-grade protocol design

## 10. Conclusion
This SRS defines the expected behavior of the Secure Communication Suite and provides a structured basis for implementation, testing, documentation, and evaluation. It captures both the original project requirements and the current improved client/server session and key-verification design.
