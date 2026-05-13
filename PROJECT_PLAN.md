# Project Plan

## Project Title
Secure Communication Suite: A Cryptography Application in Python

## 1. Objective
The objective of this project is to design and implement a secure communication suite in Python that demonstrates the use of symmetric encryption, asymmetric encryption, hashing, key management, authentication, and secure message exchange over a networked client/server model.

## 2. Scope
The project covers:

- symmetric encryption using AES
- asymmetric encryption using RSA
- hashing using SHA-256
- file-based key generation, loading, and storage
- user authentication with hashed passwords
- secure client/server message exchange
- GUI-based interaction for login, messaging, and logout
- testing for module behavior and end-to-end integration

The project is intended as an academic security application and not as a production-ready secure messaging platform.

## 3. Technical Approach
The system is organized into the following layers:

- `modules/`: cryptographic primitives such as AES, RSA, and SHA-256
- `core/`: authentication and key management
- `app/`: worker pipeline, transport, GUI, and integration workflow
- `client.py` and `server.py`: network demo and session handling
- `tests/`: unit and integration tests

Main design decisions:

- AES is used for message confidentiality
- RSA is used to protect the AES session key
- SHA-256 is used for integrity verification
- PBKDF2-HMAC-SHA256 is used for password hashing
- a threaded worker handles encryption tasks
- a client/server session model supports login, multiple messages, and logout
- the client verifies the server public key against a trusted local copy

## 4. Project Phases

### Phase 1: Design and Planning
Deliverables:

- project plan
- software requirements understanding
- module decomposition and architecture design

Tasks:

- study the project specification
- identify required modules and features
- choose cryptographic algorithms
- define system structure and data flow
- prepare plan for implementation and testing

Expected output:

- clear architecture for `modules`, `core`, `app`, `client`, `server`, and `tests`

### Phase 2: Development of Cryptographic Modules
Deliverables:

- working AES module
- working RSA module
- working SHA-256 module

Tasks:

- implement AES encryption and decryption
- implement RSA keypair generation and session-key wrapping
- implement SHA-256 hashing and verification
- validate each module independently with tests

Expected output:

- reusable cryptographic functions with unit tests

### Phase 3: Development of Key Management and Authentication
Deliverables:

- key management module
- authentication module

Tasks:

- implement RSA key save/load functions
- implement AES session-key generation
- implement user registration and authentication
- store passwords as salted hashes
- support client session login and logout
- verify server identity using pinned server public key

Expected output:

- secure-enough academic design for credential checks and trusted server key verification

### Phase 4: Integration and Testing
Deliverables:

- fully integrated secure communication suite
- test cases and test results

Tasks:

- connect authentication, encryption, transport, and GUI
- integrate client/server communication
- support login once, send multiple messages, and logout
- verify message confidentiality and integrity
- test normal and failure scenarios

Expected output:

- working end-to-end demo with unit and integration tests

## 5. Timeline

| Week | Planned Work |
|---|---|
| Week 1 | Study specification, assign roles, design architecture |
| Week 2 | Implement AES, RSA, and SHA-256 modules |
| Week 3 | Implement key management and authentication |
| Week 4 | Integrate client/server communication and worker pipeline |
| Week 5 | Build GUI improvements, session workflow, and key verification |
| Week 6 | Run tests, fix issues, prepare report and presentation |

### Timeline Diagram

```mermaid
gantt
	title Project Timeline
	dateFormat  YYYY-MM-DD
	axisFormat  %b %d

	section Planning
	Project kickoff                :a1, 2026-05-06, 1d
	Requirements analysis          :after a1, 2d

	section Development
	Implement AES/RSA/SHA         :crit, a2, after a1, 3d
	Implement key manager & auth  :after a2, 2d
	Integration & worker pipeline :after a2, 2d
	GUI improvements & key verify :after a2, 2d

	section Testing & Delivery
	Unit testing                  :after a2, 1d
	Integration testing           :after a4, 1d
	Present                       :milestone, a6, 2026-05-13, 0d
```

## 6. Risks and Mitigation

| Risk | Impact | Mitigation |
|---|---|---|
| Integration issues between modules | Delays and broken workflow | Integrate early and test module by module |
| Incorrect cryptographic use | Security and functional issues | Use standard library patterns from PyCryptodome and test carefully |
| Authentication logic errors | Unauthorized access or failed sessions | Add normal and negative test cases |
| Network communication failures | Demo instability | Keep protocol simple and test on localhost |
| GUI usability issues | Poor demonstration quality | Use a shared dashboard design and improve feedback messages |

## 7. Testing Strategy
Testing will include:

- unit tests for AES, RSA, hashing, authentication, key management, and transport
- integration tests for end-to-end encryption and decryption
- network tests for client/server session behavior
- negative tests for invalid authentication, sender spoofing, and untrusted server public keys

Success criteria:

- all core modules behave correctly
- users can log in once and send messages securely
- integrity verification succeeds for valid messages
- spoofed sender identity is rejected at the session level
- untrusted server keys are rejected by the client

## 8. Final Deliverables

- complete Python source code
- test suite and results
- project plan
- final report
- presentation slides

## 9. Conclusion
This plan provides a structured path for building the Secure Communication Suite from design through implementation, testing, and final submission. The project demonstrates core computer and network security concepts in a practical Python application with clear modular separation and measurable deliverables.
