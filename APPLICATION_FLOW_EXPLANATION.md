# Application Flow Explanation

## Overview

The application is a secure client-server messaging demo. Its main idea is:

- the client prepares secure data
- the server decrypts and verifies it
- both sides keep a simple authenticated session open

The flow is easiest to understand in phases.

## 1. Application Startup

There are two main programs:

- `server.py`
- `client.py`

When the server starts:

- it loads or generates its RSA key pair
- it creates a `SecureCommunicationSuite` object from `app/main.py`
- that object starts an encryption worker thread from `app/worker.py`
- the server opens a TCP socket and waits for a client

When the client starts:

- it creates its GUI
- it creates its own `SecureCommunicationSuite`
- that also starts a worker thread
- it waits for the user to press `Login`

So before any message is sent, both sides already have:

- app logic
- worker thread
- GUI/logging
- crypto helpers available

## 2. User Enters Credentials on Client

In the client GUI, the user fills:

- username
- password
- message

When the user clicks `Login`, `ClientSession.login()` in `client.py` runs in a background thread.

That method first:

- checks username is not empty
- checks password is not empty
- makes sure there is no already-open session

This prevents duplicate or invalid login attempts.

## 3. Client Connects to Server

The client opens a TCP connection to the server using sockets.

On the server side, `server.py` accepts the connection and creates a per-connection session state:

- `authenticated_user = None`

At this point the socket is connected, but the user is not authenticated yet.

## 4. Server Sends Public Key First

Immediately after accepting the connection, the server sends a JSON packet:

- type: `server_hello`
- identity: `server`
- public_key: server RSA public key

This is done through `app/transport.py` using `send_json()`.

The reason is simple:

- the client needs the server public key
- the client will use that key to encrypt the login payload and later secure messages

## 5. Client Verifies Server Identity

The client receives the `server_hello` packet and extracts the server public key.

Then it loads a trusted local copy from:

- `keys/server_public.pem`

and compares:

- received key
- trusted key

If they are different, login stops immediately.

This is the trust model of the app:

- do not trust any server key automatically
- trust only the pinned local key

So before sending credentials, the client first confirms it is talking to the expected server.

## 6. Client Builds the Encrypted Login Request

After key verification, the client creates an encrypted login envelope by calling:

- `self.suite.submit_message(...)` in `app/main.py`

This triggers the application crypto flow.

Inside `submit_message()`:

- the client first authenticates locally using `AuthService`
- then it sends an `EncryptionRequest` to the worker queue

That request contains:

- sender username
- password
- special login marker
- recipient public key

The special login marker is:

- `__SESSION_LOGIN__`

That marker is important because the server will later decrypt the packet and use that string to decide that this is a login request, not a normal message.

## 7. Worker Thread Encrypts the Login Data

Now `app/worker.py` does the real secure packaging.

Step by step, the worker:

1. converts sender, password, and message into bytes
2. computes `SHA-256` hash of the message
3. generates a random AES session key
4. encrypts:
   - sender with AES
   - password with AES
   - message with AES
   - hash with AES
5. encrypts the AES session key with the server RSA public key
6. returns an `EncryptedEnvelope`

So the actual secure structure contains:

- encrypted AES key
- encrypted sender
- encrypted password
- encrypted message
- encrypted hash
- hash hex string

This envelope is returned to the client app layer.

## 8. Client Sends Login Packet

The client wraps that envelope into a login JSON packet using:

- `login_message(...)` in `app/transport.py`

Then it sends that JSON through the socket.

At the transport layer:

- binary fields are base64-encoded
- everything is sent as JSON text
- a newline marks the end of one packet

So the login request is now traveling over TCP as a serialized encrypted packet.

## 9. Server Receives and Decrypts Login

The server reads that packet using `receive_json()`.

When it sees:

- `type == "session_login"`

it extracts the envelope and calls:

- `suite.receive_authenticated_message(...)` from `app/main.py`

Inside that method:

1. it calls `decrypt_envelope(...)`
2. `decrypt_envelope(...)` in `app/worker.py` does:
   - RSA-decrypt AES session key using server private key
   - AES-decrypt sender
   - AES-decrypt password
   - AES-decrypt message
   - AES-decrypt hash
   - recompute SHA-256 on decrypted message
   - verify integrity
3. back in `receive_authenticated_message()`, the server authenticates:
   - decrypted sender
   - decrypted password

If credentials fail:

- server sends `session_login_result` with `authenticated=False`

If credentials succeed:

- the server checks that decrypted message equals `__SESSION_LOGIN__`
- if that matches, it opens the session

Then server stores:

- `authenticated_user = opened.sender`

This means the socket is now tied to one authenticated username.

## 10. Server Sends Login Success

The server responds with JSON:

- `type = session_login_result`
- `authenticated = True`
- `username = authenticated_user`

The client receives that packet.

If login succeeded, client stores:

- active socket
- verified server public key
- authenticated username

And updates GUI:

- status becomes logged in
- send button enabled
- logout button enabled

At this point the user has a valid session.

## 11. User Sends a Secure Message

After login, the user presses `Send Secure Message`.

Client runs `send_message()` in `client.py`.

That method first checks:

- message is not empty
- socket exists
- public key exists
- username exists

This ensures a session is open.

Then it calls:

- `self.suite.submit_session_message(...)`

Difference from login:

- no meaningful password is used now
- the session is already authenticated
- only username and message are needed for application flow

## 12. Worker Thread Encrypts Normal Message

Again the request goes to `app/worker.py`.

The worker repeats the same crypto steps:

1. hash plaintext message with SHA-256
2. generate fresh AES session key
3. encrypt sender, password, message, hash with AES
4. encrypt AES key with server RSA public key
5. return encrypted envelope

So every message gets:

- a fresh AES key
- its own encrypted envelope
- integrity information

## 13. Client Sends Secure Message Packet

The client wraps the envelope into a `SecureMessagePacket` with:

- outer sender field
- encrypted envelope

Then it sends the JSON packet with type:

- `secure_message`

Client logs:

- original message
- local SHA-256 digest

This is useful in the GUI for demonstration.

## 14. Server Processes Secure Message

The server receives a JSON packet.

If type is `secure_message`:

1. if `authenticated_user is None`
   - reject immediately
   - send receipt with error `"Login required before sending messages."`
2. otherwise:
   - decode transport packet
   - decrypt envelope with server private key
   - recover sender, password, message, hash
   - verify integrity

Then server checks:

- `opened.sender == authenticated_user`

This is the session protection step.

Why it matters:

- the server does not trust only the outer sender field from JSON
- it checks the decrypted inner sender against the user who logged in

If they mismatch:

- server rejects the message as sender spoofing / session mismatch

If they match:

- server accepts the message
- logs decrypted message
- logs SHA-256
- logs whether integrity verification succeeded

## 15. Server Sends Delivery Receipt

If the secure message is accepted, the server replies with:

- `type = delivery_receipt`
- `integrity_verified`
- `hash_hex`
- `message`

The client receives this receipt and logs:

- server receipt received
- server decrypted message
- integrity verified result

Then the client updates GUI:

- status becomes `Message delivered`
- input box is cleared

So the message round-trip is now complete.

## 16. User Can Send More Messages

Because the socket remains open and `authenticated_user` is still set on the server, the client can repeat the send flow multiple times:

- type a new message
- encrypt via worker
- send packet
- server decrypts and verifies
- server replies

This is the `login once, send many messages` part of the app.

## 17. Logout Flow

When the user clicks `Logout`, the client sends a plain JSON packet:

- `type = logout`

The server receives it and:

- logs session closed
- sends `logout_ack`
- breaks out of the connection loop

The client waits for `logout_ack`, then:

- logs session closed
- sets status to logged out
- closes socket
- clears session state
- disables send/logout
- re-enables login

So logout explicitly ends the session on both sides.

## 18. Shutdown and Cleanup

When the client program exits:

- socket is closed
- `SecureCommunicationSuite.shutdown()` is called
- worker thread is stopped

When the server exits:

- it also shuts down its `SecureCommunicationSuite`
- worker thread is stopped

This prevents background threads from being left running.

## Architecture Flow by File

- `client.py`
  Controls client session, login, send, logout, and GUI callbacks.

- `server.py`
  Controls socket server, handshake, login validation, secure message receive, and logout.

- `app/main.py`
  High-level app workflow: submit, receive, authenticate, and worker lifecycle.

- `app/worker.py`
  Builds encrypted envelopes and decrypts them.

- `app/transport.py`
  Converts encrypted objects to JSON/base64 for socket transmission.

- `core/auth.py`
  Handles username/password registration and authentication.

- `core/key_manager.py`
  Loads, saves, and generates keys.

- `modules/symmetric.py`
  AES encryption and decryption.

- `modules/asymmetric.py`
  RSA keypair generation and AES key wrapping.

- `modules/hashing.py`
  SHA-256 hashing and verification.

## One-Sentence End-to-End Flow

The full application flow is:

- server starts and waits
- client connects
- server sends public key
- client verifies it
- client encrypts login payload
- server decrypts and authenticates
- client sends encrypted messages in the open session
- server decrypts, verifies integrity, checks session sender
- server returns receipts
- client logs out and closes session
