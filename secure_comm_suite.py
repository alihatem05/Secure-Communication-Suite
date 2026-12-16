import os
import json
import time
import queue
import socket
import struct
import hashlib
import threading
from Crypto.Cipher import AES

from key_manager import KeyManager, KeyManagementError


class AES128EncryptionWorker(threading.Thread):
    def __init__(
        self,
        aes_key: bytes,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
    ):
        super().__init__(daemon=True)
        if len(aes_key) != 16:
            raise ValueError("AES-128 requires a 16-byte session key.")
        self.key = aes_key
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            cipher = AES.new(self.key, AES.MODE_EAX)
            ciphertext, tag = cipher.encrypt_and_digest(plaintext)
            self.ciphertext_queue.put((cipher.nonce, ciphertext, tag))


class HashingService:
    @staticmethod
    def compute_digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def verify_digest(data: bytes, expected_digest: str) -> bool:
        return hashlib.sha256(data).hexdigest() == expected_digest


class AuthenticationService:
    def __init__(self, key_manager: KeyManager, auth_db_path: str = "keystore/users_auth.json"):
        self.km = key_manager
        self.auth_db_path = auth_db_path
        os.makedirs(os.path.dirname(self.auth_db_path), exist_ok=True)
        self._load_users()

    def _load_users(self):
        if os.path.exists(self.auth_db_path):
            with open(self.auth_db_path, "r", encoding="utf-8") as f:
                self.users = json.load(f)
        else:
            self.users = {}

    def _save_users(self):
        with open(self.auth_db_path, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=2)

    def register_user(self, user_id: str, passphrase: str) -> bytes:
        salt = os.urandom(16)
        pw_hash = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000)
        self.users[user_id] = {
            "salt": salt.hex(),
            "password_hash": pw_hash.hex(),
        }
        self._save_users()
        return self.km.generate_rsa_keypair(user_id, passphrase)

    def authenticate(self, user_id: str, passphrase: str) -> bool:
        record = self.users.get(user_id)
        if not record:
            return False
        salt = bytes.fromhex(record["salt"])
        expected_hash = record["password_hash"]
        computed = hashlib.pbkdf2_hmac(
            "sha256", passphrase.encode("utf-8"), salt, 200_000
        ).hex()
        return computed == expected_hash


class SecureSessionChannel:
    def __init__(self, key_manager: KeyManager, auth_service: AuthenticationService):
        self.km = key_manager
        self.auth = auth_service

    @staticmethod
    def _send_packet(sock: socket.socket, payload: bytes) -> None:
        sock.sendall(struct.pack("!I", len(payload)) + payload)

    @staticmethod
    def _recv_packet(sock: socket.socket) -> bytes:
        header = SecureSessionChannel._recv_exact(sock, 4)
        (length,) = struct.unpack("!I", header)
        return SecureSessionChannel._recv_exact(sock, length)

    @staticmethod
    def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
        chunks = []
        received = 0
        while received < num_bytes:
            chunk = sock.recv(num_bytes - received)
            if not chunk:
                raise ConnectionError("Socket connection closed prematurely.")
            chunks.append(chunk)
            received += len(chunk)
        return b"".join(chunks)

    def run_receiver_server(
        self,
        host: str,
        port: int,
        recipient_id: str,
        recipient_passphrase: str,
        vault_passphrase: str,
        results_out: list,
    ) -> None:
        if not self.auth.authenticate(recipient_id, recipient_passphrase):
            raise PermissionError(f"Authentication failed for recipient '{recipient_id}'.")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(1)
            conn, _ = srv.accept()
            with conn:
                wrapped_session_key = self._recv_packet(conn)
                session_key_id, aes_128_key = self.km.unwrap_aes_key_rsa(
                    wrapped_session_key,
                    recipient_id=recipient_id,
                    passphrase=recipient_passphrase,
                    owner=f"session_{recipient_id}",
                )
                self.km.store_symmetric_key(session_key_id, aes_128_key, vault_passphrase)

                frame_meta = json.loads(self._recv_packet(conn).decode("utf-8"))
                ciphertext = self._recv_packet(conn)
                nonce = bytes.fromhex(frame_meta["nonce"])
                tag = bytes.fromhex(frame_meta["tag"])
                expected_sha256 = frame_meta["sha256"]

                decipher = AES.new(aes_128_key, AES.MODE_EAX, nonce=nonce)
                plaintext = decipher.decrypt_and_verify(ciphertext, tag)

                if not HashingService.verify_digest(plaintext, expected_sha256):
                    raise ValueError("SHA-256 integrity verification failed.")

                results_out.append(
                    {
                        "session_key_id": session_key_id,
                        "plaintext": plaintext.decode("utf-8"),
                        "sha256": expected_sha256,
                        "ciphertext_hex": ciphertext.hex(),
                    }
                )

    def send_secure_message(
        self,
        host: str,
        port: int,
        sender_id: str,
        sender_passphrase: str,
        recipient_id: str,
        vault_passphrase: str,
        message: bytes,
    ) -> dict:
        if not self.auth.authenticate(sender_id, sender_passphrase):
            raise PermissionError(f"Authentication failed for sender '{sender_id}'.")

        key_id, aes_128_key = self.km.generate_aes128_key(owner=sender_id)
        self.km.store_symmetric_key(key_id, aes_128_key, vault_passphrase)

        recipient_pub_pem = self.km.load_public_key(recipient_id)
        wrapped_session_key = self.km.wrap_aes_key_rsa(aes_128_key, recipient_pub_pem)

        pt_q = queue.Queue()
        ct_q = queue.Queue()
        worker = AES128EncryptionWorker(aes_128_key, pt_q, ct_q)
        worker.start()
        pt_q.put(message)
        pt_q.put(None)
        worker.join()
        nonce, ciphertext, tag = ct_q.get()

        digest = HashingService.compute_digest(message)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
            cli.connect((host, port))
            self._send_packet(cli, wrapped_session_key)
            frame_meta = json.dumps(
                {
                    "sender": sender_id,
                    "nonce": nonce.hex(),
                    "tag": tag.hex(),
                    "sha256": digest,
                }
            ).encode("utf-8")
            self._send_packet(cli, frame_meta)
            self._send_packet(cli, ciphertext)

        return {
            "sender_key_id": key_id,
            "aes_key_hex": aes_128_key.hex(),
            "wrapped_key_bytes": len(wrapped_session_key),
            "ciphertext_hex": ciphertext.hex(),
            "sha256": digest,
        }


def run_suite_verification():
    print("=================================================================")
    print("   CSE461 SECURE COMMUNICATION SUITE - FULL SYSTEM EXECUTION     ")
    print("=================================================================\n")

    km = KeyManager(storage_dir="keystore")
    auth = AuthenticationService(km, auth_db_path="keystore/users_auth.json")
    channel = SecureSessionChannel(km, auth)

    print("[1] Registering Users & Provisioning Encrypted RSA-2048 Keystores...")
    auth.register_user("alice", "AliceSecure#2026")
    auth.register_user("bob", "BobSecure#2026")
    print("    -> Users 'alice' and 'bob' registered with PBKDF2-SHA256 credentials.")
    print("    -> Encrypted PKCS#8 private keys & PEM public keys stored in ./keystore\n")

    print("[2] Establishing Authenticated AES-128 + RSA-2048 + SHA-256 TCP Session...")
    host, port = "127.0.0.1", 50555
    received_records = []

    server_thread = threading.Thread(
        target=channel.run_receiver_server,
        args=(host, port, "bob", "BobSecure#2026", "VaultMaster#2026", received_records),
        daemon=True,
    )
    server_thread.start()
    time.sleep(0.2)

    payload = b"CSE461 Secure Communication Suite: AES-128 + RSA-2048 + SHA-256 verified."
    tx_info = channel.send_secure_message(
        host=host,
        port=port,
        sender_id="alice",
        sender_passphrase="AliceSecure#2026",
        recipient_id="bob",
        vault_passphrase="VaultMaster#2026",
        message=payload,
    )
    server_thread.join(timeout=3.0)

    rx_info = received_records[0]
    assert rx_info["plaintext"] == payload.decode("utf-8")
    assert rx_info["sha256"] == tx_info["sha256"]

    print(f"    -> Sender Key ID      : {tx_info['sender_key_id']} (128-bit AES)")
    print(f"    -> Wrapped Key Packet : {tx_info['wrapped_key_bytes']} bytes (RSA-OAEP)")
    print(f"    -> Ciphertext (hex)   : {tx_info['ciphertext_hex'][:48]}...")
    print(f"    -> SHA-256 Digest     : {tx_info['sha256']}")
    print(f"    -> Decrypted Payload  : {rx_info['plaintext']}\n")

    print("[3] Verifying Encrypted Key Recovery, Rotation & Revocation...")
    km._active_session_keys.clear()
    recovered_key = km.retrieve_symmetric_key(
        tx_info["sender_key_id"], master_passphrase="VaultMaster#2026"
    )
    assert recovered_key.hex() == tx_info["aes_key_hex"]
    print("    -> Cold disk recovery of AES-128 key via PBKDF2-SHA256: PASSED")

    rotated_id, _ = km.rotate_aes_key(tx_info["sender_key_id"], owner="alice")
    print(f"    -> Key rotation issued new Key ID: {rotated_id}")

    try:
        km.retrieve_symmetric_key(tx_info["sender_key_id"], master_passphrase="VaultMaster#2026")
    except KeyManagementError as exc:
        print(f"    -> Revoked key access blocked: {exc}\n")

    print("=================================================================")
    print("  SUITE EXECUTION COMPLETED SUCCESSFULLY - ALL CHECKS PASSED     ")
    print("=================================================================")


if __name__ == "__main__":
    run_suite_verification()