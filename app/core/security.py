import base64
import hashlib
import secrets
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
import qrcode

KEY_DIR = Path("keys")
PRIV_KEY_PATH = KEY_DIR / "factory_ed25519.pem"
PUB_KEY_PATH = KEY_DIR / "factory_ed25519.pub"


def load_or_create_keys() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    KEY_DIR.mkdir(exist_ok=True)
    if PRIV_KEY_PATH.exists() and PUB_KEY_PATH.exists():
        priv = serialization.load_pem_private_key(PRIV_KEY_PATH.read_bytes(), password=None)
        pub = serialization.load_pem_public_key(PUB_KEY_PATH.read_bytes())
        return priv, pub

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    PRIV_KEY_PATH.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    PUB_KEY_PATH.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv, pub


PRIVATE_KEY, PUBLIC_KEY = load_or_create_keys()


def generate_scratch_pin(length: int = 6) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def hash_pin(pin: str) -> str:
    return hashlib.sha256(pin.strip().upper().encode("utf-8")).hexdigest()


def sign_coil_payload(coil_id: str, batch_id: str) -> str:
    message = f"{coil_id}|{batch_id}".encode("utf-8")
    sig_b64 = base64.urlsafe_b64encode(PRIVATE_KEY.sign(message)).decode("utf-8")
    return f"{coil_id}.{batch_id}.{sig_b64}"


def verify_coil_token(token: str) -> tuple[bool, str, str]:
    try:
        coil_id, batch_id, sig_b64 = token.split(".", 2)
        sig = base64.urlsafe_b64decode(sig_b64.encode("utf-8"))
        PUBLIC_KEY.verify(sig, f"{coil_id}|{batch_id}".encode("utf-8"))
        return True, coil_id, batch_id
    except Exception:
        return False, "", ""


def save_qr_image(token: str, output_path: Path) -> str:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    img = qrcode.make(token)
    img.save(output_path)
    return str(output_path)