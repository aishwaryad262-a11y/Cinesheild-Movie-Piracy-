import hashlib
import hmac
import io
import os
import secrets
import sqlite3
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

import cv2
import numpy as np
import streamlit as st
import imageio_ffmpeg
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ultralytics import YOLO


# ============================================================
# CINESHIELD — SIMPLIFIED INTEGRATED APPLICATION
# Workflow: Upload -> Authorize -> Process/Detect -> Encrypt
#           -> Embed evidence -> Review results -> Download report
# ============================================================

st.set_page_config(
    page_title="CineShield",
    page_icon="🎬",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .block-container {padding-top: 2rem; padding-bottom: 2rem; max-width: 1250px;}
    [data-testid="stSidebar"] {border-right: 1px solid rgba(128,128,128,.18);}
    .stButton > button, .stDownloadButton > button {border-radius: 10px; min-height: 2.7rem;}
    [data-testid="stFileUploader"] {border-radius: 14px;}
</style>
""", unsafe_allow_html=True)

APP_DIR = Path(__file__).resolve().parent
AUTH_DB_PATH = APP_DIR / "cineshield_auth.db"


# ------------------------- SESSION STATE ---------------------

DEFAULTS = {
    "logged_in": True,
    "operator_name": "Local User",
    "operator_username": None,
    "access_salt": None,
    "access_hash": None,
    "movie_authorized": False,
    "video_bytes": None,
    "video_name": None,
    "video_signature": None,
    "frames": [],
    "annotated_frames": [],
    "detections": [],
    "phone_count": None,
    "encrypted_data": None,
    "aes_key": None,
    "stego_image": None,
    "stego_message": None,
    "stego_verified": False,
    "analysis_complete": False,
    "report_text": None,
    "simulation_bytes": None,
    "simulation_name": None,
    "simulation_settings": None,
    "auth_events": [],
}

for key, value in DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value


# ------------------------- AUTHENTICATION --------------------

def hash_secret(secret: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, 250_000
    )


def db_connection():
    conn = sqlite3.connect(AUTH_DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    with db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS operators (
                username TEXT PRIMARY KEY COLLATE NOCASE,
                display_name TEXT NOT NULL,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                access_salt BLOB NOT NULL,
                access_hash BLOB NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )


def log_event(event: str, status: str, details: str = ""):
    st.session_state.auth_events.append({
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Event": event,
        "Status": status,
        "Details": details,
    })


initialize_database()


# ------------------------- STEGANOGRAPHY ---------------------

def hide_message(image: Image.Image, message: str) -> Image.Image:
    rgb = image.convert("RGB")
    pixels = np.array(rgb).copy()
    payload = message.encode("utf-8")
    data = len(payload).to_bytes(4, "big") + payload
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    flat = pixels.reshape(-1)

    if len(bits) > len(flat):
        raise ValueError(
            "The extracted frame is too small for the evidence message."
        )

    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    return Image.fromarray(flat.reshape(pixels.shape).astype(np.uint8))


def extract_message(image: Image.Image) -> str:
    flat = np.array(image.convert("RGB")).reshape(-1)
    if len(flat) < 32:
        raise ValueError("Image is too small.")

    header_bits = flat[:32] & 1
    header = np.packbits(header_bits).tobytes()
    message_length = int.from_bytes(header, "big")
    end_bit = 32 + message_length * 8

    if message_length <= 0 or end_bit > len(flat):
        raise ValueError("No valid hidden message was found.")

    message_bits = flat[32:end_bit] & 1
    message = np.packbits(message_bits).tobytes()
    return message.decode("utf-8")


# ------------------------- VIDEO HELPERS ---------------------

def reset_analysis():
    for key, value in {
        "frames": [],
        "annotated_frames": [],
        "detections": [],
        "phone_count": None,
        "encrypted_data": None,
        "aes_key": None,
        "stego_image": None,
        "stego_message": None,
        "stego_verified": False,
        "analysis_complete": False,
        "report_text": None,
    }.items():
        st.session_state[key] = value


def save_uploaded_video(uploaded_file):
    video_bytes = uploaded_file.getvalue()
    signature = hashlib.sha256(video_bytes).hexdigest()

    if signature != st.session_state.video_signature:
        reset_analysis()
        st.session_state.movie_authorized = False
        st.session_state.video_bytes = video_bytes
        st.session_state.video_name = uploaded_file.name
        st.session_state.video_signature = signature


def create_temp_video(video_bytes: bytes, filename: str) -> str:
    suffix = Path(filename).suffix or ".mp4"
    temp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    try:
        temp.write(video_bytes)
        temp.close()
        return temp.name
    except Exception:
        temp.close()
        if os.path.exists(temp.name):
            os.remove(temp.name)
        raise


def build_report():
    video_bytes = st.session_state.video_bytes or b""
    video_hash = hashlib.sha256(video_bytes).hexdigest() if video_bytes else "Unavailable"
    detections = st.session_state.detections

    lines = [
        "CINESHIELD — INTEGRATED ANALYSIS REPORT",
        "=" * 55,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Operator: {st.session_state.operator_name or 'Unavailable'}",
        f"Username: {st.session_state.operator_username or 'Unavailable'}",
        f"Source video: {st.session_state.video_name or 'Not uploaded'}",
        f"Source SHA-256: {video_hash}",
        "",
        "ANALYSIS RESULTS",
        "-" * 55,
        f"Frames extracted: {len(st.session_state.frames)}",
        f"Possible phone detections: {st.session_state.phone_count}",
        f"AES-256-GCM encryption: {'Completed' if st.session_state.encrypted_data else 'Not completed'}",
        f"Automatic steganography: {'Verified' if st.session_state.stego_verified else 'Not verified'}",
        f"Detection records: {len(detections)}",
        "",
        "DETECTION DETAILS",
        "-" * 55,
    ]

    if detections:
        for item in detections:
            lines.append(
                f"Frame {item['Frame']} | Time {item['Time (seconds)']}s | "
                f"{item['Object']} | Confidence {item['Confidence']}"
            )
    else:
        lines.append("No phone detections were recorded.")

    lines += [
        "",
        "INTERPRETATION AND LIMITATIONS",
        "-" * 55,
        "Phone detections are model-generated indicators of possible devices in sampled frames.",
        "They do not prove that a person recorded or distributed a movie.",
        "AES-256-GCM encrypts the uploaded source bytes. The decryption key must be stored securely.",
        "Image steganography embeds a project evidence message in an extracted PNG frame.",
        "This academic prototype demonstrates analysis and protection techniques; it does not",
        "prevent real-time screen recording or prove the source of a pirated copy.",
    ]
    return "\n".join(lines)


# ------------------------- AUTH SCREENS -----------------------

def authentication_screen():
    st.title("🎬 CineShield")
    st.subheader("AI-Based Movie Piracy Detection and Deterrence")
    st.caption("Secure operator access")

    signup_tab, login_tab = st.tabs(["Create account", "Login"])

    with signup_tab:
        st.markdown("#### Register an operator")
        with st.form("signup_form", clear_on_submit=True):
            display_name = st.text_input("Full name")
            username = st.text_input("Username")
            password = st.text_input("Password (minimum 8 characters)", type="password")
            confirm_password = st.text_input("Confirm password", type="password")
            movie_key = st.text_input("Create movie access key (minimum 6 characters)", type="password")
            confirm_movie_key = st.text_input("Confirm movie access key", type="password")
            submitted = st.form_submit_button("Create account", type="primary")

        if submitted:
            display_name = display_name.strip()
            username = username.strip()

            if not display_name or not username:
                st.error("Enter your name and username.")
            elif len(username) < 3:
                st.error("Username must contain at least 3 characters.")
            elif len(password) < 8:
                st.error("Password must contain at least 8 characters.")
            elif password != confirm_password:
                st.error("Passwords do not match.")
            elif len(movie_key) < 6:
                st.error("Movie access key must contain at least 6 characters.")
            elif movie_key != confirm_movie_key:
                st.error("Movie access keys do not match.")
            else:
                password_salt = secrets.token_bytes(16)
                access_salt = secrets.token_bytes(16)
                try:
                    with db_connection() as conn:
                        conn.execute(
                            """
                            INSERT INTO operators
                            (username, display_name, password_salt, password_hash,
                             access_salt, access_hash, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                username,
                                display_name,
                                password_salt,
                                hash_secret(password, password_salt),
                                access_salt,
                                hash_secret(movie_key, access_salt),
                                datetime.now().isoformat(timespec="seconds"),
                            ),
                        )
                    st.success("Account created. Open the Login tab.")
                except sqlite3.IntegrityError:
                    st.error("That username already exists.")

    with login_tab:
        st.markdown("#### Welcome back")
        with st.form("login_form"):
            username = st.text_input("Username", key="login_username")
            password = st.text_input("Password", type="password", key="login_password")
            submitted = st.form_submit_button("Login", type="primary")

        if submitted:
            with db_connection() as conn:
                account = conn.execute(
                    "SELECT * FROM operators WHERE username = ?",
                    (username.strip(),),
                ).fetchone()

            if account is None:
                st.error("Account not found.")
            else:
                candidate = hash_secret(password, account["password_salt"])
                if hmac.compare_digest(candidate, account["password_hash"]):
                    st.session_state.logged_in = True
                    st.session_state.operator_name = account["display_name"]
                    st.session_state.operator_username = account["username"]
                    st.session_state.access_salt = account["access_salt"]
                    st.session_state.access_hash = account["access_hash"]
                    log_event("Operator login", "SUCCESS", account["username"])
                    st.rerun()
                else:
                    st.error("Incorrect password.")


# ------------------------- MAIN WORKFLOW ---------------------

def run_complete_analysis(interval_seconds: int):
    video_path = None
    cap = None
    progress = st.progress(0, text="Preparing video...")

    try:
        video_path = create_temp_video(
            st.session_state.video_bytes,
            st.session_state.video_name,
        )
        cap = cv2.VideoCapture(video_path)

        if not cap.isOpened():
            raise RuntimeError("Could not open the uploaded video.")

        fps = cap.get(cv2.CAP_PROP_FPS)
        total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
        if not np.isfinite(fps) or fps <= 0:
            fps = 25.0

        frame_sample_interval = max(1, int(fps * 5))
        ai_sample_interval = max(1, int(fps * interval_seconds))

        st.info("Loading YOLOv8 model. The first run may take longer.")
        model = YOLO("yolov8n.pt")

        extracted_frames = []
        annotated_frames = []
        detection_records = []
        phone_count = 0
        frame_number = 0

        while True:
            ok, frame = cap.read()
            if not ok:
                break

            if frame_number % frame_sample_interval == 0:
                rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                if len(extracted_frames) < 12:
                    extracted_frames.append(rgb)

            if frame_number % ai_sample_interval == 0:
                results = model(frame, verbose=False)
                annotated = frame.copy()

                for result in results:
                    for box in result.boxes:
                        class_id = int(box.cls[0].item())
                        class_name = model.names[class_id]
                        confidence = float(box.conf[0].item())

                        if class_name == "cell phone":
                            phone_count += 1
                            x1, y1, x2, y2 = map(int, box.xyxy[0].tolist())
                            cv2.rectangle(
                                annotated, (x1, y1), (x2, y2), (0, 220, 80), 2
                            )
                            cv2.putText(
                                annotated,
                                f"Phone {confidence:.2f}",
                                (x1, max(20, y1 - 10)),
                                cv2.FONT_HERSHEY_SIMPLEX,
                                0.6,
                                (0, 220, 80),
                                2,
                            )
                            detection_records.append({
                                "Frame": frame_number,
                                "Time (seconds)": round(frame_number / fps, 2),
                                "Object": class_name,
                                "Confidence": round(confidence, 3),
                            })

                if len(annotated_frames) < 12:
                    annotated_frames.append(
                        cv2.cvtColor(annotated, cv2.COLOR_BGR2RGB)
                    )

            frame_number += 1
            if total_frames > 0:
                progress.progress(
                    min(frame_number / total_frames, 1.0),
                    text=f"Analysing frame {frame_number} of {total_frames}",
                )

        cap.release()
        cap = None

        if frame_number == 0:
            raise RuntimeError("No readable frames were found.")

        st.session_state.frames = extracted_frames
        st.session_state.annotated_frames = annotated_frames
        st.session_state.detections = detection_records
        st.session_state.phone_count = phone_count

        progress.progress(0.85, text="Encrypting original video with AES-256-GCM...")
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(
            nonce, st.session_state.video_bytes, None
        )
        st.session_state.aes_key = key
        st.session_state.encrypted_data = nonce + ciphertext

        st.session_state.stego_image = None
        st.session_state.stego_message = None
        st.session_state.stego_verified = False

        progress.progress(0.95, text="Embedding and verifying evidence message...")
        try:
            if not extracted_frames:
                raise RuntimeError("No extracted frame is available.")

            evidence_message = (
                "CineShield | "
                f"Video={st.session_state.video_name} | "
                f"Frames={len(extracted_frames)} | "
                f"PossiblePhoneDetections={phone_count} | "
                "Encryption=AES-256-GCM"
            )
            cover = Image.fromarray(extracted_frames[0]).convert("RGB")
            encoded = hide_message(cover, evidence_message)
            if extract_message(encoded) != evidence_message:
                raise RuntimeError("Evidence message verification failed.")

            st.session_state.stego_image = encoded
            st.session_state.stego_message = evidence_message
            st.session_state.stego_verified = True
        except Exception as stego_error:
            st.warning(f"Steganography could not be completed: {stego_error}")

        st.session_state.analysis_complete = True
        st.session_state.report_text = build_report()
        progress.progress(1.0, text="CineShield analysis completed.")
        st.success("Complete video analysis finished successfully.")

    except Exception as error:
        reset_analysis()
        st.error(f"Analysis failed: {error}")
    finally:
        if cap is not None:
            cap.release()
        if video_path and os.path.exists(video_path):
            os.remove(video_path)


# ------------------------- DASHBOARD -------------------------

def dashboard():
    st.title("🎬 CineShield")
    st.subheader("AI-Based Movie Piracy Detection and Deterrence")
    st.write(
        "A single workflow for video processing, possible mobile-phone detection, "
        "AES-256-GCM encryption and evidence steganography."
    )

    st.markdown("### How CineShield works")
    flow = st.columns(4)
    stages = [
        ("01", "Upload video", "Select one source video"),
        ("02", "AI detection", "Extract frames and detect phones"),
        ("03", "Encryption", "Protect source with AES-256-GCM"),
        ("04", "Evidence", "Embed and verify a message"),
    ]
    for col, (number, title, description) in zip(flow, stages):
        with col:
            st.markdown(f"**{number} · {title}**")
            st.caption(description)

    st.divider()
    st.markdown("### 1. Upload your video")
    uploaded = st.file_uploader(
        "Choose a video file",
        type=["mp4", "avi", "mov", "mkv"],
        key="single_video_upload",
        help="Upload once. Every analysis stage uses this same file.",
    )

    if uploaded is not None:
        save_uploaded_video(uploaded)

    if st.session_state.video_bytes is None:
        st.info("Upload a video to begin.")
        return

    st.success(f"Selected video: **{st.session_state.video_name}**")
    st.caption(f"File size: {len(st.session_state.video_bytes) / (1024 * 1024):.2f} MB")

    st.markdown("### 2. Video preview")
    st.video(st.session_state.video_bytes)

    st.divider()
    st.markdown("### 3. Run complete video analysis")
    interval = st.select_slider(
        "AI detection sampling interval",
        options=[1, 2, 3, 4, 5, 6, 8, 10],
        value=5,
        help="YOLO checks one frame at this interval in seconds. Smaller intervals take longer.",
    )

    if st.button(
        "▶ Run Complete Video Analysis",
        type="primary",
        use_container_width=True,
    ):
        reset_analysis()
        run_complete_analysis(interval)

    if st.session_state.analysis_complete:
        st.divider()
        st.markdown("### 4. Integrated results")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Frames extracted", len(st.session_state.frames))
        c2.metric("Possible phone detections", st.session_state.phone_count)
        c3.metric(
            "AES-256-GCM",
            "Completed" if st.session_state.encrypted_data else "Not completed",
        )
        c4.metric(
            "Steganography",
            "Verified" if st.session_state.stego_verified else "Not verified",
        )

        if st.session_state.phone_count:
            st.warning(
                f"{st.session_state.phone_count} possible phone detections were found "
                "in sampled frames. Human review is required; this is not proof of piracy."
            )
        else:
            st.success("No mobile phones were detected in the sampled frames.")

        with st.expander("View AI detection records", expanded=False):
            if st.session_state.detections:
                st.dataframe(
                    st.session_state.detections,
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info("No phone detections were recorded.")

        with st.expander("View extracted frames", expanded=False):
            if st.session_state.frames:
                cols = st.columns(3)
                for i, frame in enumerate(st.session_state.frames):
                    with cols[i % 3]:
                        st.image(frame, caption=f"Extracted frame {i + 1}")
            else:
                st.info("No frames are available.")

        with st.expander("View AI-annotated frames", expanded=False):
            if st.session_state.annotated_frames:
                cols = st.columns(3)
                for i, frame in enumerate(st.session_state.annotated_frames):
                    with cols[i % 3]:
                        st.image(frame, caption=f"AI sample {i + 1}")
            else:
                st.info("No annotated frames are available.")

        if st.session_state.stego_verified and st.session_state.stego_image:
            with st.expander("View steganography evidence", expanded=False):
                st.success("The hidden evidence message was extracted and verified.")
                st.image(st.session_state.stego_image, caption="PNG frame containing hidden evidence")
                st.code(st.session_state.stego_message)
                buffer = io.BytesIO()
                st.session_state.stego_image.save(buffer, format="PNG")
                st.download_button(
                    "Download evidence frame (PNG)",
                    data=buffer.getvalue(),
                    file_name="cineshield_evidence_frame.png",
                    mime="image/png",
                )

        st.divider()
        st.markdown("### 5. Download outputs")
        report = st.session_state.report_text or build_report()
        st.download_button(
            "📄 Download integrated report (TXT)",
            data=report,
            file_name="CineShield_Integrated_Report.txt",
            mime="text/plain",
            type="primary",
            use_container_width=True,
        )

        st.download_button(
            "🔐 Download AES-encrypted video",
            data=st.session_state.encrypted_data,
            file_name="CineShield_Encrypted_Video.bin",
            mime="application/octet-stream",
            use_container_width=True,
        )

        st.download_button(
            "Download AES-256 decryption key",
            data=st.session_state.aes_key.hex(),
            file_name="CineShield_AES_Key.txt",
            mime="text/plain",
            help="Keep this key private. Anyone with it can decrypt the encrypted video.",
            use_container_width=True,
        )

    st.divider()
    if st.button("Clear selected video and results"):
        reset_analysis()
        st.session_state.video_bytes = None
        st.session_state.video_name = None
        st.session_state.video_signature = None
        st.session_state.movie_authorized = False
        st.rerun()




# ------------------------- IR / TPVM SIMULATION -------------------------

def simulation_page():
    st.title("IR / TPVM Software Simulation")
    st.write(
        "Apply a configurable temporal-pattern effect and simulated image "
        "degradation to a copy of the selected video."
    )
    st.warning(
        "This is a software-only visual simulation. It does not emit infrared "
        "light, control physical LEDs, or prove that a real camera is disrupted. "
        "The original uploaded video is never modified."
    )

    if st.session_state.video_bytes is None:
        st.info("Upload a video on the Home page first.")
        return

    st.success(f"Using the shared video: {st.session_state.video_name}")
    st.caption("No second upload is required.")
    with st.expander("Preview original video", expanded=False):
        st.video(st.session_state.video_bytes)

    st.markdown("### Simulation controls")
    emitter_enabled = st.toggle("Enable simulated temporal pattern", value=True)
    frequency_hz = st.slider("Pattern frequency (Hz)", 1, 30, 12)
    intensity = st.slider("Pattern intensity", 0.0, 1.0, 0.35, 0.05)
    blur_strength = st.slider("Blur strength", 0, 15, 5)
    noise_strength = st.slider("Noise / grain intensity", 0, 40, 12)
    motion_blur_strength = st.slider("Motion-smear strength", 0, 10, 3)

    if st.button("Run IR / TPVM Simulation", type="primary", use_container_width=True):
        input_path = output_path = browser_path = None
        cap = writer = None
        try:
            input_path = create_temp_video(
                st.session_state.video_bytes, st.session_state.video_name
            )
            cap = cv2.VideoCapture(input_path)
            if not cap.isOpened():
                raise RuntimeError("Could not open the uploaded video.")

            fps = cap.get(cv2.CAP_PROP_FPS)
            if not np.isfinite(fps) or fps <= 0:
                fps = 25.0
            width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
            height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
            total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
            if width <= 0 or height <= 0:
                raise RuntimeError("The video has invalid dimensions.")

            raw_file = tempfile.NamedTemporaryFile(delete=False, suffix="_tpvm.mp4")
            output_path = raw_file.name
            raw_file.close()
            writer = cv2.VideoWriter(
                output_path, cv2.VideoWriter_fourcc(*"mp4v"), fps, (width, height)
            )
            if not writer.isOpened():
                raise RuntimeError("Could not create the simulation output video.")

            first_original = None
            first_processed = None
            psnr_values = []
            ssim_values = []
            rng = np.random.default_rng(42)
            frame_index = 0
            progress = st.progress(0, text="Applying simulated effects...")

            while True:
                ok, frame = cap.read()
                if not ok:
                    break
                if first_original is None:
                    first_original = cv2.cvtColor(frame.copy(), cv2.COLOR_BGR2RGB)

                processed = frame.astype(np.float32)
                if emitter_enabled:
                    y = np.arange(height, dtype=np.float32)
                    phase = 2.0 * np.pi * frequency_hz * frame_index / fps
                    row_pattern = np.sin(
                        (2.0 * np.pi * 8.0 * y / max(height, 1)) + phase
                    )
                    bands = row_pattern[:, None, None] * (intensity * 32.0)
                    flicker = 1.0 + intensity * 0.12 * np.sin(phase)
                    processed = processed * flicker + bands

                processed = np.clip(processed, 0, 255).astype(np.uint8)

                if blur_strength:
                    k = blur_strength * 2 + 1
                    processed = cv2.GaussianBlur(processed, (k, k), 0)

                if motion_blur_strength:
                    k = motion_blur_strength * 2 + 1
                    kernel = np.ones((1, k), dtype=np.float32) / k
                    smeared = cv2.filter2D(processed, -1, kernel)
                    processed = cv2.addWeighted(processed, 0.55, smeared, 0.45, 0)

                if noise_strength:
                    noise = rng.normal(0, noise_strength, processed.shape)
                    processed = np.clip(
                        processed.astype(np.float32) + noise, 0, 255
                    ).astype(np.uint8)

                if first_processed is None:
                    first_processed = cv2.cvtColor(processed.copy(), cv2.COLOR_BGR2RGB)

                original_gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY).astype(np.float64)
                processed_gray = cv2.cvtColor(processed, cv2.COLOR_BGR2GRAY).astype(np.float64)
                psnr_values.append(float(cv2.PSNR(frame, processed)))

                mu_x = cv2.GaussianBlur(original_gray, (11, 11), 1.5)
                mu_y = cv2.GaussianBlur(processed_gray, (11, 11), 1.5)
                mu_x2, mu_y2, mu_xy = mu_x * mu_x, mu_y * mu_y, mu_x * mu_y
                sigma_x2 = cv2.GaussianBlur(original_gray * original_gray, (11, 11), 1.5) - mu_x2
                sigma_y2 = cv2.GaussianBlur(processed_gray * processed_gray, (11, 11), 1.5) - mu_y2
                sigma_xy = cv2.GaussianBlur(original_gray * processed_gray, (11, 11), 1.5) - mu_xy
                c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
                ssim_map = ((2 * mu_xy + c1) * (2 * sigma_xy + c2)) / (
                    (mu_x2 + mu_y2 + c1) * (sigma_x2 + sigma_y2 + c2) + 1e-12
                )
                ssim_values.append(float(np.mean(ssim_map)))

                writer.write(processed)
                frame_index += 1
                if total_frames > 0 and frame_index % 10 == 0:
                    progress.progress(
                        min(frame_index / total_frames, 0.99),
                        text=f"Processing frame {frame_index} of {total_frames}",
                    )

            cap.release()
            cap = None
            writer.release()
            writer = None
            if frame_index == 0:
                raise RuntimeError("No readable frames were found.")

            browser_file = tempfile.NamedTemporaryFile(delete=False, suffix="_tpvm_browser.mp4")
            browser_path = browser_file.name
            browser_file.close()
            ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
            result = subprocess.run(
                [
                    ffmpeg, "-y", "-i", output_path, "-an",
                    "-c:v", "libx264", "-preset", "veryfast",
                    "-pix_fmt", "yuv420p", "-movflags", "+faststart",
                    browser_path,
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=180,
            )
            if result.returncode != 0 or not os.path.exists(browser_path):
                raise RuntimeError("Video conversion failed: " + (result.stderr or "")[-800:])

            output_bytes = Path(browser_path).read_bytes()
            if not output_bytes:
                raise RuntimeError("The generated simulation video is empty.")

            avg_psnr = float(np.mean(psnr_values))
            avg_ssim = float(np.mean(ssim_values))
            settings = {
                "Temporal pattern enabled": emitter_enabled,
                "Frequency (Hz)": frequency_hz,
                "Intensity": intensity,
                "Blur strength": blur_strength,
                "Noise / grain intensity": noise_strength,
                "Motion-smear strength": motion_blur_strength,
                "Frames processed": frame_index,
                "Frame rate (FPS)": round(fps, 2),
                "Average PSNR (dB)": round(avg_psnr, 3),
                "Average SSIM": round(avg_ssim, 5),
            }
            st.session_state.simulation_bytes = output_bytes
            st.session_state.simulation_name = "CineShield_TPVM_Simulation.mp4"
            st.session_state.simulation_settings = settings

            progress.progress(1.0, text="Simulation completed.")
            st.success(f"Simulation completed. {frame_index} frames processed.")
            m1, m2 = st.columns(2)
            m1.metric("Average PSNR", f"{avg_psnr:.2f} dB")
            m2.metric("Average SSIM", f"{avg_ssim:.4f}")
            st.caption(
                "PSNR and SSIM compare the original frames with the simulated output. "
                "They describe visual differences, not real-world camera disruption."
            )
            p1, p2 = st.columns(2)
            with p1:
                st.image(first_original, caption="Original first frame", use_container_width=True)
            with p2:
                st.image(first_processed, caption="Simulated first frame", use_container_width=True)

        except Exception as exc:
            st.error(f"Simulation failed: {exc}")
        finally:
            if cap is not None:
                cap.release()
            if writer is not None:
                writer.release()
            for temp_path in (input_path, output_path, browser_path):
                if temp_path and os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass

    if st.session_state.simulation_bytes:
        st.divider()
        st.markdown("### Previous simulation result")
        st.video(st.session_state.simulation_bytes)
        if st.session_state.simulation_settings:
            st.dataframe(
                [
                    {"Parameter": key, "Value": value}
                    for key, value in st.session_state.simulation_settings.items()
                ],
                hide_index=True,
                use_container_width=True,
            )
        st.download_button(
            "Download simulated video",
            data=st.session_state.simulation_bytes,
            file_name=st.session_state.simulation_name or "CineShield_TPVM_Simulation.mp4",
            mime="video/mp4",
        )


# ------------------------- APP NAVIGATION --------------------

# Direct-open app mode: no registration, login, logout, or access-key screens.
with st.sidebar:
    st.markdown("# 🎬 CineShield")
    st.caption("Movie Piracy Detection & Deterrence")
    st.divider()
    page = st.radio(
        "Workspace",
        ["Home", "IR / TPVM Simulation", "About"],
        label_visibility="collapsed",
    )
    st.divider()
    st.caption("Academic project · Local app")

if page == "Home":
    dashboard()
elif page == "IR / TPVM Simulation":
    simulation_page()
else:
    st.title("About CineShield")
    st.subheader("AI-Based Movie Piracy Detection and Deterrence")
    st.write(
        "CineShield is an academic software simulation demonstrating a connected "
        "video-analysis and content-protection workflow."
    )
    st.markdown(
        """
        **Core technologies**
        - Python and Streamlit
        - OpenCV for video decoding and frame extraction
        - YOLOv8 for possible mobile-phone detection
        - AES-256-GCM for authenticated video encryption
        - LSB image steganography for embedding a short evidence message

        **Important limitation**

        A phone detection is only an indicator for human review. This prototype
        does not prove that recording or piracy occurred, and it does not prevent
        real-time screen recording. The IR / TPVM feature is a software-only visual
        simulation, not a physical infrared emitter or camera-disruption device.
        """
    )

st.divider()
st.caption("CineShield · Academic Simulation Project")
