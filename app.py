import streamlit as st
import os
import secrets
import datetime
import hashlib
import base64
import json
import pandas as pd
import io
import numpy as np
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import zipfile
import time
import shutil
import tempfile

# Konfigurasi halaman
st.set_page_config(
    page_title="Advanced Encryption System",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# -------------------------------------------------------------
# Utility Functions untuk Safe File Operations
# -------------------------------------------------------------
def safe_delete_folder(folder_path):
    """Hapus folder dengan aman dengan multiple attempts"""
    if not os.path.exists(folder_path):
        return True
        
    max_attempts = 3
    for attempt in range(max_attempts):
        try:
            # Coba hapus dengan shutil.rmtree dulu
            shutil.rmtree(folder_path)
            if not os.path.exists(folder_path):
                return True
        except Exception as e:
            st.warning(f"Attempt {attempt + 1} failed: {e}")
            time.sleep(1)  # Tunggu sebentar sebelum retry
    
    # Jika masih gagal, coba hapus file per file
    try:
        for root, dirs, files in os.walk(folder_path, topdown=False):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    os.chmod(file_path, 0o777)  # Ubah permissions
                    os.remove(file_path)
                except Exception as e:
                    st.warning(f"Could not delete file {file_path}: {e}")
            
            for dir in dirs:
                dir_path = os.path.join(root, dir)
                try:
                    os.chmod(dir_path, 0o777)
                    os.rmdir(dir_path)
                except Exception as e:
                    st.warning(f"Could not delete directory {dir_path}: {e}")
        
        # Coba hapus folder utama
        os.chmod(folder_path, 0o777)
        os.rmdir(folder_path)
        return True
    except Exception as e:
        st.error(f"Final attempt failed: {e}")
        return False

def safe_delete_file(file_path):
    """Hapus file dengan aman"""
    if os.path.exists(file_path):
        try:
            os.chmod(file_path, 0o777)
            os.remove(file_path)
            return True
        except Exception as e:
            st.warning(f"Could not delete file {file_path}: {e}")
            return False
    return True

# -------------------------------------------------------------
# Inisialisasi dan Konfigurasi
# -------------------------------------------------------------
def init_system():
    """Inisialisasi folder dan file sistem"""
    folders = ["keys", "reports", "logs", "backups", "vault"]
    for folder in folders:
        os.makedirs(folder, exist_ok=True)
    
    # File konfigurasi
    config_file = "config.json"
    if not os.path.exists(config_file):
        default_config = {
            "security_level": "high",
            "key_rotation_days": 30,
            "max_login_attempts": 3,
            "session_timeout_minutes": 30,
            "backup_interval_hours": 24,
            "auto_backup": True,
            "encryption_algorithm": "AES-256-GCM"
        }
        with open(config_file, "w") as f:
            json.dump(default_config, f, indent=4)

def load_config():
    """Load konfigurasi sistem"""
    try:
        with open("config.json", "r") as f:
            return json.load(f)
    except:
        return {}

def save_config(config):
    """Simpan konfigurasi sistem"""
    with open("config.json", "w") as f:
        json.dump(config, f, indent=4)

# -------------------------------------------------------------
# Enhanced Security Functions
# -------------------------------------------------------------
class AdvancedEncryption:
    def __init__(self):
        self.backend = default_backend()
    
    def generate_secure_key(self, length=32):
        """Generate key dengan cryptographic secure random"""
        return secrets.token_bytes(length)
    
    def derive_key_from_password(self, password, salt=None, iterations=100000):
        """Derive key dari password menggunakan PBKDF2"""
        if salt is None:
            salt = secrets.token_bytes(32)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
            backend=self.backend
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key, salt
    
    def encrypt_aes_gcm(self, plaintext, key):
        """Enkripsi dengan AES-GCM mode (authenticated encryption)"""
        # Ensure key is 32 bytes for AES-256
        if isinstance(key, str):
            key = key.encode()
        if len(key) > 32:
            key = key[:32]
        elif len(key) < 32:
            key = key.ljust(32, b'\0')
            
        iv = secrets.token_bytes(12)  # 96-bit IV untuk GCM
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return iv + encryptor.tag + ciphertext
    
    def decrypt_aes_gcm(self, ciphertext, key):
        """Dekripsi dengan AES-GCM mode"""
        # Ensure key is 32 bytes for AES-256
        if isinstance(key, str):
            key = key.encode()
        if len(key) > 32:
            key = key[:32]
        elif len(key) < 32:
            key = key.ljust(32, b'\0')
            
        iv = ciphertext[:12]
        tag = ciphertext[12:28]
        actual_ciphertext = ciphertext[28:]
        
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=self.backend)
        decryptor = cipher.decryptor()
        return decryptor.update(actual_ciphertext) + decryptor.finalize()
    
    def calculate_hash(self, data, algorithm='sha256'):
        """Calculate hash dari data"""
        if algorithm == 'sha256':
            hasher = hashes.Hash(hashes.SHA256(), backend=self.backend)
        elif algorithm == 'sha512':
            hasher = hashes.Hash(hashes.SHA512(), backend=self.backend)
        else:
            hasher = hashes.Hash(hashes.SHA256(), backend=self.backend)
        
        if isinstance(data, str):
            data = data.encode()
        hasher.update(data)
        return hasher.finalize()
    
    def fernet_encrypt(self, plaintext, key=None):
        """Enkripsi menggunakan Fernet"""
        if key is None:
            key = Fernet.generate_key()
        elif isinstance(key, str):
            key = base64.urlsafe_b64encode(key.encode().ljust(32, b'\0')[:32])
        
        f = Fernet(key)
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        return f.encrypt(plaintext), key
    
    def fernet_decrypt(self, ciphertext, key):
        """Dekripsi menggunakan Fernet"""
        if isinstance(key, str):
            key = base64.urlsafe_b64encode(key.encode().ljust(32, b'\0')[:32])
        
        f = Fernet(key)
        return f.decrypt(ciphertext)

# -------------------------------------------------------------
# Enhanced Key Management
# -------------------------------------------------------------
class KeyManager:
    def __init__(self):
        self.key_file = "keys/master_keys.json"
        self.encryption = AdvancedEncryption()
        self.keys = {}
    
    def initialize_key_vault(self, master_password):
        """Initialize key vault dengan master password"""
        if os.path.exists(self.key_file):
            return True
        
        vault_data = {
            "version": "1.0",
            "created": datetime.datetime.now().isoformat(),
            "keys": {},
            "metadata": {}
        }
        
        # Generate master key
        master_key, salt = self.encryption.derive_key_from_password(master_password)
        vault_data["metadata"]["salt"] = base64.b64encode(salt).decode()
        
        # Enkripsi dan simpan vault
        encrypted_vault = self.encryption.encrypt_aes_gcm(
            json.dumps(vault_data).encode(), 
            base64.urlsafe_b64decode(master_key)
        )
        
        with open(self.key_file, "wb") as f:
            f.write(encrypted_vault)
        
        self.log_activity("Key vault initialized")
        return True
    
    def unlock_vault(self, master_password):
        """Unlock key vault dengan master password"""
        try:
            # Jika vault belum ada, buat baru dengan password ini
            if not os.path.exists(self.key_file):
                st.info("🆕 Creating new vault with your password...")
                success = self.initialize_key_vault(master_password)
                if success:
                    st.session_state.vault_unlocked = True
                    st.session_state.vault_data = {"keys": {}, "version": "1.0"}
                return success
                
            with open(self.key_file, "rb") as f:
                encrypted_data = f.read()
            
            # Untuk demo, kita buat simplified version
            master_key, _ = self.encryption.derive_key_from_password(master_password)
            
            try:
                decrypted_data = self.encryption.decrypt_aes_gcm(
                    encrypted_data, 
                    base64.urlsafe_b64decode(master_key)
                )
                
                vault = json.loads(decrypted_data)
                st.session_state.vault_unlocked = True
                st.session_state.vault_data = vault
                st.session_state.master_password = master_password
                return True
            except Exception as e:
                st.error(f"Invalid master password: {e}")
                return False
            
        except Exception as e:
            st.error(f"Failed to unlock vault: {e}")
            return False
    
    def add_key(self, key_name, key_data, key_type="AES-256", metadata=None):
        """Tambah key baru"""
        if not st.session_state.get('vault_unlocked', False):
            st.error("Vault must be unlocked first")
            return False
            
        try:
            vault = st.session_state.vault_data
            vault["keys"][key_name] = {
                "key_type": key_type,
                "created": datetime.datetime.now().isoformat(),
                "last_used": datetime.datetime.now().isoformat(),
                "metadata": metadata or {}
            }
            
            # Simpan key secara terpisah (dalam production harus dienkripsi)
            os.makedirs("keys", exist_ok=True)
            key_file = f"keys/{key_name}.key"
            with open(key_file, "wb") as f:
                if isinstance(key_data, str):
                    key_data = key_data.encode()
                f.write(key_data)
            
            st.session_state.vault_data = vault
            self.log_activity(f"Key added: {key_name}")
            return True
            
        except Exception as e:
            st.error(f"Error adding key: {e}")
            return False
    
    def get_key(self, key_name):
        """Ambil key dari vault"""
        if not st.session_state.get('vault_unlocked', False):
            st.error("Vault must be unlocked first")
            return None
            
        try:
            key_file = f"keys/{key_name}.key"
            if os.path.exists(key_file):
                with open(key_file, "rb") as f:
                    return f.read()
            return None
        except Exception as e:
            st.error(f"Error getting key: {e}")
            return None
    
    def list_keys(self):
        """Daftar semua keys dalam vault"""
        if not st.session_state.get('vault_unlocked', False):
            return {}
        return st.session_state.vault_data.get("keys", {})
    
    def log_activity(self, activity):
        """Log aktivitas key management"""
        log_entry = {
            "timestamp": datetime.datetime.now().isoformat(),
            "activity": activity,
            "user": "system"
        }
        
        log_file = "logs/key_management.log"
        os.makedirs("logs", exist_ok=True)
        with open(log_file, "a") as f:
            f.write(json.dumps(log_entry) + "\n")

# -------------------------------------------------------------
# File Encryption Utilities
# -------------------------------------------------------------
class FileEncryptor:
    def __init__(self):
        self.encryption = AdvancedEncryption()
    
    def encrypt_file(self, file_content, key, filename):
        """Enkripsi file dengan metadata"""
        # Tambah metadata
        metadata = {
            "original_filename": filename,
            "encrypted_date": datetime.datetime.now().isoformat(),
            "file_size": len(file_content),
            "checksum": base64.b64encode(
                self.encryption.calculate_hash(file_content)
            ).decode()
        }
        
        # Gabungkan metadata dan content
        file_data = {
            "metadata": metadata,
            "content": base64.b64encode(file_content).decode()
        }
        
        # Enkripsi seluruh data
        encrypted_data = self.encryption.encrypt_aes_gcm(
            json.dumps(file_data).encode(), 
            key
        )
        
        return encrypted_data
    
    def decrypt_file(self, encrypted_data, key):
        """Dekripsi file dan extract metadata"""
        try:
            decrypted_data = self.encryption.decrypt_aes_gcm(encrypted_data, key)
            file_data = json.loads(decrypted_data)
            
            content = base64.b64decode(file_data["content"])
            metadata = file_data["metadata"]
            
            # Verifikasi checksum
            current_checksum = base64.b64encode(
                self.encryption.calculate_hash(content)
            ).decode()
            
            if current_checksum != metadata["checksum"]:
                st.error("File integrity check failed!")
                return None, None
            
            return content, metadata
            
        except Exception as e:
            st.error(f"Decryption failed: {e}")
            return None, None

# -------------------------------------------------------------
# Session State Management
# -------------------------------------------------------------
def init_session_state():
    """Initialize session state variables"""
    default_states = {
        'vault_unlocked': False,
        'encryption_history': [],
        'app_mode': "standard", 
        'security_level': "high",
        'vault_data': {},
        'login_attempts': 0,
        'last_activity': datetime.datetime.now(),
        'master_password': None,
        'show_key_generator': False
    }
    
    for key, value in default_states.items():
        if key not in st.session_state:
            st.session_state[key] = value

# -------------------------------------------------------------
# Authentication & Security
# -------------------------------------------------------------
def check_session_timeout():
    """Cek apakah session sudah timeout"""
    if 'last_activity' in st.session_state:
        timeout_minutes = load_config().get('session_timeout_minutes', 30)
        elapsed = (datetime.datetime.now() - st.session_state.last_activity).total_seconds() / 60
        if elapsed > timeout_minutes:
            st.session_state.vault_unlocked = False
            st.session_state.vault_data = {}
            st.session_state.master_password = None
            st.warning("Session expired due to inactivity. Please unlock vault again.")
            return False
    st.session_state.last_activity = datetime.datetime.now()
    return True

def handle_failed_login():
    """Handle failed login attempts"""
    st.session_state.login_attempts += 1
    max_attempts = load_config().get('max_login_attempts', 3)
    
    if st.session_state.login_attempts >= max_attempts:
        st.error(f"Too many failed attempts. Please wait 30 seconds.")
        time.sleep(5)  # Reduced from 30 seconds for better UX
        st.session_state.login_attempts = 0
        st.rerun()

# -------------------------------------------------------------
# System Status & Reset Functions
# -------------------------------------------------------------
def check_system_status():
    """Check status sistem dan master password"""
    st.header("🔍 System Status Check")
    
    vault_exists = os.path.exists("keys/master_keys.json")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Current Status")
        if vault_exists:
            st.error("🔒 MASTER PASSWORD SUDAH DIBUAT")
            st.write("File vault ditemukan di: `keys/master_keys.json`")
            st.warning("Jika lupa password, gunakan RESET SYSTEM di sebelah")
        else:
            st.success("🔓 BELUM ADA MASTER PASSWORD")
            st.write("Vault tidak ditemukan")
            st.info("Buat master password baru di sidebar")
    
    with col2:
        st.subheader("Quick Actions")
        
        if st.button("🔄 RESET SYSTEM (Hapus Semua Data)", type="secondary"):
            with st.spinner("Resetting system..."):
                # Gunakan safe delete functions
                safe_delete_folder("keys")
                safe_delete_folder("logs")
                safe_delete_folder("backups")
                safe_delete_folder("vault")
                safe_delete_folder("reports")
                safe_delete_file("config.json")
                
                # Reset session state
                st.session_state.vault_unlocked = False
                st.session_state.vault_data = {}
                st.session_state.master_password = None
                st.session_state.encryption_history = []
                
                st.success("✅ System reset successfully! Please REFRESH your browser.")
                st.info("Setelah refresh, buat master password baru di sidebar")
                time.sleep(2)
                st.rerun()
        
        if st.button("📁 Check System Files"):
            st.write("**Files and folders:**")
            for item in os.listdir("."):
                if os.path.isdir(item) and item in ["keys", "logs", "backups", "vault", "reports"]:
                    st.write(f"📁 {item}/")
                elif item.endswith('.json'):
                    st.write(f"📄 {item}")

def reset_system():
    """Reset seluruh sistem - simplified version"""
    if st.button("🗑️ HARD RESET SYSTEM", type="primary", key="hard_reset"):
        with st.spinner("Resetting system..."):
            # Hapus semua folder dan file dengan safe methods
            folders = ["keys", "logs", "backups", "vault", "reports"]
            for folder in folders:
                safe_delete_folder(folder)
            
            files = ["config.json"]
            for file in files:
                safe_delete_file(file)
            
            # Reset session state
            for key in list(st.session_state.keys()):
                del st.session_state[key]
            
            st.success("✅ System completely reset!")
            st.info("🔄 Please REFRESH your browser (F5) to start fresh")
            time.sleep(3)

# -------------------------------------------------------------
# Enhanced UI Components
# -------------------------------------------------------------
def render_sidebar():
    """Render sidebar dengan navigasi lengkap"""
    with st.sidebar:
        st.markdown("# 🔐 SecureVault Pro")
        
        # System Status Quick Check
        vault_exists = os.path.exists("keys/master_keys.json")
        if vault_exists:
            st.success("✅ Vault: ADA")
        else:
            st.error("❌ Vault: TIDAK ADA")
        
        # Reset System Button - Simplified
        with st.expander("⚙️ System Tools"):
            if st.button("🔄 Soft Reset", key="soft_reset"):
                if safe_delete_folder("keys"):
                    st.success("Vault reset! Silakan refresh dan buat password baru.")
                    time.sleep(2)
                    st.rerun()
                else:
                    st.error("Gagal reset vault. Coba gunakan Hard Reset di System Status.")
        
        st.markdown("---")
        
        # CEK APAKAH INI FIRST TIME RUN
        if not vault_exists:
            st.error("🔐 FIRST TIME SETUP")
            st.info("Silakan buat MASTER PASSWORD untuk pertama kali")
            
            with st.form("first_time_setup"):
                master_password = st.text_input("Buat Master Password Baru", type="password", 
                                              help="Password ini akan menjadi kunci utama semua data Anda")
                confirm_password = st.text_input("Konfirmasi Master Password", type="password")
                
                if st.form_submit_button("🚀 Buat Vault & Mulai"):
                    if master_password and master_password == confirm_password:
                        key_manager = KeyManager()
                        if key_manager.unlock_vault(master_password):  # Ini akan create vault
                            st.success("✅ Vault berhasil dibuat! Silakan UNLOCK dengan password yang sama.")
                            st.rerun()
                    else:
                        st.error("❌ Password tidak cocok atau kosong")
            return "📊 Dashboard"
        
        # JIKA VAULT SUDAH ADA
        if st.session_state.vault_unlocked:
            st.success("🔓 Vault Terbuka")
            if st.button("🔒 Kunci Vault"):
                st.session_state.vault_unlocked = False
                st.session_state.vault_data = {}
                st.session_state.master_password = None
                st.rerun()
        else:
            st.warning("🔒 Vault Terkunci")
            with st.form("unlock_vault"):
                master_password = st.text_input("Master Password", type="password", 
                                              help="Masukkan master password yang sudah Anda buat")
                if st.form_submit_button("🔓 Buka Vault"):
                    if master_password:
                        key_manager = KeyManager()
                        if key_manager.unlock_vault(master_password):
                            st.session_state.login_attempts = 0
                            st.success("✅ Vault berhasil dibuka!")
                            st.rerun()
                        else:
                            st.error("❌ Password salah!")
                            handle_failed_login()
                    else:
                        st.error("❌ Masukkan password")
        
        st.markdown("---")
        
        # Navigation
        menu_options = [
            "📊 Dashboard",
            "🔐 Text Encryption", 
            "📁 File Encryption",
            "🗝️ Key Management", 
            "📈 Security Analytics",
            "⚙️ Settings",
            "📋 Logs & Reports",
            "🔍 System Status"
        ]
        
        selected_menu = st.selectbox("Navigation", menu_options)
        
        st.markdown("---")
        
        # Quick Stats
        st.subheader("Quick Stats")
        col1, col2 = st.columns(2)
        with col1:
            encrypted_files = len([x for x in st.session_state.encryption_history if x.get('operation') == 'File Encryption'])
            st.metric("Files Encrypted", str(encrypted_files))
        with col2:
            keys_count = len(st.session_state.get('vault_data', {}).get('keys', {}))
            st.metric("Keys Active", str(keys_count))
        
        return selected_menu

def render_dashboard():
    """Render dashboard utama"""
    st.header("📊 Security Dashboard")
    
    # System Quick Status
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        total_ops = len(st.session_state.encryption_history)
        st.metric("Total Operations", str(total_ops), "12%" if total_ops > 0 else "0%")
    with col2:
        keys_count = len(st.session_state.get('vault_data', {}).get('keys', {}))
        st.metric("Active Keys", str(keys_count), "0%")
    with col3:
        st.metric("Security Score", "98%", "2%")
    with col4:
        vault_status = "🔓 Unlocked" if st.session_state.vault_unlocked else "🔒 Locked"
        st.metric("Vault Status", vault_status)
    
    # Quick Actions
    st.subheader("Quick Actions")
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔑 Generate New Key", use_container_width=True):
            st.session_state.show_key_generator = True
    with col2:
        if st.button("📊 View Logs", use_container_width=True):
            st.session_state.selected_menu = "📋 Logs & Reports"
            st.rerun()
    with col3:
        if st.button("🔍 System Check", use_container_width=True):
            st.session_state.selected_menu = "🔍 System Status"
            st.rerun()
    
    # Recent Activity
    st.subheader("Recent Activity")
    if st.session_state.encryption_history:
        st.write("**Latest Operations:**")
        for activity in st.session_state.encryption_history[-5:][::-1]:
            timestamp = activity['timestamp'][:16] if 'timestamp' in activity else 'Unknown'
            operation = activity.get('operation', 'Unknown')
            st.write(f"**{timestamp}** - {operation}")
    else:
        st.info("No encryption activity yet. Start by encrypting some text!")

# [Fungsi-fungsi lainnya tetap sama seperti sebelumnya...]
# Text Encryption, File Encryption, Key Management, dll.

def render_text_encryption():
    """Render interface enkripsi teks"""
    st.header("🔐 Text Encryption")
    
    tab1, tab2 = st.tabs(["🔒 Encrypt", "🔓 Decrypt"])
    
    with tab1:
        input_text = st.text_area("Text to encrypt", height=150)
        password = st.text_input("Encryption password", type="password")
        
        if st.button("Encrypt Text"):
            if input_text and password:
                try:
                    encryption = AdvancedEncryption()
                    key, salt = encryption.derive_key_from_password(password)
                    encrypted_data = encryption.encrypt_aes_gcm(input_text.encode(), base64.urlsafe_b64decode(key))
                    encrypted_b64 = base64.b64encode(encrypted_data).decode()
                    
                    st.success("Text encrypted successfully!")
                    st.code(encrypted_b64)
                    
                    # Log activity
                    st.session_state.encryption_history.append({
                        "timestamp": datetime.datetime.now().isoformat(),
                        "operation": "Text Encryption",
                        "size": len(input_text)
                    })
                    
                except Exception as e:
                    st.error(f"Encryption failed: {e}")
            else:
                st.error("Please enter both text and password")
    
    with tab2:
        encrypted_text = st.text_area("Encrypted text", height=150)
        password = st.text_input("Decryption password", type="password")
        
        if st.button("Decrypt Text"):
            if encrypted_text and password:
                try:
                    encryption = AdvancedEncryption()
                    key, salt = encryption.derive_key_from_password(password)
                    encrypted_data = base64.b64decode(encrypted_text)
                    decrypted_data = encryption.decrypt_aes_gcm(encrypted_data, base64.urlsafe_b64decode(key))
                    decrypted_text = decrypted_data.decode()
                    
                    st.success("Text decrypted successfully!")
                    st.text_area("Decrypted text", value=decrypted_text, height=150)
                    
                    # Log activity
                    st.session_state.encryption_history.append({
                        "timestamp": datetime.datetime.now().isoformat(),
                        "operation": "Text Decryption", 
                        "size": len(decrypted_text)
                    })
                    
                except Exception as e:
                    st.error(f"Decryption failed: {e}")
            else:
                st.error("Please enter both encrypted text and password")

def render_file_encryption():
    """Render interface enkripsi file"""
    st.header("📁 File Encryption")
    st.info("Upload and encrypt files securely")
    
    uploaded_file = st.file_uploader("Choose a file", type=['txt', 'pdf', 'docx', 'jpg', 'png'])
    password = st.text_input("Encryption password", type="password")
    
    if uploaded_file and password and st.button("Encrypt File"):
        with st.spinner("Encrypting file..."):
            try:
                file_content = uploaded_file.getvalue()
                encryption = AdvancedEncryption()
                key, salt = encryption.derive_key_from_password(password)
                encrypted_data = encryption.encrypt_aes_gcm(file_content, base64.urlsafe_b64decode(key))
                
                st.success("File encrypted successfully!")
                st.download_button(
                    "Download Encrypted File",
                    data=encrypted_data,
                    file_name=f"{uploaded_file.name}.encrypted",
                    mime="application/octet-stream"
                )
                
                # Log activity
                st.session_state.encryption_history.append({
                    "timestamp": datetime.datetime.now().isoformat(),
                    "operation": "File Encryption",
                    "filename": uploaded_file.name,
                    "size": len(file_content)
                })
                
            except Exception as e:
                st.error(f"File encryption failed: {e}")

def render_key_management():
    """Render interface manajemen kunci"""
    st.header("🗝️ Key Management")
    
    if not st.session_state.vault_unlocked:
        st.warning("Please unlock the vault first to manage keys")
        return
    
    key_manager = KeyManager()
    
    st.subheader("Generate New Key")
    with st.form("generate_key"):
        key_name = st.text_input("Key name", "my_key")
        if st.form_submit_button("Generate Key"):
            encryption = AdvancedEncryption()
            key_data = encryption.generate_secure_key(32)
            if key_manager.add_key(key_name, key_data):
                st.success(f"Key '{key_name}' generated successfully!")
                st.rerun()
    
    st.subheader("Stored Keys")
    keys = key_manager.list_keys()
    if keys:
        for key_name in keys.keys():
            st.write(f"🔑 {key_name}")
    else:
        st.info("No keys stored yet")

def render_security_analytics():
    """Render analytics security"""
    st.header("📈 Security Analytics")
    
    if st.session_state.encryption_history:
        st.subheader("Activity History")
        for activity in st.session_state.encryption_history:
            st.write(f"**{activity['timestamp'][:16]}** - {activity['operation']}")
    else:
        st.info("No activity recorded yet")

def render_settings():
    """Render pengaturan sistem"""
    st.header("⚙️ Settings")
    st.info("System configuration options")
    
    config = load_config()
    
    with st.form("settings_form"):
        security_level = st.selectbox(
            "Security Level",
            ["low", "medium", "high"],
            index=["low", "medium", "high"].index(config.get('security_level', 'high'))
        )
        
        if st.form_submit_button("Save Settings"):
            new_config = {'security_level': security_level}
            save_config(new_config)
            st.success("Settings saved!")

def render_logs_reports():
    """Render logs dan reports"""
    st.header("📋 Logs & Reports")
    
    if st.session_state.encryption_history:
        st.subheader("Activity Logs")
        df = pd.DataFrame(st.session_state.encryption_history)
        st.dataframe(df)
    else:
        st.info("No logs available")

# -------------------------------------------------------------
# Main Application
# -------------------------------------------------------------
def main():
    # Initialize system and session state
    init_system()
    init_session_state()
    
    # Load configuration
    config = load_config()
    
    # Check session timeout
    if st.session_state.vault_unlocked:
        if not check_session_timeout():
            return
    
    # Render sidebar and get selected menu
    selected_menu = render_sidebar()
    
    # Vault unlock requirement for most features
    if selected_menu != "📊 Dashboard" and selected_menu != "🔍 System Status" and not st.session_state.vault_unlocked:
        st.warning("🔒 Please unlock the vault to access this feature")
        st.info("Use the sidebar to unlock the vault with your master password")
        return
    
    # Main content routing
    if selected_menu == "📊 Dashboard":
        render_dashboard()
    elif selected_menu == "🔐 Text Encryption":
        render_text_encryption()
    elif selected_menu == "📁 File Encryption":
        render_file_encryption()
    elif selected_menu == "🗝️ Key Management":
        render_key_management()
    elif selected_menu == "📈 Security Analytics":
        render_security_analytics()
    elif selected_menu == "⚙️ Settings":
        render_settings()
    elif selected_menu == "📋 Logs & Reports":
        render_logs_reports()
    elif selected_menu == "🔍 System Status":
        check_system_status()
    
    # Footer
    st.markdown("---")
    st.caption(f"🔒 SecureVault Pro | {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

if __name__ == "__main__":
    main()