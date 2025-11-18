import streamlit as st
import os
import secrets
import datetime
import hashlib
import base64
import json
import pandas as pd
import time
import shutil
import warnings
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Suppress warnings yang tidak penting
warnings.filterwarnings("ignore", category=UserWarning)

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
    """Hapus folder dengan aman"""
    if not os.path.exists(folder_path):
        return True
        
    try:
        # Coba hapus dengan shutil.rmtree
        shutil.rmtree(folder_path)
        return True
    except Exception as e:
        st.warning(f"Could not delete folder {folder_path}: {e}")
        return False

def safe_delete_file(file_path):
    """Hapus file dengan aman"""
    if os.path.exists(file_path):
        try:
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
# Enhanced Security Functions - FIXED VERSION
# -------------------------------------------------------------
class AdvancedEncryption:
    def __init__(self):
        self.backend = default_backend()
    
    def generate_secure_key(self, length=32):
        """Generate key dengan cryptographic secure random"""
        return secrets.token_bytes(length)
    
    def derive_key_from_password(self, password, salt=None, iterations=100000):
        """Derive key dari password menggunakan PBKDF2 - IMPROVED"""
        if salt is None:
            salt = secrets.token_bytes(16)
        
        # Pastikan password adalah string
        if isinstance(password, bytes):
            password = password.decode('utf-8')
        elif not isinstance(password, str):
            password = str(password)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
            backend=self.backend
        )
        key = kdf.derive(password.encode('utf-8'))
        return key, salt
    
    def encrypt_aes_gcm(self, plaintext, password):
        """Enkripsi dengan AES-GCM mode - FIXED"""
        try:
            # Generate salt dan derive key
            salt = secrets.token_bytes(16)
            key, _ = self.derive_key_from_password(password, salt)
            
            # Generate IV
            iv = secrets.token_bytes(12)  # 96-bit IV untuk GCM
            
            # Buat cipher
            cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=self.backend)
            encryptor = cipher.encryptor()
            
            # Encode plaintext jika perlu
            if isinstance(plaintext, str):
                plaintext = plaintext.encode('utf-8')
                
            # Encrypt
            ciphertext = encryptor.update(plaintext) + encryptor.finalize()
            
            # Kembalikan salt + iv + tag + ciphertext
            return salt + iv + encryptor.tag + ciphertext
            
        except Exception as e:
            st.error(f"Encryption error: {e}")
            return None
    
    def decrypt_aes_gcm(self, ciphertext, password):
        """Dekripsi dengan AES-GCM mode - FIXED"""
        try:
            # Pastikan ciphertext cukup panjang
            if len(ciphertext) < 16 + 12 + 16:  # salt + iv + tag
                raise ValueError("Ciphertext too short")
            
            # Ekstrak komponen
            salt = ciphertext[:16]
            iv = ciphertext[16:28]
            tag = ciphertext[28:44]
            actual_ciphertext = ciphertext[44:]
            
            # Derive key dari password dan salt
            key, _ = self.derive_key_from_password(password, salt)
            
            # Buat cipher untuk dekripsi
            cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=self.backend)
            decryptor = cipher.decryptor()
            
            # Decrypt
            plaintext = decryptor.update(actual_ciphertext) + decryptor.finalize()
            return plaintext
            
        except Exception as e:
            st.error(f"Decryption error: {e}")
            return None
    
    def encrypt_with_password(self, plaintext, password):
        """Metode enkripsi sederhana dengan password - NEW"""
        try:
            encrypted_data = self.encrypt_aes_gcm(plaintext, password)
            if encrypted_data:
                return base64.b64encode(encrypted_data).decode('utf-8')
            return None
        except Exception as e:
            st.error(f"Encryption with password error: {e}")
            return None
    
    def decrypt_with_password(self, encrypted_b64, password):
        """Metode dekripsi sederhana dengan password - NEW"""
        try:
            encrypted_data = base64.b64decode(encrypted_b64)
            decrypted_data = self.decrypt_aes_gcm(encrypted_data, password)
            if decrypted_data:
                return decrypted_data.decode('utf-8')
            return None
        except Exception as e:
            st.error(f"Decryption with password error: {e}")
            return None

# -------------------------------------------------------------
# Enhanced Key Management - FIXED VERSION
# -------------------------------------------------------------
class KeyManager:
    def __init__(self):
        self.key_file = "keys/master_keys.json"
        self.encryption = AdvancedEncryption()
    
    def initialize_key_vault(self, master_password):
        """Initialize key vault dengan master password"""
        try:
            if os.path.exists(self.key_file):
                st.info("Vault already exists. Use unlock instead.")
                return True
            
            vault_data = {
                "version": "1.0",
                "created": datetime.datetime.now().isoformat(),
                "keys": {},
                "metadata": {}
            }
            
            # Generate salt dan derive key
            salt = secrets.token_bytes(16)
            master_key = self.encryption.derive_key_from_password(master_password, salt)[0]
            
            # Simpan salt dalam metadata (akan dienkripsi bersama vault)
            vault_data["metadata"]["salt"] = base64.b64encode(salt).decode()
            
            # Enkripsi vault data
            vault_json = json.dumps(vault_data, ensure_ascii=False).encode('utf-8')
            encrypted_vault = self.encryption.encrypt_aes_gcm(vault_json, master_password)
            
            if encrypted_vault:
                os.makedirs("keys", exist_ok=True)
                
                # Simpan data encrypted
                vault_structure = {
                    "encrypted_data": base64.b64encode(encrypted_vault).decode(),
                    "version": "1.0",
                    "created": datetime.datetime.now().isoformat()
                }
                
                with open(self.key_file, "w", encoding='utf-8') as f:
                    json.dump(vault_structure, f, indent=4, ensure_ascii=False)
                
                self.log_activity("Key vault initialized")
                st.success("✅ Vault created successfully!")
                return True
            return False
            
        except Exception as e:
            st.error(f"Error initializing vault: {e}")
            return False
    
    def unlock_vault(self, master_password):
        """Unlock key vault dengan master password - FIXED"""
        try:
            # Jika vault belum ada, buat baru
            if not os.path.exists(self.key_file):
                st.info("No vault found. Creating new vault...")
                return self.initialize_key_vault(master_password)
            
            # Baca file vault
            with open(self.key_file, "r", encoding='utf-8') as f:
                vault_structure = json.load(f)
            
            # Decode encrypted data
            encrypted_data = base64.b64decode(vault_structure["encrypted_data"])
            
            # Decrypt vault menggunakan password langsung
            decrypted_data = self.encryption.decrypt_aes_gcm(encrypted_data, master_password)
            
            if decrypted_data:
                vault = json.loads(decrypted_data.decode('utf-8'))
                st.session_state.vault_unlocked = True
                st.session_state.vault_data = vault
                st.session_state.master_password = master_password
                st.session_state.last_activity = datetime.datetime.now()
                return True
            else:
                st.error("❌ Failed to decrypt vault - wrong password or corrupted vault")
                return False
            
        except Exception as e:
            st.error(f"❌ Failed to unlock vault: {str(e)}")
            return False

    def save_vault(self):
        """Simpan vault dengan password saat ini"""
        try:
            if not st.session_state.get('vault_unlocked', False):
                st.error("Vault not unlocked")
                return False
            
            master_password = st.session_state.get('master_password')
            if not master_password:
                st.error("No master password available")
                return False
            
            # Update timestamp
            st.session_state.vault_data["last_modified"] = datetime.datetime.now().isoformat()
            
            # Enkripsi vault data
            vault_json = json.dumps(st.session_state.vault_data, ensure_ascii=False).encode('utf-8')
            encrypted_vault = self.encryption.encrypt_aes_gcm(vault_json, master_password)
            
            if encrypted_vault:
                vault_structure = {
                    "encrypted_data": base64.b64encode(encrypted_vault).decode(),
                    "version": "1.0",
                    "last_modified": datetime.datetime.now().isoformat()
                }
                
                with open(self.key_file, "w", encoding='utf-8') as f:
                    json.dump(vault_structure, f, indent=4, ensure_ascii=False)
                
                self.log_activity("Vault saved")
                return True
            return False
            
        except Exception as e:
            st.error(f"Error saving vault: {e}")
            return False
    
    def add_key(self, key_name, key_data, key_type="AES-256", metadata=None):
        """Tambah key baru"""
        if not st.session_state.get('vault_unlocked', False):
            st.error("Vault must be unlocked first")
            return False
            
        try:
            # Validasi key name
            if not key_name or not key_name.strip():
                st.error("Key name cannot be empty")
                return False
                
            key_name = key_name.strip()
            
            vault = st.session_state.vault_data
            if key_name in vault.get("keys", {}):
                st.error(f"Key '{key_name}' already exists")
                return False
                
            vault.setdefault("keys", {})[key_name] = {
                "key_type": key_type,
                "created": datetime.datetime.now().isoformat(),
                "last_used": datetime.datetime.now().isoformat(),
                "metadata": metadata or {}
            }
            
            # Simpan key
            os.makedirs("keys", exist_ok=True)
            key_file = f"keys/{key_name}.key"
            with open(key_file, "wb") as f:
                if isinstance(key_data, str):
                    key_data = key_data.encode()
                f.write(key_data)
            
            st.session_state.vault_data = vault
            self.log_activity(f"Key added: {key_name}")
            
            # Save vault setelah modifikasi
            if self.save_vault():
                st.success(f"✅ Key '{key_name}' added successfully!")
                return True
            else:
                st.error("Failed to save vault after adding key")
                return False
            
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
                    key_data = f.read()
                
                # Update last used timestamp
                if key_name in st.session_state.vault_data.get("keys", {}):
                    st.session_state.vault_data["keys"][key_name]["last_used"] = datetime.datetime.now().isoformat()
                    self.save_vault()
                
                return key_data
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
        try:
            log_entry = {
                "timestamp": datetime.datetime.now().isoformat(),
                "activity": activity,
                "user": "system"
            }
            
            log_file = "logs/key_management.log"
            os.makedirs("logs", exist_ok=True)
            with open(log_file, "a", encoding='utf-8') as f:
                f.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
        except Exception as e:
            print(f"Logging error: {e}")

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
        'show_key_generator': False,
        'selected_menu': "📊 Dashboard",
        'selected_key': None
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
    
    # Update last activity
    st.session_state.last_activity = datetime.datetime.now()
    return True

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
            st.success("🔒 MASTER PASSWORD SUDAH DIBUAT")
            st.write("File vault ditemukan di: `keys/master_keys.json`")
            st.info("Gunakan password yang sudah dibuat untuk membuka vault")
            
            # Debug info
            with st.expander("🔧 Debug Vault Info"):
                try:
                    with open("keys/master_keys.json", "r", encoding='utf-8') as f:
                        vault_info = json.load(f)
                    st.write(f"Vault version: {vault_info.get('version', 'unknown')}")
                    st.write(f"Encrypted data length: {len(vault_info.get('encrypted_data', ''))}")
                    st.write(f"Created: {vault_info.get('created', 'unknown')}")
                    st.write(f"Last modified: {vault_info.get('last_modified', 'unknown')}")
                except Exception as e:
                    st.error(f"Cannot read vault info: {e}")
        else:
            st.error("🔓 BELUM ADA MASTER PASSWORD")
            st.write("Vault tidak ditemukan")
            st.info("Buat master password baru di sidebar")
    
    with col2:
        st.subheader("Quick Actions")
        
        if st.button("🔄 RESET SYSTEM (Hapus Semua Data)", type="secondary", use_container_width=True, key="reset_system_btn"):
            with st.spinner("Resetting system..."):
                # Gunakan safe delete functions
                safe_delete_folder("keys")
                safe_delete_folder("logs")
                safe_delete_folder("backups")
                safe_delete_folder("vault")
                safe_delete_folder("reports")
                safe_delete_file("config.json")
                
                # Reset session state
                for key in list(st.session_state.keys()):
                    del st.session_state[key]
                
                init_session_state()
                
                st.success("✅ System reset successfully! Please refresh the page.")
                time.sleep(2)
                st.rerun()
        
        if st.button("📁 Check System Files", use_container_width=True, key="check_files_btn"):
            st.write("**System Files and Folders:**")
            system_items = ["keys", "logs", "backups", "vault", "reports", "config.json"]
            found_items = []
            
            for item in system_items:
                if os.path.exists(item):
                    if os.path.isdir(item):
                        item_count = len([f for f in os.listdir(item) if not f.startswith('.')])
                        st.write(f"📁 {item}/ ({item_count} items)")
                        found_items.append(item)
                    else:
                        file_size = os.path.getsize(item)
                        st.write(f"📄 {item} ({file_size} bytes)")
                        found_items.append(item)
            
            if not found_items:
                st.write("No system files found")
            else:
                st.write(f"**Total: {len(found_items)} system items found**")

# -------------------------------------------------------------
# Enhanced UI Components
# -------------------------------------------------------------
def render_sidebar():
    """Render sidebar dengan navigasi lengkap"""
    with st.sidebar:
        st.markdown("# 🔐 SecureVault Pro")
        
        # Debug info (bisa dihide dalam production)
        with st.expander("🔧 Debug Info", expanded=False):
            vault_exists = os.path.exists("keys/master_keys.json")
            st.write(f"Vault exists: {vault_exists}")
            st.write(f"Vault unlocked: {st.session_state.vault_unlocked}")
            st.write(f"Login attempts: {st.session_state.login_attempts}")
            
            if vault_exists:
                try:
                    with open("keys/master_keys.json", "r", encoding='utf-8') as f:
                        vault_info = json.load(f)
                    st.write(f"Vault version: {vault_info.get('version', 'unknown')}")
                except:
                    st.write("Cannot read vault info")
        
        # System Status Quick Check
        vault_exists = os.path.exists("keys/master_keys.json")
        
        # Reset System Button - Simplified
        with st.expander("⚙️ System Tools"):
            if st.button("🔄 Reset Vault Only", use_container_width=True, key="reset_vault_btn"):
                if safe_delete_folder("keys"):
                    st.success("Vault reset! Silakan refresh dan buat password baru.")
                    time.sleep(2)
                    st.rerun()
                else:
                    st.error("Gagal reset vault.")
        
        st.markdown("---")
        
        # CEK APAKAH INI FIRST TIME RUN
        if not vault_exists:
            st.error("🔐 FIRST TIME SETUP")
            st.info("Silakan buat MASTER PASSWORD untuk pertama kali")
            
            with st.form("first_time_setup"):
                master_password = st.text_input("Buat Master Password Baru", type="password", 
                                              help="Password ini akan menjadi kunci utama semua data Anda",
                                              key="first_master_password")
                confirm_password = st.text_input("Konfirmasi Master Password", type="password",
                                               key="first_confirm_password")
                
                submitted = st.form_submit_button("🚀 Buat Vault & Mulai", use_container_width=True)
                if submitted:
                    if master_password and master_password == confirm_password:
                        if len(master_password) < 6:
                            st.error("❌ Password harus minimal 6 karakter")
                        else:
                            key_manager = KeyManager()
                            if key_manager.initialize_key_vault(master_password):
                                st.success("✅ Vault berhasil dibuat! Silakan buka vault dengan password yang sama.")
                                time.sleep(2)
                                st.rerun()
                            else:
                                st.error("❌ Gagal membuat vault")
                    else:
                        st.error("❌ Password tidak cocok atau kosong")
            return "📊 Dashboard"
        
        # JIKA VAULT SUDAH ADA
        if st.session_state.vault_unlocked:
            st.success("🔓 Vault Terbuka")
            if st.button("🔒 Kunci Vault", use_container_width=True, key="lock_vault_btn"):
                st.session_state.vault_unlocked = False
                st.session_state.vault_data = {}
                st.session_state.master_password = None
                st.session_state.selected_key = None
                st.success("Vault terkunci!")
                time.sleep(1)
                st.rerun()
        else:
            st.warning("🔒 Vault Terkunci")
            with st.form("unlock_vault"):
                master_password = st.text_input("Master Password", type="password", 
                                              help="Masukkan master password yang sudah Anda buat",
                                              key="unlock_master_password")
                
                submitted = st.form_submit_button("🔓 Buka Vault", use_container_width=True)
                if submitted:
                    if master_password:
                        key_manager = KeyManager()
                        if key_manager.unlock_vault(master_password):
                            st.session_state.login_attempts = 0
                            st.success("✅ Vault berhasil dibuka!")
                            time.sleep(1)
                            st.rerun()
                        else:
                            st.session_state.login_attempts += 1
                            if st.session_state.login_attempts >= 3:
                                st.error("❌ Terlalu banyak percobaan gagal. Coba reset vault atau gunakan password yang benar.")
                            else:
                                st.error(f"❌ Password salah! Percobaan {st.session_state.login_attempts}/3")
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
        
        selected_menu = st.selectbox("Navigation", menu_options, 
                                   index=menu_options.index(st.session_state.selected_menu),
                                   key="nav_selectbox")
        st.session_state.selected_menu = selected_menu
        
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
        st.metric("Total Operations", str(total_ops))
    with col2:
        keys_count = len(st.session_state.get('vault_data', {}).get('keys', {}))
        st.metric("Active Keys", str(keys_count))
    with col3:
        security_score = "98%" if st.session_state.vault_unlocked else "65%"
        st.metric("Security Score", security_score)
    with col4:
        vault_status = "🔓 Unlocked" if st.session_state.vault_unlocked else "🔒 Locked"
        st.metric("Vault Status", vault_status)
    
    # Quick Actions
    st.subheader("Quick Actions")
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔐 Encrypt Text", use_container_width=True, key="encrypt_text_btn"):
            st.session_state.selected_menu = "🔐 Text Encryption"
            st.rerun()
    with col2:
        if st.button("📁 Encrypt Files", use_container_width=True, key="encrypt_files_btn"):
            st.session_state.selected_menu = "📁 File Encryption"
            st.rerun()
    with col3:
        if st.button("🗝️ Manage Keys", use_container_width=True, key="manage_keys_btn"):
            st.session_state.selected_menu = "🗝️ Key Management"
            st.rerun()
    
    # Recent Activity
    st.subheader("Recent Activity")
    if st.session_state.encryption_history:
        # Display last 5 activities in reverse order (newest first)
        recent_activities = st.session_state.encryption_history[-5:][::-1]
        
        for i, activity in enumerate(recent_activities):
            timestamp = activity.get('timestamp', '')
            if timestamp:
                # Format timestamp to be more readable
                try:
                    dt = datetime.datetime.fromisoformat(timestamp)
                    formatted_time = dt.strftime("%Y-%m-%d %H:%M:%S")
                except:
                    formatted_time = timestamp[:16]
            else:
                formatted_time = 'Unknown'
                
            operation = activity.get('operation', 'Unknown')
            filename = activity.get('filename', '')
            size = activity.get('size', 0)
            
            col1, col2 = st.columns([2, 1])
            with col1:
                st.write(f"**{operation}**")
                if filename:
                    st.write(f"File: {filename}")
            with col2:
                st.write(formatted_time)
                if size > 0:
                    st.write(f"Size: {size} bytes")
            
            if i < len(recent_activities) - 1:
                st.divider()
    else:
        st.info("No encryption activity yet. Start by encrypting some text or files!")

def render_text_encryption():
    """Render interface enkripsi teks - FIXED"""
    st.header("🔐 Text Encryption")
    
    tab1, tab2 = st.tabs(["🔒 Encrypt Text", "🔓 Decrypt Text"])
    
    with tab1:
        st.subheader("Encrypt Text")
        
        input_text = st.text_area("Text to encrypt", height=150, 
                                placeholder="Enter text to encrypt...",
                                help="Masukkan teks yang ingin dienkripsi",
                                key="encrypt_text_area")
        password = st.text_input("Encryption password", type="password", 
                               placeholder="Enter password for encryption",
                               help="Password ini akan digunakan untuk enkripsi dan dekripsi",
                               key="encrypt_password_input")
        
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Encrypt Text", type="primary", use_container_width=True, key="encrypt_text_submit_btn"):
                if input_text and password:
                    with st.spinner("Encrypting..."):
                        try:
                            encryption = AdvancedEncryption()
                            
                            # Use simplified encryption method
                            encrypted_b64 = encryption.encrypt_with_password(input_text, password)
                            
                            if encrypted_b64:
                                st.success("✅ Text encrypted successfully!")
                                st.text_area("Encrypted Text", value=encrypted_b64, height=100,
                                           help="Salin teks terenkripsi ini untuk disimpan",
                                           key="encrypted_result_area")
                                
                                # Download button
                                st.download_button(
                                    "📥 Download Encrypted Text",
                                    data=encrypted_b64,
                                    file_name="encrypted_text.txt",
                                    mime="text/plain",
                                    use_container_width=True,
                                    key="download_encrypted_btn"
                                )
                                
                                # Log activity
                                st.session_state.encryption_history.append({
                                    "timestamp": datetime.datetime.now().isoformat(),
                                    "operation": "Text Encryption",
                                    "size": len(input_text)
                                })
                            else:
                                st.error("Encryption failed")
                                
                        except Exception as e:
                            st.error(f"Encryption error: {e}")
                else:
                    st.error("Please enter both text and password")
        
        with col2:
            if st.button("Clear Fields", use_container_width=True, key="encrypt_clear_btn"):
                st.rerun()
    
    with tab2:
        st.subheader("Decrypt Text")
        
        encrypted_text = st.text_area("Encrypted text", height=150, 
                                    placeholder="Paste encrypted text here...",
                                    help="Tempel teks terenkripsi yang ingin didekripsi",
                                    key="decrypt_text_area")
        password = st.text_input("Decryption password", type="password", 
                               placeholder="Enter password for decryption",
                               help="Masukkan password yang sama dengan saat enkripsi",
                               key="decrypt_password_input")
        
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Decrypt Text", type="primary", use_container_width=True, key="decrypt_text_submit_btn"):
                if encrypted_text and password:
                    with st.spinner("Decrypting..."):
                        try:
                            encryption = AdvancedEncryption()
                            
                            # Use simplified decryption method
                            decrypted_text = encryption.decrypt_with_password(encrypted_text, password)
                            
                            if decrypted_text:
                                st.success("✅ Text decrypted successfully!")
                                st.text_area("Decrypted Text", value=decrypted_text, height=150,
                                           help="Teks asli yang berhasil didekripsi",
                                           key="decrypted_result_area")
                                
                                # Log activity
                                st.session_state.encryption_history.append({
                                    "timestamp": datetime.datetime.now().isoformat(),
                                    "operation": "Text Decryption", 
                                    "size": len(decrypted_text)
                                })
                            else:
                                st.error("❌ Decryption failed - wrong password or corrupted data")
                                
                        except Exception as e:
                            st.error(f"Decryption error: {e}")
                else:
                    st.error("Please enter both encrypted text and password")
        
        with col2:
            if st.button("Clear Fields", use_container_width=True, key="decrypt_clear_btn"):
                st.rerun()

def render_file_encryption():
    """Render interface enkripsi file - FIXED"""
    st.header("📁 File Encryption")
    
    tab1, tab2 = st.tabs(["🔒 Encrypt File", "🔓 Decrypt File"])
    
    with tab1:
        st.subheader("Encrypt File")
        
        uploaded_file = st.file_uploader("Choose a file to encrypt", 
                                       type=['txt', 'pdf', 'docx', 'jpg', 'png', 'zip', 'xlsx'],
                                       help="Pilih file yang ingin dienkripsi",
                                       key="encrypt_file_uploader")
        password = st.text_input("Encryption password", type="password",
                               help="Password untuk enkripsi file",
                               key="encrypt_file_password")
        
        if uploaded_file and password:
            file_size = len(uploaded_file.getvalue())
            st.info(f"File: {uploaded_file.name} ({file_size} bytes)")
            
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt File", type="primary", use_container_width=True, key="encrypt_file_submit_btn"):
                    with st.spinner("Encrypting file..."):
                        try:
                            file_content = uploaded_file.getvalue()
                            encryption = AdvancedEncryption()
                            
                            # Encrypt file content
                            encrypted_data = encryption.encrypt_aes_gcm(file_content, password)
                            
                            if encrypted_data:
                                st.success("✅ File encrypted successfully!")
                                
                                # Provide download
                                st.download_button(
                                    "📥 Download Encrypted File",
                                    data=encrypted_data,
                                    file_name=f"{uploaded_file.name}.encrypted",
                                    mime="application/octet-stream",
                                    use_container_width=True,
                                    key="download_encrypted_file_btn"
                                )
                                
                                # Log activity
                                st.session_state.encryption_history.append({
                                    "timestamp": datetime.datetime.now().isoformat(),
                                    "operation": "File Encryption",
                                    "filename": uploaded_file.name,
                                    "size": len(file_content)
                                })
                            else:
                                st.error("File encryption failed")
                                
                        except Exception as e:
                            st.error(f"File encryption error: {e}")
            
            with col2:
                if st.button("Cancel", use_container_width=True, key="encrypt_cancel_btn"):
                    st.rerun()
    
    with tab2:
        st.subheader("Decrypt File")
        
        uploaded_file = st.file_uploader("Choose encrypted file to decrypt", 
                                       help="Pilih file terenkripsi",
                                       key="decrypt_file_uploader")
        password = st.text_input("Decryption password", type="password",
                               help="Password yang digunakan saat enkripsi",
                               key="decrypt_file_password")
        
        if uploaded_file and password:
            file_size = len(uploaded_file.getvalue())
            st.info(f"File: {uploaded_file.name} ({file_size} bytes)")
            
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Decrypt File", type="primary", use_container_width=True, key="decrypt_file_submit_btn"):
                    with st.spinner("Decrypting file..."):
                        try:
                            file_content = uploaded_file.getvalue()
                            encryption = AdvancedEncryption()
                            
                            # Decrypt file content
                            decrypted_data = encryption.decrypt_aes_gcm(file_content, password)
                            
                            if decrypted_data:
                                st.success("✅ File decrypted successfully!")
                                
                                # Determine file extension
                                original_name = uploaded_file.name.replace('.encrypted', '')
                                
                                # Provide download
                                st.download_button(
                                    "📥 Download Decrypted File",
                                    data=decrypted_data,
                                    file_name=f"decrypted_{original_name}",
                                    mime="application/octet-stream",
                                    use_container_width=True,
                                    key="download_decrypted_file_btn"
                                )
                                
                                # Log activity
                                st.session_state.encryption_history.append({
                                    "timestamp": datetime.datetime.now().isoformat(),
                                    "operation": "File Decryption",
                                    "filename": original_name,
                                    "size": len(decrypted_data)
                                })
                            else:
                                st.error("❌ File decryption failed - wrong password or corrupted file")
                                
                        except Exception as e:
                            st.error(f"File decryption error: {e}")
            
            with col2:
                if st.button("Cancel", use_container_width=True, key="decrypt_cancel_btn"):
                    st.rerun()

def render_key_management():
    """Render interface manajemen kunci"""
    st.header("🗝️ Key Management")
    
    if not st.session_state.vault_unlocked:
        st.warning("🔒 Please unlock the vault first to manage keys")
        return
    
    key_manager = KeyManager()
    
    tab1, tab2 = st.tabs(["🔑 Generate New Key", "📋 Manage Existing Keys"])
    
    with tab1:
        st.subheader("Generate New Encryption Key")
        
        with st.form("generate_key_form"):
            key_name = st.text_input("Key Name", "my_encryption_key",
                                   help="Nama unik untuk key ini",
                                   key="key_name_input")
            key_type = st.selectbox("Key Type", ["AES-256", "Fernet"],
                                  help="Jenis algoritma enkripsi",
                                  key="key_type_select")
            key_description = st.text_input("Description (optional)",
                                          help="Deskripsi optional untuk key",
                                          key="key_description_input")
            
            submitted = st.form_submit_button("Generate Key", use_container_width=True)
            if submitted:
                if key_name and key_name.strip():
                    encryption = AdvancedEncryption()
                    key_data = encryption.generate_secure_key(32)
                    
                    metadata = {}
                    if key_description:
                        metadata["description"] = key_description
                    
                    if key_manager.add_key(key_name, key_data, key_type, metadata):
                        st.rerun()
                    else:
                        st.error("Failed to generate key")
                else:
                    st.error("Key name cannot be empty")
    
    with tab2:
        st.subheader("Stored Keys")
        keys = key_manager.list_keys()
        
        if keys:
            for key_name, key_info in keys.items():
                with st.expander(f"🔑 {key_name}"):
                    st.write(f"**Type**: {key_info.get('key_type', 'Unknown')}")
                    st.write(f"**Created**: {key_info.get('created', 'Unknown')}")
                    st.write(f"**Last Used**: {key_info.get('last_used', 'Never')}")
                    
                    metadata = key_info.get('metadata', {})
                    if metadata:
                        st.write("**Metadata**:")
                        st.json(metadata)
                    
                    # Quick actions
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        if st.button(f"Use Key", key=f"use_{key_name}", use_container_width=True):
                            st.session_state.selected_key = key_name
                            st.success(f"Key '{key_name}' selected for operations")
                    with col2:
                        if st.button(f"View Key", key=f"view_{key_name}", use_container_width=True):
                            key_data = key_manager.get_key(key_name)
                            if key_data:
                                st.code(base64.b64encode(key_data).decode())
                            else:
                                st.error("Key not found")
                    with col3:
                        if st.button(f"Delete", key=f"del_{key_name}", use_container_width=True):
                            st.warning(f"Delete functionality for '{key_name}' coming soon")
        else:
            st.info("No keys stored in vault. Generate a key above.")

def render_security_analytics():
    """Render analytics security"""
    st.header("📈 Security Analytics")
    
    if st.session_state.encryption_history:
        # Convert to DataFrame for better display
        df = pd.DataFrame(st.session_state.encryption_history)
        
        # Show basic stats
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            total_ops = len(df)
            st.metric("Total Operations", total_ops)
        with col2:
            encryptions = len(df[df['operation'].str.contains('Encryption', na=False)])
            st.metric("Encryptions", encryptions)
        with col3:
            decryptions = len(df[df['operation'].str.contains('Decryption', na=False)])
            st.metric("Decryptions", decryptions)
        with col4:
            total_size = df['size'].sum() if 'size' in df.columns else 0
            st.metric("Total Data", f"{total_size:,} bytes")
        
        # Show activity chart
        st.subheader("Activity Over Time")
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            daily_activity = df.groupby(df['timestamp'].dt.date).size()
            st.line_chart(daily_activity)
        
        # Show activity table
        st.subheader("Activity History")
        st.dataframe(df.sort_values('timestamp', ascending=False), use_container_width=True)
        
    else:
        st.info("No security analytics data available yet. Start encrypting to see analytics!")

def render_settings():
    """Render pengaturan sistem"""
    st.header("⚙️ Settings")
    
    config = load_config()
    
    with st.form("settings_form"):
        st.subheader("Security Settings")
        
        col1, col2 = st.columns(2)
        
        with col1:
            security_level = st.selectbox(
                "Security Level",
                ["low", "medium", "high"],
                index=["low", "medium", "high"].index(config.get('security_level', 'high')),
                help="Tingkat keamanan sistem",
                key="security_level_select"
            )
            
            session_timeout = st.number_input(
                "Session Timeout (minutes)",
                min_value=1,
                max_value=240,
                value=config.get('session_timeout_minutes', 30),
                help="Waktu timeout session dalam menit",
                key="session_timeout_input"
            )
        
        with col2:
            max_login_attempts = st.number_input(
                "Max Login Attempts",
                min_value=1,
                max_value=10,
                value=config.get('max_login_attempts', 3),
                help="Maksimal percobaan login yang gagal",
                key="max_login_attempts_input"
            )
            
            auto_backup = st.checkbox(
                "Auto Backup",
                value=config.get('auto_backup', True),
                help="Backup otomatis data vault",
                key="auto_backup_checkbox"
            )
        
        if st.form_submit_button("💾 Save Settings", use_container_width=True):
            new_config = {
                'security_level': security_level,
                'session_timeout_minutes': session_timeout,
                'max_login_attempts': max_login_attempts,
                'auto_backup': auto_backup
            }
            save_config(new_config)
            st.success("✅ Settings saved successfully!")

def render_logs_reports():
    """Render logs dan reports"""
    st.header("📋 Logs & Reports")
    
    if st.session_state.encryption_history:
        st.subheader("Activity Logs")
        
        # Convert to DataFrame
        df = pd.DataFrame(st.session_state.encryption_history)
        
        # Show summary
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Total Records", len(df))
        with col2:
            latest = df['timestamp'].max() if 'timestamp' in df.columns else 'Unknown'
            st.metric("Latest Activity", str(latest)[:16])
        
        # Show data
        st.dataframe(df.sort_values('timestamp', ascending=False), use_container_width=True)
        
        # Export functionality
        st.subheader("Export Data")
        col1, col2 = st.columns(2)
        
        with col1:
            csv = df.to_csv(index=False)
            st.download_button(
                "📥 Export as CSV",
                data=csv,
                file_name=f"encryption_logs_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
                key="export_csv_btn"
            )
        
        with col2:
            json_data = df.to_json(orient='records', indent=2)
            st.download_button(
                "📥 Export as JSON",
                data=json_data,
                file_name=f"encryption_logs_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
                use_container_width=True,
                key="export_json_btn"
            )
    else:
        st.info("No logs available yet. Start encrypting to see logs here.")

# -------------------------------------------------------------
# Main Application
# -------------------------------------------------------------
def main():
    # Initialize system and session state
    try:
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
        st.caption(f"🔒 SecureVault Pro | {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | "
                  f"Session: {'🔓 Active' if st.session_state.vault_unlocked else '🔒 Locked'}")
    
    except Exception as e:
        st.error(f"Application error: {str(e)}")
        st.info("Please refresh the page or reset the system if the problem persists.")

if __name__ == "__main__":
    main()