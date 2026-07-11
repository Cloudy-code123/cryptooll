"""
CryptoTool - Main GUI Module
Professional cryptography toolkit built with PyQt6.
"""

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QSplitter,
    QLabel, QPushButton, QComboBox, QSpinBox, QLineEdit,
    QTreeWidget, QTreeWidgetItem, QToolBar, QStatusBar,
    QFileDialog, QMessageBox, QProgressBar, QGroupBox,
    QApplication, QPlainTextEdit,
)
from PyQt6.QtCore import Qt, QSize, QThread, pyqtSignal
from PyQt6.QtGui import QAction, QKeySequence

from themes import DARK_THEME
from algorithms import (
    CaesarCipher, ROT13Cipher, VigenereCipher, AffineCipher,
    AtbashCipher, RailFenceCipher, ColumnarTransposition, PlayfairCipher,
    HillCipher, BaconCipher, PolybiusSquare, BeaufortCipher,
    PortaCipher, AutokeyCipher, VernamCipher, ScytaleCipher,
    ModernSymmetric, RSACipher, ElGamalCipher, ECCipher,
    EncodingAlgorithms, HashAlgorithms,
)
from utils import detect_encoding, count_characters, load_file, save_file, add_recent_file
from utils.history import OperationHistory


# ─── Algorithm registry ──────────────────────────────────────────────
ALGORITHM_CATEGORIES = {
    "Classical Ciphers": {
        "Caesar Cipher": "caesar",
        "ROT13": "rot13",
        "Vigenere Cipher": "vigenere",
        "Affine Cipher": "affine",
        "Atbash Cipher": "atbash",
        "Rail Fence Cipher": "rail_fence",
        "Columnar Transposition": "columnar",
        "Playfair Cipher": "playfair",
        "Hill Cipher": "hill",
        "Bacon Cipher": "bacon",
        "Polybius Square": "polybius",
        "Beaufort Cipher": "beaufort",
        "Porta Cipher": "porta",
        "Autokey Cipher": "autokey",
        "Vernam Cipher": "vernam",
        "Scytale Cipher": "scytale",
    },
    "Modern Symmetric": {
        "AES-128": "aes_128",
        "AES-192": "aes_192",
        "AES-256": "aes_256",
        "DES": "des",
        "Triple DES": "3des",
        "Blowfish": "blowfish",
        "ChaCha20": "chacha20",
        "Salsa20": "salsa20",
        "RC4": "rc4",
    },
    "Asymmetric Encryption": {
        "RSA": "rsa",
        "ElGamal": "elgamal",
        "ECC (Elliptic Curve)": "ecc",
    },
    "Encoding": {
        "Base16": "base16",
        "Base32": "base32",
        "Base58": "base58",
        "Base64": "base64",
        "Base85": "base85",
        "URL Encoding": "url",
        "HTML Encoding": "html",
        "Unicode Escape": "unicode_escape",
        "Binary": "binary",
        "Hexadecimal": "hex",
        "ASCII": "ascii",
        "Morse Code": "morse",
    },
    "Hash Functions": {
        "MD5": "md5",
        "SHA-1": "sha1",
        "SHA-224": "sha224",
        "SHA-256": "sha256",
        "SHA-384": "sha384",
        "SHA-512": "sha512",
        "SHA3-224": "sha3_224",
        "SHA3-256": "sha3_256",
        "SHA3-384": "sha3_384",
        "SHA3-512": "sha3_512",
        "BLAKE2b": "blake2b",
        "BLAKE2s": "blake2s",
        "HMAC-MD5": "hmac_md5",
        "HMAC-SHA1": "hmac_sha1",
        "HMAC-SHA256": "hmac_sha256",
        "HMAC-SHA512": "hmac_sha512",
    },
}

# ─── Which settings each algorithm needs ──────────────────────────────
# keys: password, key_length, iv, mode, shift, keyword, key_text,
#       key_pair, curve, diameter, hmac_key
ALGO_SETTINGS = {
    'caesar':     ['shift'],
    'rot13':      [],
    'vigenere':   ['keyword'],
    'affine':     ['affine_a', 'affine_b'],
    'atbash':     [],
    'rail_fence': ['rail_count'],
    'columnar':   ['columnar_key'],
    'playfair':   ['playfair_key'],
    'hill':       ['hill_key'],
    'bacon':      [],
    'polybius':   [],
    'beaufort':   ['keyword'],
    'porta':      ['keyword'],
    'autokey':    ['keyword'],
    'vernam':     ['keyword'],
    'scytale':    ['diameter'],
    'aes_128':    ['password', 'mode'],
    'aes_192':    ['password', 'mode'],
    'aes_256':    ['password', 'mode'],
    'des':        ['password', 'mode'],
    '3des':       ['password', 'mode'],
    'blowfish':   ['password', 'mode'],
    'chacha20':   ['password'],
    'salsa20':    ['password'],
    'rc4':        ['password'],
    'rsa':        ['rsa_key_size', 'rsa_keys'],
    'elgamal':    ['rsa_key_size', 'rsa_keys'],
    'ecc':        ['ecc_curve', 'rsa_keys'],
    'base16':     [], 'base32': [], 'base58': [], 'base64': [],
    'base85':     [], 'url': [], 'html': [], 'unicode_escape': [],
    'binary':     [], 'hex': [], 'ascii': [], 'morse': [],
    'md5': [], 'sha1': [], 'sha224': [], 'sha256': [],
    'sha384': [], 'sha512': [], 'sha3_224': [], 'sha3_256': [],
    'sha3_384': [], 'sha3_512': [], 'blake2b': [], 'blake2s': [],
    'hmac_md5': ['hmac_key'], 'hmac_sha1': ['hmac_key'],
    'hmac_sha256': ['hmac_key'], 'hmac_sha512': ['hmac_key'],
}

ENCRYPT_ONLY = set()  # algorithms that are one-way (hashes)
HASH_ALGOS = {v for k, v in ALGORITHM_CATEGORIES.get('Hash Functions', {}).items()
              if isinstance(v, str)}


# ─── Worker thread for long operations ────────────────────────────────
class Worker(QThread):
    finished = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, func, *args, **kwargs):
        super().__init__()
        self.func = func
        self.args = args
        self.kwargs = kwargs

    def run(self):
        try:
            result = self.func(*self.args, **self.kwargs)
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))


# ══════════════════════════════════════════════════════════════════════
#  Main Window
# ══════════════════════════════════════════════════════════════════════
class CryptoToolWindow(QMainWindow):
    """Main application window for CryptoTool."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("CryptoTool — Cryptography Toolkit")
        self.setMinimumSize(1200, 800)
        self.resize(1440, 900)
        self._worker = None
        self._history = OperationHistory()
        self._current_algo = None
        self._rsa_private = ''
        self._rsa_public = ''
        self._ecc_private = ''
        self._ecc_public = ''

        self._init_ui()
        self._apply_theme()
        self._connect_signals()
        self.statusBar().showMessage("Ready")

    # ── UI Construction ──────────────────────────────────────────────

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self._create_menu_bar()
        self._create_toolbar()

        # Progress bar (below toolbar)
        self._progress = QProgressBar()
        self._progress.setMaximumHeight(3)
        self._progress.setTextVisible(False)
        self._progress.setRange(0, 0)
        self._progress.hide()
        main_layout.addWidget(self._progress)

        # Main splitter: sidebar | workspace
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(3)

        # Left sidebar
        sidebar_widget = self._create_sidebar()
        splitter.addWidget(sidebar_widget)

        # Right workspace
        workspace = self._create_workspace()
        splitter.addWidget(workspace)

        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([260, 940])

        main_layout.addWidget(splitter)

        self._create_status_bar()
        self._update_char_count()

    def _make_action(self, text, slot, shortcut=None):
        """Helper to create a QAction with text, shortcut and slot."""
        action = QAction(text, self)
        if shortcut is not None:
            action.setShortcut(shortcut)
        if slot is not None:
            action.triggered.connect(slot)
        return action

    def _create_menu_bar(self):
        menubar = self.menuBar()

        # File menu
        file_menu = menubar.addMenu("&File")
        file_menu.addAction(self._make_action("Open File...", self._load_input_file, QKeySequence.StandardKey.Open))
        file_menu.addAction(self._make_action("Save Output...", self._save_output_file, QKeySequence('Ctrl+S')))
        file_menu.addSeparator()
        file_menu.addAction(self._make_action("Clear All", self._clear_all, QKeySequence('Ctrl+Shift+C')))
        file_menu.addSeparator()
        file_menu.addAction(self._make_action("Exit", self.close, QKeySequence.StandardKey.Quit))

        # Edit menu
        edit_menu = menubar.addMenu("&Edit")
        edit_menu.addAction(self._make_action("Copy Output", self._copy_output, QKeySequence('Ctrl+Shift+X')))
        edit_menu.addAction(self._make_action("Paste to Input", self._paste_input, QKeySequence('Ctrl+Shift+V')))
        edit_menu.addAction(self._make_action("Swap Input/Output", self._swap_io, QKeySequence('Ctrl+Shift+S')))
        edit_menu.addSeparator()
        edit_menu.addAction(self._make_action("Clear Input", lambda: self.input_text.clear()))
        edit_menu.addAction(self._make_action("Clear Output", lambda: self.output_text.clear()))

        # Crypto menu
        crypto_menu = menubar.addMenu("&Crypto")
        crypto_menu.addAction(self._make_action("Encrypt", self._encrypt, QKeySequence('Ctrl+E')))
        crypto_menu.addAction(self._make_action("Decrypt", self._decrypt, QKeySequence('Ctrl+D')))

        # View menu
        view_menu = menubar.addMenu("&View")
        view_menu.addAction(self._make_action("Show History", self._show_history, QKeySequence('Ctrl+H')))

        # Help menu
        help_menu = menubar.addMenu("&Help")
        help_menu.addAction(self._make_action("About CryptoTool", self._show_about))

    def _create_toolbar(self):
        tb = QToolBar("Main Toolbar")
        tb.setIconSize(QSize(18, 18))
        tb.setMovable(False)
        self.addToolBar(tb)

        tb.addAction(self._make_action("Encrypt", self._encrypt))
        tb.addAction(self._make_action("Decrypt", self._decrypt))
        tb.addSeparator()
        tb.addAction(self._make_action("Swap", self._swap_io))
        tb.addAction(self._make_action("Clear", self._clear_all))
        tb.addSeparator()
        tb.addAction(self._make_action("Copy Output", self._copy_output))
        tb.addAction(self._make_action("Save", self._save_output_file))

    def _create_sidebar(self) -> QWidget:
        """Left sidebar with algorithm tree and search."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        title = QLabel("Algorithms")
        title.setStyleSheet("font-size: 15px; font-weight: bold; color: #89b4fa; padding: 4px;")
        layout.addWidget(title)

        # Search
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Search algorithms...")
        self._search_input.setClearButtonEnabled(True)
        layout.addWidget(self._search_input)

        # Tree
        self._algo_tree = QTreeWidget()
        self._algo_tree.setHeaderHidden(True)
        self._algo_tree.setRootIsDecorated(True)
        self._algo_tree.setAnimated(True)
        self._algo_tree.setIndentation(16)
        self._algo_tree.setStyleSheet("QTreeWidget { font-size: 12px; }")

        for category, algorithms in ALGORITHM_CATEGORIES.items():
            cat_item = QTreeWidgetItem([category])
            cat_item.setFlags(cat_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            font = cat_item.font(0)
            font.setBold(True)
            cat_item.setFont(0, font)
            self._algo_tree.addTopLevelItem(cat_item)
            for name, key in algorithms.items():
                child = QTreeWidgetItem([name])
                child.setData(0, Qt.ItemDataRole.UserRole, key)
                cat_item.addChild(child)
            cat_item.setExpanded(True)

        layout.addWidget(self._algo_tree)

        # Status label in sidebar
        self._sidebar_status = QLabel("")
        self._sidebar_status.setStyleSheet("color: #a6adc8; font-size: 11px; padding: 4px;")
        self._sidebar_status.setWordWrap(True)
        layout.addWidget(self._sidebar_status)

        return widget

    def _create_workspace(self) -> QWidget:
        """Right workspace with input, settings, output, and buttons."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        # ── Top area: Input + Settings + Output (vertical splitter)
        vsplitter = QSplitter(Qt.Orientation.Vertical)

        # Input section
        input_group = QGroupBox("Input")
        input_layout = QVBoxLayout(input_group)
        input_layout.setContentsMargins(8, 16, 8, 8)
        self.input_text = QPlainTextEdit()
        self.input_text.setPlaceholderText("Enter text to encrypt/decrypt/encode/hash...")
        self.input_text.setMinimumHeight(120)
        input_layout.addWidget(self.input_text)

        input_btn_row = QHBoxLayout()
        input_btn_row.setSpacing(6)
        btn_paste = QPushButton("Paste")
        btn_paste.clicked.connect(self._paste_input)
        btn_clear_in = QPushButton("Clear")
        btn_clear_in.clicked.connect(lambda: self.input_text.clear())
        btn_load = QPushButton("Load File")
        btn_load.clicked.connect(self._load_input_file)
        input_btn_row.addWidget(btn_paste)
        input_btn_row.addWidget(btn_clear_in)
        input_btn_row.addWidget(btn_load)
        input_btn_row.addStretch()
        input_layout.addLayout(input_btn_row)

        vsplitter.addWidget(input_group)

        # Settings panel (dynamic)
        self._settings_container = QWidget()
        self._settings_layout = QVBoxLayout(self._settings_container)
        self._settings_layout.setContentsMargins(0, 0, 0, 0)
        self._settings_layout.setSpacing(4)
        self._build_all_settings_widgets()
        self._settings_layout.addStretch()
        vsplitter.addWidget(self._settings_container)

        # Output section
        output_group = QGroupBox("Output")
        output_layout = QVBoxLayout(output_group)
        output_layout.setContentsMargins(8, 16, 8, 8)
        self.output_text = QPlainTextEdit()
        self.output_text.setReadOnly(True)
        self.output_text.setPlaceholderText("Result will appear here...")
        self.output_text.setMinimumHeight(120)
        output_layout.addWidget(self.output_text)

        output_btn_row = QHBoxLayout()
        output_btn_row.setSpacing(6)
        btn_copy = QPushButton("Copy")
        btn_copy.clicked.connect(self._copy_output)
        btn_clear_out = QPushButton("Clear")
        btn_clear_out.clicked.connect(lambda: self.output_text.clear())
        btn_save = QPushButton("Save File")
        btn_save.clicked.connect(self._save_output_file)
        output_btn_row.addWidget(btn_copy)
        output_btn_row.addWidget(btn_clear_out)
        output_btn_row.addWidget(btn_save)
        output_btn_row.addStretch()
        output_layout.addLayout(output_btn_row)

        vsplitter.addWidget(output_group)
        vsplitter.setSizes([250, 120, 250])

        layout.addWidget(vsplitter, 1)

        # ── Bottom action buttons ──
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        self.btn_encrypt = QPushButton("Encrypt / Encode")
        self.btn_encrypt.setObjectName("primaryButton")
        self.btn_encrypt.setMinimumHeight(44)
        self.btn_encrypt.clicked.connect(self._encrypt)

        self.btn_decrypt = QPushButton("Decrypt / Decode")
        self.btn_decrypt.setMinimumHeight(44)
        self.btn_decrypt.clicked.connect(self._decrypt)

        self.btn_swap = QPushButton("Swap I/O")
        self.btn_swap.setMinimumHeight(44)
        self.btn_swap.clicked.connect(self._swap_io)

        self.btn_clear_all = QPushButton("Clear All")
        self.btn_clear_all.setObjectName("dangerButton")
        self.btn_clear_all.setMinimumHeight(44)
        self.btn_clear_all.clicked.connect(self._clear_all)

        btn_row.addWidget(self.btn_encrypt)
        btn_row.addWidget(self.btn_decrypt)
        btn_row.addWidget(self.btn_swap)
        btn_row.addWidget(self.btn_clear_all)
        layout.addLayout(btn_row)

        # Auto-detect & char count labels
        info_row = QHBoxLayout()
        self._detect_label = QLabel("")
        self._detect_label.setStyleSheet("color: #a6adc8; font-size: 11px;")
        info_row.addWidget(self._detect_label)
        info_row.addStretch()
        self._char_label = QLabel("")
        self._char_label.setStyleSheet("color: #a6adc8; font-size: 11px;")
        info_row.addWidget(self._char_label)
        layout.addLayout(info_row)

        return widget

    def _build_all_settings_widgets(self):
        """Pre-build all settings widget containers; show/hide as needed."""
        self._settings_widgets = {}

        def _make_row(label_text, widget, key):
            row = QHBoxLayout()
            lbl = QLabel(label_text)
            lbl.setFixedWidth(110)
            lbl.setStyleSheet("font-size: 12px;")
            row.addWidget(lbl)
            row.addWidget(widget)
            container = QWidget()
            container.setLayout(row)
            self._settings_widgets[key] = container
            self._settings_layout.addWidget(container)
            container.hide()
            return widget

        # Password (for symmetric / HMAC)
        self._w_password = QLineEdit()
        self._w_password.setEchoMode(QLineEdit.EchoMode.Password)
        self._w_password.setPlaceholderText("Enter password / passphrase...")
        self._w_password_btn = QPushButton("Show")
        self._w_password_btn.setFixedWidth(50)
        self._w_password_btn.setCheckable(True)
        self._w_password_btn.toggled.connect(
            lambda on: self._w_password.setEchoMode(
                QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
            )
        )
        pw_row = QHBoxLayout()
        pw_lbl = QLabel("Password")
        pw_lbl.setFixedWidth(110)
        pw_lbl.setStyleSheet("font-size: 12px;")
        pw_row.addWidget(pw_lbl)
        pw_row.addWidget(self._w_password)
        pw_row.addWidget(self._w_password_btn)
        pw_container = QWidget()
        pw_container.setLayout(pw_row)
        self._settings_widgets['password'] = pw_container
        self._settings_layout.addWidget(pw_container)
        pw_container.hide()

        # Mode (CBC/ECB/etc)
        self._w_mode = QComboBox()
        self._w_mode.addItems(["CBC", "ECB", "CFB", "OFB", "GCM"])
        _make_row("Mode", self._w_mode, 'mode')

        # Shift (Caesar)
        self._w_shift = QSpinBox()
        self._w_shift.setRange(0, 25)
        self._w_shift.setValue(3)
        _make_row("Shift", self._w_shift, 'shift')

        # Keyword (Vigenere, etc)
        self._w_keyword = QLineEdit()
        self._w_keyword.setPlaceholderText("Enter keyword (letters only)")
        _make_row("Keyword", self._w_keyword, 'keyword')

        # Affine a, b
        self._w_affine_a = QSpinBox()
        self._w_affine_a.setRange(1, 25)
        self._w_affine_a.setValue(5)
        self._w_affine_a.setToolTip("'a' must be coprime with 26")
        _make_row("Affine a", self._w_affine_a, 'affine_a')
        self._w_affine_b = QSpinBox()
        self._w_affine_b.setRange(0, 25)
        self._w_affine_b.setValue(8)
        _make_row("Affine b", self._w_affine_b, 'affine_b')

        # Rail count
        self._w_rail_count = QSpinBox()
        self._w_rail_count.setRange(2, 20)
        self._w_rail_count.setValue(3)
        _make_row("Rails", self._w_rail_count, 'rail_count')

        # Columnar key
        self._w_columnar_key = QLineEdit()
        self._w_columnar_key.setPlaceholderText("e.g. 3214")
        _make_row("Key Order", self._w_columnar_key, 'columnar_key')

        # Playfair key
        self._w_playfair_key = QLineEdit()
        self._w_playfair_key.setPlaceholderText("Enter keyword")
        _make_row("Playfair Key", self._w_playfair_key, 'playfair_key')

        # Hill key
        self._w_hill_key = QLineEdit()
        self._w_hill_key.setPlaceholderText("4 letters, e.g. HILL")
        _make_row("Hill Key", self._w_hill_key, 'hill_key')

        # Diameter (Scytale)
        self._w_diameter = QSpinBox()
        self._w_diameter.setRange(1, 20)
        self._w_diameter.setValue(3)
        _make_row("Diameter", self._w_diameter, 'diameter')

        # RSA key size
        self._w_rsa_key_size = QComboBox()
        self._w_rsa_key_size.addItems(["1024", "2048", "4096"])
        self._w_rsa_key_size.setCurrentText("2048")
        _make_row("Key Size", self._w_rsa_key_size, 'rsa_key_size')

        # RSA/ECC key pair buttons
        keys_group = QWidget()
        keys_layout = QVBoxLayout(keys_group)
        keys_layout.setContentsMargins(0, 0, 0, 0)
        keys_layout.setSpacing(4)
        keys_title = QLabel("Key Management")
        keys_title.setStyleSheet("font-weight: bold; font-size: 12px; color: #89b4fa;")
        keys_layout.addWidget(keys_title)
        btn_gen = QPushButton("Generate Key Pair")
        btn_gen.clicked.connect(self._generate_keys)
        keys_layout.addWidget(btn_gen)
        btn_imp_pub = QPushButton("Import Public Key (from file)")
        btn_imp_pub.clicked.connect(lambda: self._import_key('public'))
        keys_layout.addWidget(btn_imp_pub)
        btn_imp_priv = QPushButton("Import Private Key (from file)")
        btn_imp_priv.clicked.connect(lambda: self._import_key('private'))
        keys_layout.addWidget(btn_imp_priv)
        btn_exp_pub = QPushButton("Export Public Key")
        btn_exp_pub.clicked.connect(lambda: self._export_key('public'))
        keys_layout.addWidget(btn_exp_pub)
        btn_exp_priv = QPushButton("Export Private Key")
        btn_exp_priv.clicked.connect(lambda: self._export_key('private'))
        keys_layout.addWidget(btn_exp_priv)
        self._keys_container = keys_group
        self._settings_widgets['rsa_keys'] = keys_group
        self._settings_layout.addWidget(keys_group)
        keys_group.hide()

        # ECC curve
        self._w_ecc_curve = QComboBox()
        self._w_ecc_curve.addItems(["SECP256R1", "SECP384R1", "SECP521R1"])
        _make_row("Curve", self._w_ecc_curve, 'ecc_curve')

        # HMAC key
        self._w_hmac_key = QLineEdit()
        self._w_hmac_key.setPlaceholderText("Enter HMAC secret key")
        _make_row("HMAC Key", self._w_hmac_key, 'hmac_key')

    def _create_status_bar(self):
        self._statusBar = QStatusBar()
        self.setStatusBar(self._statusBar)
        self._statusBar_label = QLabel("Ready")
        self._statusBar.addPermanentWidget(self._statusBar_label)

    # ── Theme ────────────────────────────────────────────────────────

    def _apply_theme(self):
        self.setStyleSheet(DARK_THEME)

    # ── Signal connections ───────────────────────────────────────────

    def _connect_signals(self):
        self._algo_tree.itemClicked.connect(self._on_algo_selected)
        self._search_input.textChanged.connect(self._filter_algorithms)
        self.input_text.textChanged.connect(self._on_input_changed)

    # ── Algorithm selection ──────────────────────────────────────────

    def _on_algo_selected(self, item, col):
        key = item.data(0, Qt.ItemDataRole.UserRole)
        if key is None:
            return
        self._current_algo = key
        self._show_settings_for(key)
        self._sidebar_status.setText(f"Selected: {item.text(0)}")
        self.statusBar().showMessage(f"Algorithm: {item.text(0)}")

    def _show_settings_for(self, algo_key):
        """Show only the settings relevant to the selected algorithm."""
        # Hide all
        for w in self._settings_widgets.values():
            w.hide()
        needed = ALGO_SETTINGS.get(algo_key, [])
        for key in needed:
            if key in self._settings_widgets:
                self._settings_widgets[key].show()
        # For hash functions, show hmac_key only for HMAC variants
        # Update encrypt/decrypt button availability
        is_hash = algo_key in HASH_ALGOS
        self.btn_encrypt.setEnabled(True)
        self.btn_decrypt.setEnabled(not is_hash)

    def _filter_algorithms(self, text: str):
        text = text.lower().strip()
        for i in range(self._algo_tree.topLevelItemCount()):
            cat = self._algo_tree.topLevelItem(i)
            any_visible = False
            for j in range(cat.childCount()):
                child = cat.child(j)
                match = text in child.text(0).lower() if text else True
                child.setHidden(not match)
                if match:
                    any_visible = True
            cat.setHidden(not any_visible and bool(text))
            if not text:
                cat.setHidden(False)

    def _on_input_changed(self):
        self._update_char_count()
        self._auto_detect()

    def _update_char_count(self):
        text = self.input_text.toPlainText()
        counts = count_characters(text)
        self._char_label.setText(
            f"{counts['characters']} chars | {counts['words']} words | "
            f"{counts['lines']} lines | {counts['bytes']} bytes"
        )

    def _auto_detect(self):
        text = self.input_text.toPlainText().strip()
        if not text:
            self._detect_label.setText("")
            return
        dets = detect_encoding(text)
        if dets:
            self._detect_label.setText(f"Detected: {', '.join(dets)}")
        else:
            self._detect_label.setText("")

    # ── Operations ───────────────────────────────────────────────────

    def _encrypt(self):
        if not self._current_algo:
            QMessageBox.warning(self, "No Algorithm", "Please select an algorithm first.")
            return
        if self._current_algo in HASH_ALGOS:
            self._do_hash()
            return
        text = self.input_text.toPlainText()
        if not text:
            QMessageBox.warning(self, "Empty Input", "Please enter text to encrypt.")
            return
        self._progress.show()
        self.statusBar().showMessage("Encrypting...")
        worker = Worker(self._do_encrypt, text)
        worker.finished.connect(self._on_operation_done)
        worker.error.connect(self._on_operation_error)
        self._worker = worker
        worker.start()

    def _decrypt(self):
        if not self._current_algo:
            QMessageBox.warning(self, "No Algorithm", "Please select an algorithm first.")
            return
        if self._current_algo in HASH_ALGOS:
            QMessageBox.information(self, "Hash", "Hash functions are one-way. Cannot decrypt.")
            return
        text = self.input_text.toPlainText()
        if not text:
            QMessageBox.warning(self, "Empty Input", "Please enter text to decrypt.")
            return
        self._progress.show()
        self.statusBar().showMessage("Decrypting...")
        worker = Worker(self._do_decrypt, text)
        worker.finished.connect(self._on_operation_done)
        worker.error.connect(self._on_operation_error)
        self._worker = worker
        worker.start()

    def _do_encrypt(self, text: str) -> str:
        a = self._current_algo
        if a == 'caesar':
            return CaesarCipher.encrypt(text, self._w_shift.value())
        elif a == 'rot13':
            return ROT13Cipher.encrypt(text)
        elif a == 'vigenere':
            return VigenereCipher.encrypt(text, self._w_keyword.text())
        elif a == 'affine':
            return AffineCipher.encrypt(text, self._w_affine_a.value(), self._w_affine_b.value())
        elif a == 'atbash':
            return AtbashCipher.encrypt(text)
        elif a == 'rail_fence':
            return RailFenceCipher.encrypt(text, self._w_rail_count.value())
        elif a == 'columnar':
            return ColumnarTransposition.encrypt(text, self._w_columnar_key.text())
        elif a == 'playfair':
            return PlayfairCipher.encrypt(text, self._w_playfair_key.text())
        elif a == 'hill':
            return HillCipher.encrypt(text, self._w_hill_key.text())
        elif a == 'bacon':
            return BaconCipher.encrypt(text)
        elif a == 'polybius':
            return PolybiusSquare.encrypt(text)
        elif a == 'beaufort':
            return BeaufortCipher.encrypt(text, self._w_keyword.text())
        elif a == 'porta':
            return PortaCipher.encrypt(text, self._w_keyword.text())
        elif a == 'autokey':
            return AutokeyCipher.encrypt(text, self._w_keyword.text())
        elif a == 'vernam':
            return VernamCipher.encrypt(text, self._w_keyword.text())
        elif a == 'scytale':
            return ScytaleCipher.encrypt(text, self._w_diameter.value())
        elif a in ('aes_128', 'aes_192', 'aes_256'):
            alg = 'AES-' + a.split('_')[1]
            return ModernSymmetric.encrypt(text, alg, self._w_password.text(), self._w_mode.currentText())
        elif a == 'des':
            return ModernSymmetric.encrypt(text, 'DES', self._w_password.text(), self._w_mode.currentText())
        elif a == '3des':
            return ModernSymmetric.encrypt(text, 'TRIPLE DES', self._w_password.text(), self._w_mode.currentText())
        elif a == 'blowfish':
            return ModernSymmetric.encrypt(text, 'BLOWFISH', self._w_password.text(), self._w_mode.currentText())
        elif a == 'chacha20':
            return ModernSymmetric.encrypt_chacha20(text, self._w_password.text())
        elif a == 'salsa20':
            return ModernSymmetric.encrypt_salsa20(text, self._w_password.text())
        elif a == 'rc4':
            return ModernSymmetric.encrypt_rc4(text, self._w_password.text())
        elif a in ('rsa', 'elgamal'):
            if not self._rsa_public:
                raise ValueError("Please generate or import an RSA key pair first.")
            return RSACipher.encrypt(text, self._rsa_public)
        elif a == 'ecc':
            if not self._ecc_public:
                raise ValueError("Please generate or import an ECC key pair first.")
            return ECCipher.encrypt(text, self._ecc_public)
        elif a == 'base16':
            return EncodingAlgorithms.base16_encode(text)
        elif a == 'base32':
            return EncodingAlgorithms.base32_encode(text)
        elif a == 'base58':
            return EncodingAlgorithms.base58_encode(text)
        elif a == 'base64':
            return EncodingAlgorithms.base64_encode(text)
        elif a == 'base85':
            return EncodingAlgorithms.base85_encode(text)
        elif a == 'url':
            return EncodingAlgorithms.url_encode(text)
        elif a == 'html':
            return EncodingAlgorithms.html_encode(text)
        elif a == 'unicode_escape':
            return EncodingAlgorithms.unicode_escape_encode(text)
        elif a == 'binary':
            return EncodingAlgorithms.binary_encode(text)
        elif a == 'hex':
            return EncodingAlgorithms.hex_encode(text)
        elif a == 'ascii':
            return EncodingAlgorithms.ascii_encode(text)
        elif a == 'morse':
            return EncodingAlgorithms.morse_encode(text)
        raise ValueError(f"Unknown algorithm: {a}")

    def _do_decrypt(self, text: str) -> str:
        a = self._current_algo
        if a == 'caesar':
            return CaesarCipher.decrypt(text, self._w_shift.value())
        elif a == 'rot13':
            return ROT13Cipher.decrypt(text)
        elif a == 'vigenere':
            return VigenereCipher.decrypt(text, self._w_keyword.text())
        elif a == 'affine':
            return AffineCipher.decrypt(text, self._w_affine_a.value(), self._w_affine_b.value())
        elif a == 'atbash':
            return AtbashCipher.decrypt(text)
        elif a == 'rail_fence':
            return RailFenceCipher.decrypt(text, self._w_rail_count.value())
        elif a == 'columnar':
            return ColumnarTransposition.decrypt(text, self._w_columnar_key.text())
        elif a == 'playfair':
            return PlayfairCipher.decrypt(text, self._w_playfair_key.text())
        elif a == 'hill':
            return HillCipher.decrypt(text, self._w_hill_key.text())
        elif a == 'bacon':
            return BaconCipher.decrypt(text)
        elif a == 'polybius':
            return PolybiusSquare.decrypt(text)
        elif a == 'beaufort':
            return BeaufortCipher.decrypt(text, self._w_keyword.text())
        elif a == 'porta':
            return PortaCipher.decrypt(text, self._w_keyword.text())
        elif a == 'autokey':
            return AutokeyCipher.decrypt(text, self._w_keyword.text())
        elif a == 'vernam':
            return VernamCipher.decrypt(text, self._w_keyword.text())
        elif a == 'scytale':
            return ScytaleCipher.decrypt(text, self._w_diameter.value())
        elif a in ('aes_128', 'aes_192', 'aes_256'):
            alg = 'AES-' + a.split('_')[1]
            return ModernSymmetric.decrypt(text, alg, self._w_password.text(), self._w_mode.currentText())
        elif a == 'des':
            return ModernSymmetric.decrypt(text, 'DES', self._w_password.text(), self._w_mode.currentText())
        elif a == '3des':
            return ModernSymmetric.decrypt(text, 'TRIPLE DES', self._w_password.text(), self._w_mode.currentText())
        elif a == 'blowfish':
            return ModernSymmetric.decrypt(text, 'BLOWFISH', self._w_password.text(), self._w_mode.currentText())
        elif a == 'chacha20':
            return ModernSymmetric.decrypt_chacha20(text)
        elif a == 'salsa20':
            return ModernSymmetric.decrypt_salsa20(text)
        elif a == 'rc4':
            return ModernSymmetric.decrypt_rc4(text)
        elif a in ('rsa', 'elgamal'):
            if not self._rsa_private:
                raise ValueError("Please generate or import an RSA key pair first.")
            return RSACipher.decrypt(text, self._rsa_private)
        elif a == 'ecc':
            if not self._ecc_private:
                raise ValueError("Please generate or import an ECC key pair first.")
            return ECCipher.decrypt(text, self._ecc_private)
        elif a == 'base16':
            return EncodingAlgorithms.base16_decode(text)
        elif a == 'base32':
            return EncodingAlgorithms.base32_decode(text)
        elif a == 'base58':
            return EncodingAlgorithms.base58_decode(text)
        elif a == 'base64':
            return EncodingAlgorithms.base64_decode(text)
        elif a == 'base85':
            return EncodingAlgorithms.base85_decode(text)
        elif a == 'url':
            return EncodingAlgorithms.url_decode(text)
        elif a == 'html':
            return EncodingAlgorithms.html_decode(text)
        elif a == 'unicode_escape':
            return EncodingAlgorithms.unicode_escape_decode(text)
        elif a == 'binary':
            return EncodingAlgorithms.binary_decode(text)
        elif a == 'hex':
            return EncodingAlgorithms.hex_decode(text)
        elif a == 'ascii':
            return EncodingAlgorithms.ascii_decode(text)
        elif a == 'morse':
            return EncodingAlgorithms.morse_decode(text)
        raise ValueError(f"Unknown algorithm: {a}")

    def _do_hash(self):
        text = self.input_text.toPlainText()
        if not text:
            QMessageBox.warning(self, "Empty Input", "Please enter text to hash.")
            return
        self._progress.show()
        self.statusBar().showMessage("Hashing...")
        worker = Worker(self._compute_hash, text)
        worker.finished.connect(self._on_operation_done)
        worker.error.connect(self._on_operation_error)
        self._worker = worker
        worker.start()

    def _compute_hash(self, text: str) -> str:
        a = self._current_algo
        key = self._w_hmac_key.text()
        dispatch = {
            'md5': lambda: HashAlgorithms.md5(text),
            'sha1': lambda: HashAlgorithms.sha1(text),
            'sha224': lambda: HashAlgorithms.sha224(text),
            'sha256': lambda: HashAlgorithms.sha256(text),
            'sha384': lambda: HashAlgorithms.sha384(text),
            'sha512': lambda: HashAlgorithms.sha512(text),
            'sha3_224': lambda: HashAlgorithms.sha3_224(text),
            'sha3_256': lambda: HashAlgorithms.sha3_256(text),
            'sha3_384': lambda: HashAlgorithms.sha3_384(text),
            'sha3_512': lambda: HashAlgorithms.sha3_512(text),
            'blake2b': lambda: HashAlgorithms.blake2b(text),
            'blake2s': lambda: HashAlgorithms.blake2s(text),
            'hmac_md5': lambda: HashAlgorithms.hmac_md5(text, key),
            'hmac_sha1': lambda: HashAlgorithms.hmac_sha1(text, key),
            'hmac_sha256': lambda: HashAlgorithms.hmac_sha256(text, key),
            'hmac_sha512': lambda: HashAlgorithms.hmac_sha512(text, key),
        }
        func = dispatch.get(a)
        if func:
            return func()
        raise ValueError(f"Unknown hash algorithm: {a}")

    def _on_operation_done(self, result: str):
        self._progress.hide()
        self.output_text.setPlainText(result)
        self.statusBar().showMessage("Operation completed successfully", 5000)
        self._history.add(self._current_algo or 'unknown', 'encrypt/hash', True)
        self._worker = None

    def _on_operation_error(self, error: str):
        self._progress.hide()
        QMessageBox.critical(self, "Error", f"Operation failed:\n{error}")
        self.statusBar().showMessage("Operation failed", 5000)
        self._history.add(self._current_algo or 'unknown', 'encrypt/decrypt', False, error)
        self._worker = None

    # ── Key management ───────────────────────────────────────────────

    def _generate_keys(self):
        a = self._current_algo
        if a in ('rsa', 'elgamal'):
            size = int(self._w_rsa_key_size.currentText())
            keys = RSACipher.generate_key_pair(size)
            self._rsa_private = keys['private_key']
            self._rsa_public = keys['public_key']
            QMessageBox.information(self, "Keys Generated",
                                    f"RSA key pair generated ({size} bits).\n"
                                    "Keys are stored in memory. Export to save them.")
        elif a == 'ecc':
            curve = self._w_ecc_curve.currentText()
            keys = ECCipher.generate_key_pair(curve)
            self._ecc_private = keys['private_key']
            self._ecc_public = keys['public_key']
            QMessageBox.information(self, "Keys Generated",
                                    f"ECC key pair generated ({curve}).\n"
                                    "Keys are stored in memory. Export to save them.")
        else:
            QMessageBox.warning(self, "Not Applicable",
                                "Key generation is only for RSA, ElGamal, and ECC.")

    def _import_key(self, key_type: str):
        path, _ = QFileDialog.getOpenFileName(
            self, f"Import {key_type.title()} Key", "",
            "PEM Files (*.pem);;All Files (*)"
        )
        if not path:
            return
        content = load_file(path)
        a = self._current_algo
        if a in ('rsa', 'elgamal'):
            if key_type == 'private':
                self._rsa_private = content
            else:
                self._rsa_public = content
        elif a == 'ecc':
            if key_type == 'private':
                self._ecc_private = content
            else:
                self._ecc_public = content
        QMessageBox.information(self, "Imported", f"{key_type.title()} key imported successfully.")

    def _export_key(self, key_type: str):
        a = self._current_algo
        if a in ('rsa', 'elgamal'):
            content = self._rsa_private if key_type == 'private' else self._rsa_public
        elif a == 'ecc':
            content = self._ecc_private if key_type == 'private' else self._ecc_public
        else:
            QMessageBox.warning(self, "Not Applicable", "Key export is only for asymmetric algorithms.")
            return
        if not content:
            QMessageBox.warning(self, "No Key", f"No {key_type} key available. Generate one first.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, f"Export {key_type.title()} Key", f"{key_type}_key.pem",
            "PEM Files (*.pem);;All Files (*)"
        )
        if path:
            save_file(path, content)
            QMessageBox.information(self, "Exported", f"{key_type.title()} key saved to {path}")

    # ── Utility actions ──────────────────────────────────────────────

    def _swap_io(self):
        inp = self.input_text.toPlainText()
        out = self.output_text.toPlainText()
        self.input_text.setPlainText(out)
        self.output_text.setPlainText(inp)

    def _clear_all(self):
        self.input_text.clear()
        self.output_text.clear()

    def _copy_output(self):
        text = self.output_text.toPlainText()
        if text:
            QApplication.clipboard().setText(text)
            self.statusBar().showMessage("Output copied to clipboard", 3000)

    def _paste_input(self):
        text = QApplication.clipboard().text()
        if text:
            self.input_text.setPlainText(text)

    def _load_input_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open Text File", "",
            "Text Files (*.txt);;All Files (*)"
        )
        if path:
            try:
                content = load_file(path)
                self.input_text.setPlainText(content)
                add_recent_file(path)
                self.statusBar().showMessage(f"Loaded: {path}", 3000)
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to load file:\n{e}")

    def _save_output_file(self):
        text = self.output_text.toPlainText()
        if not text:
            QMessageBox.warning(self, "Empty Output", "Nothing to save.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Output", "output.txt",
            "Text Files (*.txt);;All Files (*)"
        )
        if path:
            try:
                save_file(path, text)
                add_recent_file(path)
                self.statusBar().showMessage(f"Saved: {path}", 3000)
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save file:\n{e}")

    def _show_history(self):
        items = self._history.get_all()
        if not items:
            QMessageBox.information(self, "History", "No operations recorded yet.")
            return
        lines = []
        for item in items[:50]:
            status = "OK" if item['success'] else "FAIL"
            lines.append(f"[{item['timestamp']}] {item['algorithm']} | {item['operation']} | {status}")
            if item['details']:
                lines.append(f"    {item['details']}")
        QMessageBox.information(self, "Operation History", "\n".join(lines))

    def _show_about(self):
        QMessageBox.about(
            self,
            "About CryptoTool",
            "<h2>CryptoTool</h2>"
            "<p>Professional Cryptography Toolkit</p>"
            "<p>A comprehensive encryption, decryption, and hashing tool "
            "supporting classical ciphers, modern symmetric/asymmetric encryption, "
            "encodings, and hash functions.</p>"
            "<p>Built with Python and PyQt6.</p>"
            "<p><b>Warning:</b> For educational and authorized use only.</p>"
        )
