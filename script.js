// Military-Grade Encryption Tool
// Uses AES-256-GCM with PBKDF2 key derivation

class MilitaryEncryption {
    constructor() {
        this.selectedEncryptedFiles = [];
        this.initializeEventListeners();
    }

    // Initialize all event listeners
    initializeEventListeners() {
        // Encryption button
        document.getElementById('encrypt-btn').addEventListener('click', () => {
            this.handleEncryption();
        });

        // Decryption button
        document.getElementById('decrypt-btn').addEventListener('click', () => {
            this.handleDecryption();
        });

        // Copy buttons
        document.getElementById('copy-encrypted').addEventListener('click', () => {
            this.copyToClipboard('encrypted-text', 'Encrypted text copied to clipboard!');
        });

        document.getElementById('copy-decrypted').addEventListener('click', () => {
            this.copyToClipboard('decrypted-text', 'Decrypted text copied to clipboard!');
        });

        // Security modal button
        document.getElementById('security-info-btn').addEventListener('click', () => {
            this.showSecurityModal();
        });

        // Security modal close buttons
        document.getElementById('close-security-modal').addEventListener('click', () => {
            this.closeSecurityModal();
        });

        document.getElementById('close-security-modal-footer').addEventListener('click', () => {
            this.closeSecurityModal();
        });

        // Error modal close buttons
        document.getElementById('close-error-modal').addEventListener('click', () => {
            this.closeErrorModal();
        });

        document.getElementById('close-error-modal-footer').addEventListener('click', () => {
            this.closeErrorModal();
        });

        // Close modals when clicking outside
        document.getElementById('security-modal').addEventListener('click', (e) => {
            if (e.target.id === 'security-modal') {
                this.closeSecurityModal();
            }
        });

        document.getElementById('error-modal').addEventListener('click', (e) => {
            if (e.target.id === 'error-modal') {
                this.closeErrorModal();
            }
        });

        // Enter key handlers
        document.getElementById('encrypt-password').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                this.handleEncryption();
            }
        });

        document.getElementById('decrypt-password').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                this.handleDecryption();
            }
        });

        // Password generator event listeners
        document.getElementById('generate-password-btn').addEventListener('click', () => {
            this.generatePassword();
        });

        document.getElementById('copy-generated-password').addEventListener('click', () => {
            this.copyToClipboard('generated-password', 'Generated password copied to clipboard!');
        });

        document.getElementById('use-generated-password').addEventListener('click', () => {
            this.useGeneratedPassword();
        });

        // Password length slider
        document.getElementById('password-length').addEventListener('input', (e) => {
            document.getElementById('length-value').textContent = e.target.value;
        });

        // Character set checkboxes
        const checkboxes = document.querySelectorAll('.character-options input[type="checkbox"]');
        checkboxes.forEach(checkbox => {
            checkbox.addEventListener('change', () => {
                this.validateCharacterOptions();
            });
        });

        // Theme toggle
        document.getElementById('theme-toggle').addEventListener('click', () => {
            this.toggleTheme();
        });

        // Password strength indicator
        document.getElementById('encrypt-password').addEventListener('input', (e) => {
            this.updatePasswordStrength(e.target.value);
        });

        // File password strength indicator
        document.getElementById('file-password').addEventListener('input', (e) => {
            this.updateFilePasswordStrength(e.target.value);
        });

        // Mode toggle buttons
        document.getElementById('encrypt-mode-btn').addEventListener('click', () => {
            this.switchMode('encrypt');
        });

        document.getElementById('decrypt-mode-btn').addEventListener('click', () => {
            this.switchMode('decrypt');
        });

        document.getElementById('file-encrypt-mode-btn').addEventListener('click', () => {
            this.switchMode('file-encrypt');
        });

        document.getElementById('file-decrypt-mode-btn').addEventListener('click', () => {
            this.switchMode('file-decrypt');
        });

        // File encryption event listeners will be attached when file encrypt mode is activated

        // File password generator event listeners will be attached when file encrypt mode is activated

        // File password length slider
        document.addEventListener('input', (e) => {
            if (e.target.id === 'file-password-length') {
                document.getElementById('file-length-value').textContent = e.target.value;
            }
        });

        // File character set checkboxes
        document.addEventListener('change', (e) => {
            if (e.target.matches('#file-encrypt-section .character-options input[type="checkbox"]')) {
                this.validateFileCharacterOptions();
            }
        });

        // Encrypted file event listeners will be attached when file decrypt mode is activated
    }

    // Generate cryptographically secure random salt
    generateSalt() {
        return crypto.getRandomValues(new Uint8Array(16));
    }

    // Generate cryptographically secure random IV
    generateIV() {
        return crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV for GCM
    }

    // Derive encryption key using PBKDF2
    async deriveKey(password, salt) {
        const encoder = new TextEncoder();
        const passwordBuffer = encoder.encode(password);
        
        // Import password as raw key material
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            passwordBuffer,
            { name: 'PBKDF2' },
            false,
            ['deriveBits', 'deriveKey']
        );

        // Derive AES-256 key using PBKDF2
        const derivedKey = await crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: 100000, // High iteration count for security
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );

        return derivedKey;
    }

    // Encrypt text using AES-256-GCM
    async encryptText(text, password) {
        try {
            // Validate inputs
            if (!text.trim()) {
                throw new Error('Please enter text to encrypt');
            }
            if (!password.trim()) {
                throw new Error('Please enter a password');
            }
            if (password.length < 8) {
                throw new Error('Password must be at least 8 characters long');
            }

            this.showLoading(true);

            // Generate salt and IV
            const salt = this.generateSalt();
            const iv = this.generateIV();
            
            // Derive encryption key
            const key = await this.deriveKey(password, salt);
            
            // Prepare data for encryption
            const encoder = new TextEncoder();
            const data = encoder.encode(text);
            
            // Encrypt using AES-256-GCM
            const encryptedData = await crypto.subtle.encrypt(
                {
                    name: 'AES-GCM',
                    iv: iv
                },
                key,
                data
            );

            // Combine salt, IV, and encrypted data
            const combined = new Uint8Array(salt.length + iv.length + encryptedData.byteLength);
            combined.set(salt, 0);
            combined.set(iv, salt.length);
            combined.set(new Uint8Array(encryptedData), salt.length + iv.length);

            // Convert to base64 for storage/transmission
            const encryptedString = this.arrayBufferToBase64(combined);
            
            this.showLoading(false);
            return encryptedString;

        } catch (error) {
            this.showLoading(false);
            throw error;
        }
    }

    // Decrypt text using AES-256-GCM
    async decryptText(encryptedText, password) {
        try {
            // Validate inputs
            if (!encryptedText.trim()) {
                throw new Error('Please enter encrypted text');
            }
            if (!password.trim()) {
                throw new Error('Please enter a password');
            }

            this.showLoading(true);

            // Convert from base64
            const combined = this.base64ToArrayBuffer(encryptedText);
            
            // Extract salt, IV, and encrypted data
            const salt = combined.slice(0, 16);
            const iv = combined.slice(16, 28);
            const encryptedData = combined.slice(28);
            
            // Derive decryption key
            const key = await this.deriveKey(password, salt);
            
            // Decrypt using AES-256-GCM
            const decryptedData = await crypto.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv: iv
                },
                key,
                encryptedData
            );

            // Convert back to text
            const decoder = new TextDecoder();
            const decryptedText = decoder.decode(decryptedData);
            
            this.showLoading(false);
            return decryptedText;

        } catch (error) {
            this.showLoading(false);
            
            // Handle specific decryption errors
            if (error.name === 'OperationError') {
                throw new Error('Failed to decrypt. Please check your password and encrypted text.');
            }
            throw error;
        }
    }

    // Convert ArrayBuffer to Base64
    arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    // Convert Base64 to ArrayBuffer
    base64ToArrayBuffer(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    // Handle encryption process
    async handleEncryption() {
        try {
            const text = document.getElementById('encrypt-text').value;
            const password = document.getElementById('encrypt-password').value;
            
            const encryptedText = await this.encryptText(text, password);
            
            // Display result
            document.getElementById('encrypted-text').value = encryptedText;
            document.getElementById('encrypted-result').style.display = 'block';
            
            // Clear input fields
            document.getElementById('encrypt-text').value = '';
            document.getElementById('encrypt-password').value = '';
            
        } catch (error) {
            this.showError(error.message);
        }
    }

    // Handle decryption process
    async handleDecryption() {
        try {
            const encryptedText = document.getElementById('decrypt-text').value;
            const password = document.getElementById('decrypt-password').value;
            
            const decryptedText = await this.decryptText(encryptedText, password);
            
            // Display result
            document.getElementById('decrypted-text').value = decryptedText;
            document.getElementById('decrypted-result').style.display = 'block';
            
            // Clear input fields
            document.getElementById('decrypt-text').value = '';
            document.getElementById('decrypt-password').value = '';
            
        } catch (error) {
            this.showError(error.message);
        }
    }

    // Copy text to clipboard
    async copyToClipboard(elementId, successMessage) {
        try {
            const text = document.getElementById(elementId).value;
            if (!text.trim()) {
                throw new Error('No text to copy');
            }
            
            await navigator.clipboard.writeText(text);
            this.showTemporaryMessage(successMessage);
        } catch (error) {
            // Fallback for older browsers
            const textArea = document.getElementById(elementId);
            textArea.select();
            textArea.setSelectionRange(0, 99999); // For mobile devices
            
            try {
                document.execCommand('copy');
                this.showTemporaryMessage(successMessage);
            } catch (fallbackError) {
                this.showError('Failed to copy to clipboard');
            }
        }
    }

    // Show error modal
    showError(message) {
        document.getElementById('error-message').textContent = message;
        document.getElementById('error-modal').style.display = 'block';
    }

    // Show security modal
    showSecurityModal() {
        document.getElementById('security-modal').style.display = 'block';
    }

    // Close security modal
    closeSecurityModal() {
        document.getElementById('security-modal').style.display = 'none';
    }

    // Close error modal
    closeErrorModal() {
        document.getElementById('error-modal').style.display = 'none';
    }

    // Show loading overlay
    showLoading(show) {
        document.getElementById('loading-overlay').style.display = show ? 'block' : 'none';
    }

    // Show temporary success message
    showTemporaryMessage(message) {
        // Create temporary message element
        const messageEl = document.createElement('div');
        messageEl.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: #28a745;
            color: white;
            padding: 15px 20px;
            border-radius: 8px;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
            z-index: 1001;
            font-weight: 500;
            animation: slideInRight 0.3s ease;
        `;
        messageEl.textContent = message;
        
        // Add animation keyframes if not already added
        if (!document.getElementById('message-animations')) {
            const style = document.createElement('style');
            style.id = 'message-animations';
            style.textContent = `
                @keyframes slideInRight {
                    from {
                        transform: translateX(100%);
                        opacity: 0;
                    }
                    to {
                        transform: translateX(0);
                        opacity: 1;
                    }
                }
                @keyframes slideOutRight {
                    from {
                        transform: translateX(0);
                        opacity: 1;
                    }
                    to {
                        transform: translateX(100%);
                        opacity: 0;
                    }
                }
            `;
            document.head.appendChild(style);
        }
        
        document.body.appendChild(messageEl);
        
        // Remove after 3 seconds
        setTimeout(() => {
            messageEl.style.animation = 'slideOutRight 0.3s ease';
            setTimeout(() => {
                if (messageEl.parentNode) {
                    messageEl.parentNode.removeChild(messageEl);
                }
            }, 300);
        }, 3000);
    }

    // Password strength indicator (optional enhancement)
    checkPasswordStrength(password) {
        let strength = 0;
        if (password.length >= 8) strength++;
        if (password.match(/[a-z]/)) strength++;
        if (password.match(/[A-Z]/)) strength++;
        if (password.match(/[0-9]/)) strength++;
        if (password.match(/[^a-zA-Z0-9]/)) strength++;
        return strength;
    }

    // Password Generator Methods
    generatePassword() {
        try {
            const length = parseInt(document.getElementById('password-length').value);
            const includeUppercase = document.getElementById('include-uppercase').checked;
            const includeLowercase = document.getElementById('include-lowercase').checked;
            const includeNumbers = document.getElementById('include-numbers').checked;
            const includeSymbols = document.getElementById('include-symbols').checked;

            // Validate that at least one character set is selected
            if (!includeUppercase && !includeLowercase && !includeNumbers && !includeSymbols) {
                this.showError('Please select at least one character set for password generation.');
                return;
            }

            // Build character set
            let charset = '';
            if (includeUppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
            if (includeLowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
            if (includeNumbers) charset += '0123456789';
            if (includeSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

            // Generate cryptographically secure password
            const array = new Uint8Array(length);
            crypto.getRandomValues(array);
            
            let password = '';
            for (let i = 0; i < length; i++) {
                password += charset[array[i] % charset.length];
            }

            // Ensure password contains at least one character from each selected set
            if (includeUppercase && !/[A-Z]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[A-Z]/, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
            }
            if (includeLowercase && !/[a-z]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[a-z]/, 'abcdefghijklmnopqrstuvwxyz');
            }
            if (includeNumbers && !/[0-9]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[0-9]/, '0123456789');
            }
            if (includeSymbols && !/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/, '!@#$%^&*()_+-=[]{}|;:,.<>?');
            }

            // Display generated password
            document.getElementById('generated-password').value = password;
            
            // Show success animation
            this.animatePasswordGeneration();

        } catch (error) {
            this.showError('Failed to generate password: ' + error.message);
        }
    }

    // Ensure password contains at least one character from specified set
    ensureCharacterSet(password, charset, regex, requiredChars) {
        if (regex.test(password)) return password;
        
        const randomIndex = Math.floor(Math.random() * password.length);
        const randomChar = requiredChars[Math.floor(Math.random() * requiredChars.length)];
        
        return password.substring(0, randomIndex) + randomChar + password.substring(randomIndex + 1);
    }

    // Animate password generation
    animatePasswordGeneration() {
        const btn = document.getElementById('generate-password-btn');
        const icon = btn.querySelector('i');
        
        // Add spinning animation
        icon.classList.add('fa-spin');
        btn.disabled = true;
        
        setTimeout(() => {
            icon.classList.remove('fa-spin');
            btn.disabled = false;
        }, 1000);
    }

    // Use generated password in encryption field
    useGeneratedPassword() {
        const generatedPassword = document.getElementById('generated-password').value;
        
        if (!generatedPassword.trim()) {
            this.showError('Please generate a password first.');
            return;
        }

        // Fill the encryption password field
        document.getElementById('encrypt-password').value = generatedPassword;
        
        // Clear the generated password field for security
        document.getElementById('generated-password').value = '';
        
        // Show success message
        this.showTemporaryMessage('Password applied to encryption field!');
        
        // Focus on the encryption password field
        document.getElementById('encrypt-password').focus();
    }

    // Validate character options
    validateCharacterOptions() {
        const checkboxes = document.querySelectorAll('.character-options input[type="checkbox"]');
        const checkedCount = Array.from(checkboxes).filter(cb => cb.checked).length;
        
        if (checkedCount === 0) {
            // If no options are selected, re-check at least one
            document.getElementById('include-lowercase').checked = true;
        }
    }

    // Theme Toggle Methods
    toggleTheme() {
        const currentTheme = document.documentElement.getAttribute('data-theme');
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        
        document.documentElement.setAttribute('data-theme', newTheme);
        localStorage.setItem('theme', newTheme);
        
        this.updateThemeIcon(newTheme);
    }

    updateThemeIcon(theme) {
        const icon = document.getElementById('theme-icon');
        const text = document.getElementById('theme-text');
        
        if (theme === 'dark') {
            icon.className = 'fas fa-sun';
            text.textContent = 'Light Mode';
        } else {
            icon.className = 'fas fa-moon';
            text.textContent = 'Dark Mode';
        }
    }

    initializeTheme() {
        const savedTheme = localStorage.getItem('theme');
        const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
        const theme = savedTheme || (prefersDark ? 'dark' : 'light');
        
        document.documentElement.setAttribute('data-theme', theme);
        this.updateThemeIcon(theme);
    }

    // Password Strength Methods
    updatePasswordStrength(password) {
        const strength = this.calculatePasswordStrength(password);
        const strengthBar = document.getElementById('password-strength-bar');
        const strengthText = document.getElementById('password-strength-text');
        
        // Remove existing classes
        strengthBar.className = 'strength-bar';
        strengthText.className = 'password-strength-text';
        
        if (password.length === 0) {
            strengthText.textContent = 'Enter a password';
            return;
        }
        
        const levels = ['weak', 'fair', 'good', 'strong'];
        const labels = ['Weak', 'Fair', 'Good', 'Strong'];
        
        strengthBar.classList.add(levels[strength - 1]);
        strengthText.classList.add(levels[strength - 1]);
        strengthText.textContent = labels[strength - 1];
    }

    updateFilePasswordStrength(password) {
        const strength = this.calculatePasswordStrength(password);
        const strengthBar = document.getElementById('file-password-strength-bar');
        const strengthText = document.getElementById('file-password-strength-text');
        
        if (!strengthBar || !strengthText) {
            return;
        }
        
        // Remove existing classes
        strengthBar.className = 'strength-bar';
        strengthText.className = 'password-strength-text';
        
        if (password.length === 0) {
            strengthText.textContent = 'Enter a password';
            return;
        }
        
        const levels = ['weak', 'fair', 'good', 'strong'];
        const labels = ['Weak', 'Fair', 'Good', 'Strong'];
        
        strengthBar.classList.add(levels[strength - 1]);
        strengthText.classList.add(levels[strength - 1]);
        strengthText.textContent = labels[strength - 1];
    }

    calculatePasswordStrength(password) {
        let score = 0;
        const length = password.length;
        
        // Length scoring
        if (length >= 8) score += 1;
        if (length >= 12) score += 1;
        if (length >= 16) score += 1;
        if (length >= 20) score += 1;
        
        // Character variety scoring
        if (/[a-z]/.test(password)) score += 1;
        if (/[A-Z]/.test(password)) score += 1;
        if (/[0-9]/.test(password)) score += 1;
        if (/[^a-zA-Z0-9]/.test(password)) score += 1;
        
        // Complexity bonuses
        if (password.match(/(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^a-zA-Z0-9])/)) score += 2;
        
        // Penalty for common patterns
        if (password.match(/123|abc|qwe|password|admin/i)) score -= 2;
        if (password.match(/(.)\1{2,}/)) score -= 1; // Repeated characters
        
        // Ensure score is between 1 and 4
        return Math.max(1, Math.min(4, score));
    }

    // Mode Switching Methods
    switchMode(mode) {
        // Update mode buttons
        const encryptBtn = document.getElementById('encrypt-mode-btn');
        const decryptBtn = document.getElementById('decrypt-mode-btn');
        const fileEncryptBtn = document.getElementById('file-encrypt-mode-btn');
        const fileDecryptBtn = document.getElementById('file-decrypt-mode-btn');
        
        // Remove active class from all buttons
        encryptBtn.classList.remove('active');
        decryptBtn.classList.remove('active');
        fileEncryptBtn.classList.remove('active');
        fileDecryptBtn.classList.remove('active');
        
        // Add active class to selected button
        if (mode === 'encrypt') {
            encryptBtn.classList.add('active');
        } else if (mode === 'decrypt') {
            decryptBtn.classList.add('active');
        } else if (mode === 'file-encrypt') {
            fileEncryptBtn.classList.add('active');
        } else if (mode === 'file-decrypt') {
            fileDecryptBtn.classList.add('active');
        }

        // Update sections
        const encryptSection = document.getElementById('encryption-section');
        const decryptSection = document.getElementById('decryption-section');
        const fileEncryptSection = document.getElementById('file-encrypt-section');
        const fileDecryptSection = document.getElementById('file-decrypt-section');
        
        // Remove active class from all sections
        encryptSection.classList.remove('active');
        decryptSection.classList.remove('active');
        fileEncryptSection.classList.remove('active');
        fileDecryptSection.classList.remove('active');
        
        // Add active class to selected section
        if (mode === 'encrypt') {
            encryptSection.classList.add('active');
        } else if (mode === 'decrypt') {
            decryptSection.classList.add('active');
        } else if (mode === 'file-encrypt') {
            fileEncryptSection.classList.add('active');
            this.attachFileEncryptEventListeners();
            // Initialize password strength indicator
            const filePassword = document.getElementById('file-password').value;
            this.updateFilePasswordStrength(filePassword);
        } else if (mode === 'file-decrypt') {
            fileDecryptSection.classList.add('active');
            this.attachFileDecryptEventListeners();
        }

        // Clear any existing results when switching modes
        this.clearResults();
    }

    attachFileEncryptEventListeners() {
        // Password input listener (for button updates only, strength indicator is handled in initialization)
        const passwordInput = document.getElementById('file-password');
        if (passwordInput && !passwordInput.hasAttribute('data-listener-attached')) {
            passwordInput.addEventListener('input', (e) => {
                this.updateFileButtons();
            });
            passwordInput.setAttribute('data-listener-attached', 'true');
        }

        // File input listeners
        const browseBtn = document.getElementById('browse-files-btn');
        const fileInput = document.getElementById('file-input');
        
        if (browseBtn && fileInput && !browseBtn.hasAttribute('data-listener-attached')) {
            browseBtn.addEventListener('click', () => {
                fileInput.click();
            });

            fileInput.addEventListener('change', (e) => {
                this.handleFileSelection(e.target.files);
            });
            
            browseBtn.setAttribute('data-listener-attached', 'true');
        }

        // Drag and drop
        const dropZone = document.getElementById('file-drop-zone');
        if (dropZone && !dropZone.hasAttribute('data-listener-attached')) {
            dropZone.addEventListener('dragover', (e) => {
                e.preventDefault();
                dropZone.classList.add('dragover');
            });

            dropZone.addEventListener('dragleave', () => {
                dropZone.classList.remove('dragover');
            });

            dropZone.addEventListener('drop', (e) => {
                e.preventDefault();
                dropZone.classList.remove('dragover');
                this.handleFileSelection(e.dataTransfer.files);
            });
            
            dropZone.setAttribute('data-listener-attached', 'true');
        }

        // Encrypt button
        const encryptBtn = document.getElementById('encrypt-files-btn');
        if (encryptBtn && !encryptBtn.hasAttribute('data-listener-attached')) {
            encryptBtn.addEventListener('click', () => {
                this.encryptFiles();
            });
            encryptBtn.setAttribute('data-listener-attached', 'true');
        }

        // Password generator buttons
        const generateBtn = document.getElementById('generate-file-password-btn');
        if (generateBtn && !generateBtn.hasAttribute('data-listener-attached')) {
            generateBtn.addEventListener('click', () => {
                this.generateFilePassword();
            });
            generateBtn.setAttribute('data-listener-attached', 'true');
        }

        const copyBtn = document.getElementById('copy-generated-file-password');
        if (copyBtn && !copyBtn.hasAttribute('data-listener-attached')) {
            copyBtn.addEventListener('click', () => {
                this.copyToClipboard('generated-file-password', 'Generated password copied to clipboard!');
            });
            copyBtn.setAttribute('data-listener-attached', 'true');
        }

        const useBtn = document.getElementById('use-generated-file-password');
        if (useBtn && !useBtn.hasAttribute('data-listener-attached')) {
            useBtn.addEventListener('click', () => {
                this.useGeneratedFilePassword();
            });
            useBtn.setAttribute('data-listener-attached', 'true');
        }
    }

    attachFileDecryptEventListeners() {
        // Browse button
        const browseEncryptedBtn = document.getElementById('browse-encrypted-files-btn');
        const encryptedFileInput = document.getElementById('encrypted-file-input');
        
        if (browseEncryptedBtn && encryptedFileInput && !browseEncryptedBtn.hasAttribute('data-listener-attached')) {
            browseEncryptedBtn.addEventListener('click', () => {
                encryptedFileInput.click();
            });

            encryptedFileInput.addEventListener('change', (e) => {
                this.handleEncryptedFileSelection(e.target.files);
            });
            
            browseEncryptedBtn.setAttribute('data-listener-attached', 'true');
        }

        // Drag and drop
        const encryptedDropZone = document.getElementById('encrypted-file-drop-zone');
        
        if (encryptedDropZone && !encryptedDropZone.hasAttribute('data-listener-attached')) {
            encryptedDropZone.addEventListener('dragover', (e) => {
                e.preventDefault();
                encryptedDropZone.classList.add('dragover');
            });

            encryptedDropZone.addEventListener('dragleave', () => {
                encryptedDropZone.classList.remove('dragover');
            });

            encryptedDropZone.addEventListener('drop', (e) => {
                e.preventDefault();
                encryptedDropZone.classList.remove('dragover');
                this.handleEncryptedFileSelection(e.dataTransfer.files);
            });
            
            encryptedDropZone.setAttribute('data-listener-attached', 'true');
        }

        // Decrypt button
        const decryptBtn = document.getElementById('decrypt-encrypted-files-btn');
        if (decryptBtn && !decryptBtn.hasAttribute('data-listener-attached')) {
            decryptBtn.addEventListener('click', () => {
                this.decryptEncryptedFiles();
            });
            decryptBtn.setAttribute('data-listener-attached', 'true');
        }

        // Password input
        const passwordInput = document.getElementById('encrypted-file-password');
        if (passwordInput && !passwordInput.hasAttribute('data-listener-attached')) {
            passwordInput.addEventListener('input', () => {
                this.updateEncryptedFileButtons();
            });
            passwordInput.setAttribute('data-listener-attached', 'true');
        }
    }

    clearResults() {
        // Clear encrypted result
        const encryptedResult = document.getElementById('encrypted-result');
        const encryptedText = document.getElementById('encrypted-text');
        if (encryptedResult && encryptedText) {
            encryptedResult.style.display = 'none';
            encryptedText.value = '';
        }

        // Clear decrypted result
        const decryptedResult = document.getElementById('decrypted-result');
        const decryptedText = document.getElementById('decrypted-text');
        if (decryptedResult && decryptedText) {
            decryptedResult.style.display = 'none';
            decryptedText.value = '';
        }

        // Clear input fields
        const encryptText = document.getElementById('encrypt-text');
        const encryptPassword = document.getElementById('encrypt-password');
        const decryptText = document.getElementById('decrypt-text');
        const decryptPassword = document.getElementById('decrypt-password');

        if (encryptText) encryptText.value = '';
        if (encryptPassword) encryptPassword.value = '';
        if (decryptText) decryptText.value = '';
        if (decryptPassword) decryptPassword.value = '';

        // Reset password strength indicator
        this.updatePasswordStrength('');

        // Clear file selection
        this.clearFileSelection();
        
        // Clear encrypted file selection
        this.clearEncryptedFileSelection();
    }

    // File Encryption Methods
    selectedFiles = [];

    handleFileSelection(files) {
        this.selectedFiles = Array.from(files);
        this.displaySelectedFiles();
        this.updateFileButtons();
    }

    displaySelectedFiles() {
        const container = document.getElementById('selected-files');
        const fileList = document.getElementById('file-list');
        
        if (this.selectedFiles.length === 0) {
            container.style.display = 'none';
            return;
        }

        container.style.display = 'block';
        fileList.innerHTML = '';

        this.selectedFiles.forEach((file, index) => {
            const fileItem = document.createElement('div');
            fileItem.className = 'file-item';
            
            const fileIcon = this.getFileIcon(file.type);
            const fileSize = this.formatFileSize(file.size);
            
            fileItem.innerHTML = `
                <div class="file-info">
                    <i class="file-icon ${fileIcon}"></i>
                    <div class="file-details">
                        <h5>${file.name}</h5>
                        <p>${fileSize} • ${file.type || 'Unknown type'}</p>
                    </div>
                </div>
                <button class="remove-file-btn" onclick="app.removeFile(${index})">
                    <i class="fas fa-times"></i>
                </button>
            `;
            
            fileList.appendChild(fileItem);
        });
    }

    getFileIcon(fileType) {
        if (fileType.startsWith('image/')) return 'fas fa-image';
        if (fileType.startsWith('video/')) return 'fas fa-video';
        if (fileType.startsWith('audio/')) return 'fas fa-music';
        if (fileType.includes('pdf')) return 'fas fa-file-pdf';
        if (fileType.includes('word')) return 'fas fa-file-word';
        if (fileType.includes('excel') || fileType.includes('spreadsheet')) return 'fas fa-file-excel';
        if (fileType.includes('zip') || fileType.includes('rar')) return 'fas fa-file-archive';
        return 'fas fa-file';
    }

    formatFileSize(bytes) {
        if (bytes === 0) return '0 Bytes';
        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    }

    removeFile(index) {
        this.selectedFiles.splice(index, 1);
        this.displaySelectedFiles();
        this.updateFileButtons();
    }

    clearFileSelection() {
        this.selectedFiles = [];
        this.displaySelectedFiles();
        this.updateFileButtons();
        document.getElementById('file-input').value = '';
        document.getElementById('file-results').style.display = 'none';
    }

    updateFileButtons() {
        const encryptBtn = document.getElementById('encrypt-files-btn');
        const decryptBtn = document.getElementById('decrypt-files-btn');
        const password = document.getElementById('file-password').value;
        
        const hasFiles = this.selectedFiles.length > 0;
        const hasPassword = password.trim().length >= 8;
        
        encryptBtn.disabled = !hasFiles || !hasPassword;
        decryptBtn.disabled = !hasFiles || !hasPassword;
    }

    clearEncryptedFileSelection() {
        this.selectedEncryptedFiles = [];
        document.getElementById('encrypted-file-input').value = '';
        document.getElementById('encrypted-file-password').value = '';
        this.displaySelectedEncryptedFiles();
        this.updateEncryptedFileButtons();
    }

    async encryptFiles() {
        const password = document.getElementById('file-password').value;
        
        if (!password.trim()) {
            this.showError('Please enter a password');
            return;
        }
        
        if (password.length < 8) {
            this.showError('Password must be at least 8 characters long');
            return;
        }

        if (this.selectedFiles.length === 0) {
            this.showError('Please select files to encrypt');
            return;
        }

        this.showLoading(true);
        
        try {
            const encryptedFiles = [];
            
            for (const file of this.selectedFiles) {
                const arrayBuffer = await file.arrayBuffer();
                const encryptedData = await this.encryptArrayBuffer(arrayBuffer, password);
                encryptedFiles.push({
                    name: file.name + '.encrypted',
                    data: encryptedData,
                    originalSize: file.size,
                    type: file.type
                });
            }
            
            this.showEncryptedFiles(encryptedFiles);
            this.showLoading(false);
            
        } catch (error) {
            this.showLoading(false);
            this.showError('Failed to encrypt files: ' + error.message);
        }
    }

    async decryptFiles() {
        const password = document.getElementById('file-password').value;
        
        if (!password.trim()) {
            this.showError('Please enter a password');
            return;
        }

        if (this.selectedFiles.length === 0) {
            this.showError('Please select encrypted files to decrypt');
            return;
        }

        this.showLoading(true);
        
        try {
            const decryptedFiles = [];
            
            for (const file of this.selectedFiles) {
                const arrayBuffer = await file.arrayBuffer();
                const decryptedData = await this.decryptArrayBuffer(arrayBuffer, password);
                
                // Remove .encrypted extension if present
                let originalName = file.name;
                if (originalName.endsWith('.encrypted')) {
                    originalName = originalName.slice(0, -10);
                }
                
                decryptedFiles.push({
                    name: originalName,
                    data: decryptedData,
                    originalSize: file.size,
                    type: this.detectFileType(originalName)
                });
            }
            
            this.showDecryptedFiles(decryptedFiles);
            this.showLoading(false);
            
        } catch (error) {
            this.showLoading(false);
            this.showError('Failed to decrypt files: ' + error.message);
        }
    }

    async encryptArrayBuffer(arrayBuffer, password) {
        // Generate salt and IV
        const salt = this.generateSalt();
        const iv = this.generateIV();
        
        // Derive encryption key
        const key = await this.deriveKey(password, salt);
        
        // Encrypt using AES-256-GCM
        const encryptedData = await crypto.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv: iv
            },
            key,
            arrayBuffer
        );

        // Combine salt, IV, and encrypted data
        const combined = new Uint8Array(salt.length + iv.length + encryptedData.byteLength);
        combined.set(salt, 0);
        combined.set(iv, salt.length);
        combined.set(new Uint8Array(encryptedData), salt.length + iv.length);

        return combined.buffer;
    }

    async decryptArrayBuffer(arrayBuffer, password) {
        try {
            const combined = new Uint8Array(arrayBuffer);
            
            // Check if the file is too small to contain valid encrypted data
            if (combined.length < 28) {
                throw new Error('File is too small to be a valid encrypted file');
            }
            
            // Extract salt, IV, and encrypted data
            const salt = combined.slice(0, 16);
            const iv = combined.slice(16, 28);
            const encryptedData = combined.slice(28);
            
            // Derive decryption key
            const key = await this.deriveKey(password, salt);
            
            // Decrypt using AES-256-GCM
            const decryptedData = await crypto.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv: iv
                },
                key,
                encryptedData
            );

            return decryptedData;
        } catch (error) {
            // Handle specific decryption errors
            if (error.name === 'OperationError') {
                throw new Error('Failed to decrypt. Please check your password and file format.');
            } else if (error.name === 'InvalidAccessError') {
                throw new Error('Invalid encrypted file format.');
            } else {
                throw new Error('Decryption failed: ' + error.message);
            }
        }
    }

    detectFileType(filename) {
        const extension = filename.split('.').pop().toLowerCase();
        const typeMap = {
            'jpg': 'image/jpeg',
            'jpeg': 'image/jpeg',
            'png': 'image/png',
            'gif': 'image/gif',
            'pdf': 'application/pdf',
            'txt': 'text/plain',
            'doc': 'application/msword',
            'docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'mp4': 'video/mp4',
            'mp3': 'audio/mpeg'
        };
        return typeMap[extension] || 'application/octet-stream';
    }

    showEncryptedFiles(files) {
        const container = document.getElementById('file-results');
        const downloadLinks = document.getElementById('download-links');
        
        container.style.display = 'block';
        downloadLinks.innerHTML = '';
        
        files.forEach((file, index) => {
            const linkItem = document.createElement('div');
            linkItem.className = 'download-link';
            linkItem.innerHTML = `
                <div class="download-info">
                    <i class="fas fa-file-shield"></i>
                    <span>${file.name}</span>
                    <small>(${this.formatFileSize(file.data.byteLength)})</small>
                </div>
            `;
            
            const downloadBtn = document.createElement('button');
            downloadBtn.type = 'button';
            downloadBtn.className = 'download-btn';
            downloadBtn.innerHTML = '<i class="fas fa-download"></i> Download';
            
            // Add click handler that triggers download immediately
            downloadBtn.addEventListener('click', () => {
                this.downloadFile(file.data, file.name);
            });
            
            linkItem.appendChild(downloadBtn);
            downloadLinks.appendChild(linkItem);
        });
    }

    showDecryptedFiles(files) {
        const container = document.getElementById('file-results');
        const downloadLinks = document.getElementById('download-links');
        
        container.style.display = 'block';
        downloadLinks.innerHTML = '';
        
        files.forEach((file, index) => {
            const link = this.createDownloadLink(file.data, file.name, 'Decrypted');
            downloadLinks.appendChild(link);
        });
    }

    createDownloadLink(data, filename, type) {
        const blob = new Blob([data]);
        const url = URL.createObjectURL(blob);
        
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        link.className = 'download-link';
        
        link.innerHTML = `
            <div class="download-info">
                <i class="fas fa-download"></i>
                <div class="download-details">
                    <h5>${filename}</h5>
                    <p>${type} file ready for download</p>
                </div>
            </div>
            <button class="download-btn" onclick="this.parentElement.click()">
                Download
            </button>
        `;
        
        // Clean up URL after download
        link.addEventListener('click', () => {
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        });
        
        return link;
    }

    downloadFile(data, filename) {
        const blob = new Blob([data]);
        const url = URL.createObjectURL(blob);
        
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        link.style.display = 'none';
        
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        
        // Clean up the URL after a short delay
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    // File Password Generator Methods
    generateFilePassword() {
        try {
            const lengthEl = document.getElementById('file-password-length');
            const uppercaseEl = document.getElementById('file-include-uppercase');
            const lowercaseEl = document.getElementById('file-include-lowercase');
            const numbersEl = document.getElementById('file-include-numbers');
            const symbolsEl = document.getElementById('file-include-symbols');
            
            const length = parseInt(lengthEl.value);
            const includeUppercase = uppercaseEl.checked;
            const includeLowercase = lowercaseEl.checked;
            const includeNumbers = numbersEl.checked;
            const includeSymbols = symbolsEl.checked;

            // Validate that at least one character set is selected
            if (!includeUppercase && !includeLowercase && !includeNumbers && !includeSymbols) {
                this.showError('Please select at least one character set for password generation.');
                return;
            }

            // Build character set
            let charset = '';
            if (includeUppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
            if (includeLowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
            if (includeNumbers) charset += '0123456789';
            if (includeSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

            // Generate cryptographically secure password
            const array = new Uint8Array(length);
            crypto.getRandomValues(array);
            
            let password = '';
            for (let i = 0; i < length; i++) {
                password += charset[array[i] % charset.length];
            }

            // Ensure password contains at least one character from each selected set
            if (includeUppercase && !/[A-Z]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[A-Z]/, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
            }
            if (includeLowercase && !/[a-z]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[a-z]/, 'abcdefghijklmnopqrstuvwxyz');
            }
            if (includeNumbers && !/[0-9]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[0-9]/, '0123456789');
            }
            if (includeSymbols && !/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/.test(password)) {
                password = this.ensureCharacterSet(password, charset, /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/, '!@#$%^&*()_+-=[]{}|;:,.<>?');
            }

            // Display generated password
            document.getElementById('generated-file-password').value = password;
            
            // Show success animation
            this.animateFilePasswordGeneration();

        } catch (error) {
            this.showError('Failed to generate password: ' + error.message);
        }
    }

    // Animate file password generation
    animateFilePasswordGeneration() {
        const btn = document.getElementById('generate-file-password-btn');
        const icon = btn.querySelector('i');
        
        // Add spinning animation
        icon.classList.add('fa-spin');
        btn.disabled = true;
        
        setTimeout(() => {
            icon.classList.remove('fa-spin');
            btn.disabled = false;
        }, 1000);
    }

    // Use generated file password in file encryption field
    useGeneratedFilePassword() {
        const generatedPassword = document.getElementById('generated-file-password').value;
        
        if (!generatedPassword.trim()) {
            this.showError('Please generate a password first.');
            return;
        }

        // Fill the file encryption password field
        document.getElementById('file-password').value = generatedPassword;
        
        // Clear the generated password field for security
        document.getElementById('generated-file-password').value = '';
        
        // Update password strength indicator
        this.updateFilePasswordStrength(generatedPassword);
        
        // Show success message
        this.showTemporaryMessage('Password applied to file encryption field!');
        
        // Focus on the file encryption password field
        document.getElementById('file-password').focus();
        
        // Update file buttons state
        this.updateFileButtons();
    }

    // Validate file character options
    validateFileCharacterOptions() {
        const checkboxes = document.querySelectorAll('#file-section .character-options input[type="checkbox"]');
        const checkedCount = Array.from(checkboxes).filter(cb => cb.checked).length;
        
        if (checkedCount === 0) {
            // If no options are selected, re-check at least one
            document.getElementById('file-include-lowercase').checked = true;
        }
    }

    // Encrypted File Handling Methods
    handleEncryptedFileSelection(files) {
        // Filter for .encrypted files only
        const encryptedFiles = Array.from(files).filter(file => 
            file.name.toLowerCase().endsWith('.encrypted')
        );

        if (encryptedFiles.length === 0) {
            this.showError('Please select .encrypted files only.');
            return;
        }

        // Add new files to selection
        this.selectedEncryptedFiles = [...this.selectedEncryptedFiles, ...encryptedFiles];
        
        this.displaySelectedEncryptedFiles();
        this.updateEncryptedFileButtons();
    }

    displaySelectedEncryptedFiles() {
        const container = document.getElementById('selected-encrypted-files');
        const fileList = document.getElementById('encrypted-file-list');
        
        if (!container || !fileList) {
            return;
        }
        
        if (this.selectedEncryptedFiles.length === 0) {
            container.style.display = 'none';
            return;
        }

        container.style.display = 'block';
        fileList.innerHTML = '';

        this.selectedEncryptedFiles.forEach((file, index) => {
            const fileItem = document.createElement('div');
            fileItem.className = 'file-item';
            fileItem.innerHTML = `
                <div class="file-info">
                    <i class="fas fa-file-shield file-icon"></i>
                    <div class="file-details">
                        <h5>${file.name}</h5>
                        <p>${this.formatFileSize(file.size)} • Encrypted file</p>
                    </div>
                </div>
                <button type="button" class="remove-file-btn" onclick="window.app.removeEncryptedFile(${index})" title="Remove file">
                    <i class="fas fa-times"></i>
                </button>
            `;
            fileList.appendChild(fileItem);
        });
    }

    removeEncryptedFile(index) {
        this.selectedEncryptedFiles.splice(index, 1);
        this.displaySelectedEncryptedFiles();
        this.updateEncryptedFileButtons();
    }

    updateEncryptedFileButtons() {
        const hasFiles = this.selectedEncryptedFiles.length > 0;
        const hasPassword = document.getElementById('encrypted-file-password').value.trim().length > 0;
        
        document.getElementById('decrypt-encrypted-files-btn').disabled = !(hasFiles && hasPassword);
    }

    async decryptEncryptedFiles() {
        const password = document.getElementById('encrypted-file-password').value.trim();
        
        if (!password) {
            this.showError('Please enter the decryption password.');
            return;
        }

        if (this.selectedEncryptedFiles.length === 0) {
            this.showError('Please select encrypted files to decrypt.');
            return;
        }

        try {
            this.showLoading(true);

            const decryptedFiles = [];
            let successCount = 0;
            let errorCount = 0;

            for (const file of this.selectedEncryptedFiles) {
                try {
                    const arrayBuffer = await file.arrayBuffer();
                    const decryptedData = await this.decryptArrayBuffer(arrayBuffer, password);
                    
                    // Create new file with original name (remove .encrypted extension)
                    const originalName = file.name.replace(/\.encrypted$/i, '');
                    const fileType = this.detectFileType(originalName);
                    const decryptedFile = new Blob([decryptedData], { type: fileType });
                    
                    decryptedFiles.push({
                        name: originalName,
                        data: decryptedFile,
                        size: decryptedFile.size
                    });
                    
                    successCount++;
                } catch (error) {
                    console.error(`Failed to decrypt ${file.name}:`, error);
                    errorCount++;
                }
            }

            this.showLoading(false);

            if (successCount > 0) {
                this.showDecryptedFiles(decryptedFiles);
                
                if (errorCount > 0) {
                    this.showError(`${errorCount} file(s) failed to decrypt. Please check the password and file format.`);
                } else {
                    this.showTemporaryMessage(`Successfully decrypted ${successCount} file(s)!`);
                }
            } else {
                this.showError('Failed to decrypt any files. Please check the password and file format.');
            }

        } catch (error) {
            this.showLoading(false);
            this.showError('Decryption failed: ' + error.message);
        }
    }

    showDecryptedFiles(files) {
        const resultsContainer = document.getElementById('file-decrypt-results');
        const downloadLinks = document.getElementById('file-decrypt-download-links');
        
        // Update results header for decryption
        const resultHeader = resultsContainer.querySelector('.result-header');
        resultHeader.innerHTML = `
            <i class="fas fa-unlock-alt success-icon"></i>
            <span>Files decrypted successfully</span>
        `;

        downloadLinks.innerHTML = '';
        
        files.forEach(file => {
            const linkItem = document.createElement('div');
            linkItem.className = 'download-link';
            linkItem.innerHTML = `
                <div class="download-info">
                    <i class="fas fa-file-download"></i>
                    <span>${file.name}</span>
                    <small>(${this.formatFileSize(file.size)})</small>
                </div>
            `;
            
            const downloadBtn = document.createElement('button');
            downloadBtn.type = 'button';
            downloadBtn.className = 'download-btn';
            downloadBtn.innerHTML = '<i class="fas fa-download"></i> Download';
            
            // Add click handler that triggers download immediately
            downloadBtn.addEventListener('click', () => {
                this.downloadFile(file.data, file.name);
            });
            
            linkItem.appendChild(downloadBtn);
            downloadLinks.appendChild(linkItem);
        });

        resultsContainer.style.display = 'block';
        resultsContainer.scrollIntoView({ behavior: 'smooth' });
        
        // Clear the encrypted file selection
        this.clearEncryptedFileSelection();
    }
}

// Toggle password visibility
function togglePassword(inputId) {
    const input = document.getElementById(inputId);
    const button = input.nextElementSibling;
    const icon = button.querySelector('i');
    
    if (input.type === 'password') {
        input.type = 'text';
        icon.classList.remove('fa-eye');
        icon.classList.add('fa-eye-slash');
    } else {
        input.type = 'password';
        icon.classList.remove('fa-eye-slash');
        icon.classList.add('fa-eye');
    }
}

// Initialize the application when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.app = new MilitaryEncryption();
    
    // Initialize theme
    window.app.initializeTheme();
    
    // Check if Web Crypto API is supported
    if (!window.crypto || !window.crypto.subtle) {
        const errorMessage = 'This browser does not support the Web Crypto API. Please use a modern browser like Chrome, Firefox, Safari, or Edge.';
        document.getElementById('error-message').textContent = errorMessage;
        document.getElementById('error-modal').style.display = 'block';
    }
});

// Add some additional security measures
// Clear sensitive data from memory when possible
window.addEventListener('beforeunload', () => {
    // Clear password fields
    const passwordFields = document.querySelectorAll('input[type="password"]');
    passwordFields.forEach(field => {
        field.value = '';
    });
});

// Prevent right-click context menu on sensitive areas (optional)
document.addEventListener('contextmenu', (e) => {
    if (e.target.tagName === 'TEXTAREA' || e.target.tagName === 'INPUT') {
        e.preventDefault();
    }
});

// Console warning about security
console.log('%c⚠️ SECURITY WARNING', 'color: red; font-size: 20px; font-weight: bold;');
console.log('%cThis is a browser feature intended for developers. Do not paste any code here that you do not understand, as it could compromise your security.', 'color: red; font-size: 14px;');
