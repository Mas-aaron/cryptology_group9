import numpy as np
import json
import os
from typing import Dict, List, Tuple, Any

class EnhancedLWE:
    """
    Enhanced LWE Cryptosystem with user interaction and message storage
    """
    
    def __init__(self, n: int = 8, m: int = 16, q: int = 127, error_range: Tuple[int, int] = (-2, 2)):
        """
        Initialize LWE parameters
        
        Args:
            n: Dimension of secret vector
            m: Number of samples in public key
            q: Modulus
            error_range: Range for small error values
        """
        self.n = n
        self.m = m
        self.q = q
        self.error_range = error_range
        self.public_key = None
        self.secret_key = None
        self.encrypted_messages = {}
        self.storage_file = "lwe_messages.json"
        self.load_messages()
        
    def load_messages(self):
        """Load stored messages from JSON file"""
        try:
            if os.path.exists(self.storage_file):
                with open(self.storage_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    # Convert back to numpy arrays
                    for msg_id, msg_data in data.items():
                        ciphertexts = []
                        for ct_data in msg_data['ciphertexts']:
                            u = np.array(ct_data['u'])
                            v = ct_data['v']
                            ciphertexts.append((u, v))
                        self.encrypted_messages[msg_id] = {
                            'ciphertexts': ciphertexts,
                            'original_length': msg_data['original_length'],
                            'original_message': msg_data.get('original_message', '')
                        }
                print(f"✅ Loaded {len(self.encrypted_messages)} stored messages from {self.storage_file}")
        except Exception as e:
            print(f"❌ Error loading messages: {e}")
            self.encrypted_messages = {}
    
    def save_messages(self):
        """Save messages to JSON file"""
        try:
            # Convert numpy arrays to lists for JSON serialization
            save_data = {}
            for msg_id, msg_data in self.encrypted_messages.items():
                ciphertexts_serialized = []
                for u, v in msg_data['ciphertexts']:
                    ciphertexts_serialized.append({
                        'u': u.tolist(),
                        'v': int(v)
                    })
                save_data[msg_id] = {
                    'ciphertexts': ciphertexts_serialized,
                    'original_length': msg_data['original_length'],
                    'original_message': msg_data.get('original_message', '')
                }
            
            with open(self.storage_file, 'w', encoding='utf-8') as f:
                json.dump(save_data, f, indent=2, ensure_ascii=False)
            print(f"✅ Saved {len(self.encrypted_messages)} messages to {self.storage_file}")
        except Exception as e:
            print(f"❌ Error saving messages: {e}")
    
    def key_generation(self) -> Tuple[Tuple[np.ndarray, np.ndarray], np.ndarray]:
        """Generate public and private keys"""
        print("🔑 Generating keys...")
        # Public matrix A (m x n)
        A = np.random.randint(0, self.q, size=(self.m, self.n))
        
        # Secret key s (n x 1)
        s = np.random.randint(0, self.q, size=(self.n,))
        
        # Small error vector e (m x 1)
        e = np.random.randint(self.error_range[0], self.error_range[1] + 1, size=(self.m,))
        
        # Public key: (A, b = A*s + e)
        b = (np.dot(A, s) + e) % self.q
        
        self.public_key = (A, b)
        self.secret_key = s
        
        print("✅ Keys generated successfully!")
        print(f"   Public key size: A[{A.shape}], b[{b.shape}]")
        print(f"   Secret key size: s[{s.shape}]")
        return self.public_key, self.secret_key
    
    def text_to_bits(self, text: str) -> List[int]:
        """Convert text to list of bits using UTF-8 encoding"""
        # Encode to bytes first, then convert to bits
        byte_string = text.encode('utf-8')
        binary_string = ''.join(format(byte, '08b') for byte in byte_string)
        return [int(bit) for bit in binary_string]
    
    def bits_to_text(self, bits: List[int]) -> str:
        """Convert list of bits back to text using UTF-8 decoding"""
        try:
            # Convert bits to bytes
            binary_string = ''.join(str(bit) for bit in bits)
            
            # Ensure length is multiple of 8
            if len(binary_string) % 8 != 0:
                # Pad with zeros if necessary
                binary_string = binary_string.ljust((len(binary_string) + 7) // 8 * 8, '0')
            
            # Convert to bytes
            byte_array = bytearray()
            for i in range(0, len(binary_string), 8):
                byte_str = binary_string[i:i+8]
                if len(byte_str) == 8:
                    byte_val = int(byte_str, 2)
                    byte_array.append(byte_val)
            
            # Decode using UTF-8
            return byte_array.decode('utf-8', errors='replace')
            
        except Exception as e:
            print(f"❌ Error converting bits to text: {e}")
            # Return raw bits as fallback
            return f"BIT_SEQUENCE:{binary_string}"
    
    def encrypt_message(self, message: str, message_id: str = None) -> List[Tuple[np.ndarray, int]]:
        """
        Encrypt a text message
        
        Args:
            message: Text message to encrypt
            message_id: Optional ID for storing the message
            
        Returns:
            List of ciphertexts (each bit encrypted separately)
        """
        if self.public_key is None:
            raise ValueError("Keys not generated. Call key_generation() first.")
        
        print(f"🔒 Encrypting message...")
        
        # Convert message to bits
        message_bits = self.text_to_bits(message)
        print(f"   Message converted to {len(message_bits)} bits")
        
        ciphertexts = []
        
        # Encrypt each bit
        for i, bit in enumerate(message_bits):
            ciphertext = self.encrypt_bit(bit)
            ciphertexts.append(ciphertext)
            if (i + 1) % 20 == 0:  # Progress indicator
                print(f"   Encrypted {i + 1}/{len(message_bits)} bits...")
        
        # Store if message_id provided
        if message_id:
            self.encrypted_messages[message_id] = {
                'ciphertexts': ciphertexts,
                'original_length': len(message),
                'original_message': message  # Store original for verification
            }
            self.save_messages()
        
        print(f"✅ Message encrypted successfully! ({len(ciphertexts)} ciphertexts generated)")
        return ciphertexts
    
    def encrypt_bit(self, bit: int) -> Tuple[np.ndarray, int]:
        """Encrypt a single bit"""
        A, b = self.public_key
        
        # Random binary vector for encryption
        r = np.random.randint(0, 2, size=(self.m,))
        
        # Ciphertext components
        u = np.dot(r, A) % self.q
        v = (np.dot(r, b) + bit * (self.q // 2)) % self.q
        
        return (u, v)
    
    def decrypt_message_with_bits(self, ciphertexts: List[Tuple[np.ndarray, int]]) -> Tuple[str, List[int]]:
        """
        Decrypt ciphertexts back to text message and return bits
        
        Returns:
            Tuple of (decrypted_text, decrypted_bits)
        """
        if self.secret_key is None:
            raise ValueError("Secret key not available.")
        
        print("🔓 Decrypting message...")
        decrypted_bits = []
        
        # Decrypt each ciphertext
        for i, ciphertext in enumerate(ciphertexts):
            bit = self.decrypt_bit(ciphertext)
            decrypted_bits.append(bit)
            if (i + 1) % 20 == 0:  # Progress indicator
                print(f"   Decrypted {i + 1}/{len(ciphertexts)} bits...")
        
        # Convert bits back to text
        decrypted_text = self.bits_to_text(decrypted_bits)
        
        print(f"✅ Decryption complete!")
        print(f"   Decrypted {len(decrypted_bits)} bits")
        
        return decrypted_text, decrypted_bits
    
    def decrypt_message(self, ciphertexts: List[Tuple[np.ndarray, int]]) -> str:
        """Decrypt ciphertexts back to text message (backward compatibility)"""
        decrypted_text, _ = self.decrypt_message_with_bits(ciphertexts)
        return decrypted_text
    
    def decrypt_bit(self, ciphertext: Tuple[np.ndarray, int]) -> int:
        """Decrypt a single ciphertext bit"""
        u, v = ciphertext
        
        # Compute approximation
        approximation = (v - np.dot(u, self.secret_key)) % self.q
        
        # Decode based on distance from 0 or q/2
        if approximation < self.q // 4 or approximation > 3 * self.q // 4:
            return 0
        else:
            return 1
    
    def get_stored_message(self, message_id: str) -> List[Tuple[np.ndarray, int]]:
        """Retrieve stored encrypted message by ID"""
        if message_id not in self.encrypted_messages:
            raise ValueError(f"Message ID '{message_id}' not found.")
        return self.encrypted_messages[message_id]['ciphertexts']
    
    def list_stored_messages(self) -> List[str]:
        """List all stored message IDs"""
        return list(self.encrypted_messages.keys())
    
    def get_stored_message_info(self, message_id: str) -> Dict[str, Any]:
        """Get complete information about a stored message"""
        if message_id not in self.encrypted_messages:
            raise ValueError(f"Message ID '{message_id}' not found.")
        return self.encrypted_messages[message_id]
    
    def delete_stored_message(self, message_id: str) -> bool:
        """Delete stored message by ID"""
        if message_id in self.encrypted_messages:
            del self.encrypted_messages[message_id]
            self.save_messages()
            return True
        return False
    
    def export_message_to_file(self, message_id: str, filename: str = None) -> str:
        """Export a specific message to a JSON file"""
        if not filename:
            filename = f"lwe_export_{message_id}.json"
        
        if message_id not in self.encrypted_messages:
            raise ValueError(f"Message ID '{message_id}' not found.")
        
        message_data = self.encrypted_messages[message_id]
        ciphertexts = message_data['ciphertexts']
        
        export_data = {
            'message_id': message_id,
            'original_message': message_data.get('original_message', ''),
            'original_length': message_data['original_length'],
            'ciphertexts': [],
            'parameters': {
                'n': self.n,
                'm': self.m,
                'q': self.q,
                'error_range': self.error_range
            }
        }
        
        for u, v in ciphertexts:
            export_data['ciphertexts'].append({
                'u': u.tolist(),
                'v': int(v)
            })
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)
        
        return filename
    
    def import_message_from_file(self, filename: str) -> str:
        """Import a message from JSON file"""
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                import_data = json.load(f)
            
            message_id = import_data['message_id']
            ciphertexts = []
            
            for ct_data in import_data['ciphertexts']:
                u = np.array(ct_data['u'])
                v = ct_data['v']
                ciphertexts.append((u, v))
            
            self.encrypted_messages[message_id] = {
                'ciphertexts': ciphertexts,
                'original_length': import_data['original_length'],
                'original_message': import_data.get('original_message', '')
            }
            
            self.save_messages()
            return message_id
            
        except Exception as e:
            raise ValueError(f"Error importing file: {e}")
    
    def export_encrypted_message(self, ciphertexts: List[Tuple[np.ndarray, int]]) -> str:
        """Export ciphertexts to a JSON string for display"""
        serialized = []
        for u, v in ciphertexts:
            serialized.append({
                'u': u.tolist(),
                'v': int(v)
            })
        return json.dumps(serialized, indent=2)
    
    def display_system_info(self):
        """Display current system configuration"""
        print("\n" + "="*50)
        print("LWE CRYPTOSYSTEM INFORMATION")
        print("="*50)
        print(f"Dimension (n): {self.n}")
        print(f"Samples (m): {self.m}")
        print(f"Modulus (q): {self.q}")
        print(f"Error range: {self.error_range}")
        print(f"Keys generated: {self.public_key is not None}")
        print(f"Stored messages: {len(self.encrypted_messages)}")
        print(f"Storage file: {self.storage_file}")
        if self.encrypted_messages:
            print("Message IDs:", ", ".join(self.encrypted_messages.keys()))
        print("="*50)

class LWEConsoleInterface:
    """
    Console interface for the Enhanced LWE system
    """
    
    def __init__(self):
        self.lwe_system = None
        self.setup_system()
    
    def setup_system(self):
        """Setup the LWE system with user parameters"""
        print("🚀 ENHANCED LWE CRYPTOSYSTEM CONSOLE")
        print("="*50)
        
        # Get parameters from user
        print("\nConfigure LWE Parameters (press Enter for defaults):")
        
        n = self.get_integer_input("Dimension (n) [default: 8]: ", 8)
        m = self.get_integer_input("Samples (m) [default: 16]: ", 16)
        q = self.get_integer_input("Modulus (q) [default: 127]: ", 127)
        
        print("Error range [default: -2 to 2]: ")
        error_min = self.get_integer_input("  Minimum error: ", -2)
        error_max = self.get_integer_input("  Maximum error: ", 2)
        
        self.lwe_system = EnhancedLWE(n=n, m=m, q=q, error_range=(error_min, error_max))
        
        # Generate keys
        self.lwe_system.key_generation()
        
        self.lwe_system.display_system_info()
    
    def get_integer_input(self, prompt: str, default: int) -> int:
        """Get integer input with default value"""
        while True:
            try:
                value = input(prompt)
                if value == "":
                    return default
                return int(value)
            except ValueError:
                print("❌ Please enter a valid integer.")
    
    def encrypt_message_flow(self):
        """Flow for encrypting a message"""
        print("\n🔒 MESSAGE ENCRYPTION")
        print("-" * 30)
        
        message = input("Enter message to encrypt: ").strip()
        if not message:
            print("❌ No message entered.")
            return
        
        message_id = input("Enter storage ID (required): ").strip()
        if not message_id:
            print("❌ Storage ID is required.")
            return
        
        try:
            ciphertexts = self.lwe_system.encrypt_message(message, message_id)
            
            # Show encrypted message in console
            print("\n" + "="*60)
            print("🔐 ENCRYPTED MESSAGE DETAILS")
            print("="*60)
            print(f"Message ID: {message_id}")
            print(f"Number of ciphertexts generated: {len(ciphertexts)}")
            print(f"Bits encrypted: {len(ciphertexts)}")
            print(f"Message automatically saved to: {self.lwe_system.storage_file}")
            print("\nFirst 3 ciphertexts (showing format):")
            print("-" * 40)
            
            # Show first few ciphertexts to avoid console flooding
            for i, (u, v) in enumerate(ciphertexts[:3]):
                print(f"Bit {i+1}:")
                print(f"  u (vector, first 3 elements): {u[:3]}...")
                print(f"  v (scalar): {v}")
                print()
            
            if len(ciphertexts) > 3:
                print(f"  ... and {len(ciphertexts) - 3} more ciphertexts")
                print(f"  Total storage size: ~{len(ciphertexts) * (self.lwe_system.n + 1) * 4} bytes")
            
            # Show JSON representation
            json_export = self.lwe_system.export_encrypted_message(ciphertexts)
            print(f"\nJSON representation (first 200 chars):")
            print("-" * 40)
            print(json_export[:200] + "..." if len(json_export) > 200 else json_export)
            print("="*60)
            
            # Offer export to file
            export = input("\n📤 Export to separate file? (y/n): ").lower()
            if export == 'y':
                filename = input("Enter filename [default: auto-generated]: ").strip()
                if not filename:
                    filename = None
                export_file = self.lwe_system.export_message_to_file(message_id, filename)
                print(f"✅ Message exported to: {export_file}")
                
        except Exception as e:
            print(f"❌ Encryption failed: {e}")
    
    def decrypt_message_flow(self):
        """Flow for decrypting a message"""
        print("\n🔓 MESSAGE DECRYPTION")
        print("-" * 30)
        
        print("Choose decryption source:")
        print("1. Decrypt stored message")
        print("2. Import from JSON file and decrypt")
        
        choice = input("\nEnter choice (1-2): ").strip()
        
        try:
            if choice == "1":
                # Decrypt stored message
                stored_messages = self.lwe_system.list_stored_messages()
                if not stored_messages:
                    print("❌ No stored messages found.")
                    return
                
                print("\n📁 Stored messages:")
                for i, msg_id in enumerate(stored_messages, 1):
                    print(f"  {i}. {msg_id}")
                
                msg_choice = self.get_integer_input("\nSelect message to decrypt: ", 1) - 1
                if 0 <= msg_choice < len(stored_messages):
                    message_id = stored_messages[msg_choice]
                    ciphertexts = self.lwe_system.get_stored_message(message_id)
                    decrypted_message, decrypted_bits = self.lwe_system.decrypt_message_with_bits(ciphertexts)
                    
                    # Get original message for comparison
                    msg_info = self.lwe_system.get_stored_message_info(message_id)
                    original_message = msg_info.get('original_message', '')
                    
                    print("\n" + "="*50)
                    print("🎉 DECRYPTION RESULTS")
                    print("="*50)
                    print(f"Message ID: {message_id}")
                    print(f"Decrypted message: '{decrypted_message}'")
                    
                    # Show bits information
                    print(f"\nBit Information:")
                    print(f"Total bits decrypted: {len(decrypted_bits)}")
                    print(f"First 32 bits: {''.join(map(str, decrypted_bits[:32]))}")
                    if len(decrypted_bits) > 32:
                        print(f"Last 32 bits: {''.join(map(str, decrypted_bits[-32:]))}")
                    
                    # Verification
                    if original_message and original_message == decrypted_message:
                        print("✅ SUCCESS: Perfect match with original!")
                    elif original_message:
                        print("⚠️  WARNING: Decrypted message differs from original")
                    else:
                        print("ℹ️  No original message stored for comparison")
                    print("="*50)
                else:
                    print("❌ Invalid selection.")
                    
            elif choice == "2":
                # Import from file and decrypt
                filename = input("Enter JSON filename to import: ").strip()
                if not filename:
                    print("❌ Filename required.")
                    return
                
                if not os.path.exists(filename):
                    print(f"❌ File '{filename}' not found.")
                    return
                
                message_id = self.lwe_system.import_message_from_file(filename)
                print(f"✅ Message imported with ID: {message_id}")
                
                ciphertexts = self.lwe_system.get_stored_message(message_id)
                decrypted_message, decrypted_bits = self.lwe_system.decrypt_message_with_bits(ciphertexts)
                
                # Get original message from imported data
                msg_info = self.lwe_system.get_stored_message_info(message_id)
                original_message = msg_info.get('original_message', '')
                
                print("\n" + "="*50)
                print("🎉 DECRYPTION RESULTS")
                print("="*50)
                print(f"Message ID: {message_id}")
                print(f"Decrypted message: '{decrypted_message}'")
                
                # Show bits information
                print(f"\nBit Information:")
                print(f"Total bits decrypted: {len(decrypted_bits)}")
                print(f"First 32 bits: {''.join(map(str, decrypted_bits[:32]))}")
                if len(decrypted_bits) > 32:
                    print(f"Last 32 bits: {''.join(map(str, decrypted_bits[-32:]))}")
                
                # Verification
                if original_message and original_message == decrypted_message:
                    print("✅ SUCCESS: Perfect match with original!")
                elif original_message:
                    print("⚠️  WARNING: Decrypted message differs from original")
                else:
                    print("ℹ️  No original message stored for comparison")
                print("="*50)
                
            else:
                print("❌ Invalid choice.")
                
        except Exception as e:
            print(f"❌ Decryption failed: {e}")
            import traceback
            traceback.print_exc()
    
    def manage_stored_messages(self):
        """Manage stored encrypted messages"""
        print("\n📁 STORED MESSAGES MANAGEMENT")
        print("-" * 35)
        
        stored_messages = self.lwe_system.list_stored_messages()
        
        if not stored_messages:
            print("No stored messages.")
            return
        
        print("\nStored messages:")
        for i, msg_id in enumerate(stored_messages, 1):
            msg_info = self.lwe_system.get_stored_message_info(msg_id)
            ciphertext_count = len(msg_info['ciphertexts'])
            print(f"  {i}. {msg_id} ({ciphertext_count} ciphertexts)")
        
        print("\nOptions:")
        print("1. Delete a message")
        print("2. Export a message to file")
        print("3. View message details")
        print("4. Back to main menu")
        
        choice = input("\nEnter choice (1-4): ").strip()
        
        if choice == "1":
            msg_choice = self.get_integer_input("Select message to delete: ", 1) - 1
            if 0 <= msg_choice < len(stored_messages):
                message_id = stored_messages[msg_choice]
                if self.lwe_system.delete_stored_message(message_id):
                    print(f"✅ Message '{message_id}' deleted.")
                else:
                    print("❌ Deletion failed.")
            else:
                print("❌ Invalid selection.")
        
        elif choice == "2":
            msg_choice = self.get_integer_input("Select message to export: ", 1) - 1
            if 0 <= msg_choice < len(stored_messages):
                message_id = stored_messages[msg_choice]
                filename = input("Enter filename [default: auto-generated]: ").strip()
                if not filename:
                    filename = None
                export_file = self.lwe_system.export_message_to_file(message_id, filename)
                print(f"✅ Message exported to: {export_file}")
            else:
                print("❌ Invalid selection.")
                
        elif choice == "3":
            msg_choice = self.get_integer_input("Select message to view: ", 1) - 1
            if 0 <= msg_choice < len(stored_messages):
                message_id = stored_messages[msg_choice]
                msg_info = self.lwe_system.get_stored_message_info(message_id)
                print(f"\n📋 Message Details for '{message_id}':")
                print(f"Original message: '{msg_info.get('original_message', 'Unknown')}'")
                print(f"Original length: {msg_info['original_length']} characters")
                print(f"Number of ciphertexts: {len(msg_info['ciphertexts'])}")
                print(f"Total bits: {len(msg_info['ciphertexts'])}")
    
    def run_demo(self):
        """Run a complete demonstration"""
        print("\n🎬 RUNNING COMPLETE DEMONSTRATION")
        print("-" * 35)
        
        # Test message
        test_message = "Hello LWE World! 🚀"
        test_id = "demo_message"
        
        print(f"Test message: '{test_message}'")
        print(f"Storage ID: '{test_id}'")
        
        try:
            # Encrypt
            ciphertexts = self.lwe_system.encrypt_message(test_message, test_id)
            
            # Show stored
            stored = self.lwe_system.list_stored_messages()
            print(f"📁 Stored messages: {stored}")
            
            # Show encrypted details
            print("\n🔐 Encrypted Message Preview:")
            print("-" * 30)
            for i, (u, v) in enumerate(ciphertexts[:3]):
                print(f"Bit {i+1}: u={u[:3]}... (length: {len(u)}), v={v}")
            print(f"... and {len(ciphertexts) - 3} more ciphertexts")
            
            # Export to file
            export_file = self.lwe_system.export_message_to_file(test_id, "lwe_demo_export.json")
            print(f"📦 Exported to: {export_file}")
            
            # Decrypt with bits
            decrypted, bits = self.lwe_system.decrypt_message_with_bits(ciphertexts)
            
            # Verify
            print("\n" + "="*50)
            if test_message == decrypted:
                print("🎉 SUCCESS: Original and decrypted messages match!")
            else:
                print("❌ FAILURE: Messages don't match!")
                print(f"Original: '{test_message}'")
                print(f"Decrypted: '{decrypted}'")
            
            # Show bit details
            print(f"\nBit Analysis:")
            print(f"Total bits: {len(bits)}")
            print(f"First 40 bits: {''.join(map(str, bits[:40]))}")
            if len(bits) > 40:
                print(f"Last 40 bits: {''.join(map(str, bits[-40:]))}")
            print("="*50)
            
        except Exception as e:
            print(f"❌ Demo failed: {e}")
            import traceback
            traceback.print_exc()
    
    def main_menu(self):
        """Main menu interface"""
        while True:
            print("\n" + "="*50)
            print("🏠 LWE CRYPTOSYSTEM MAIN MENU")
            print("="*50)
            print("1. 🔒 Encrypt a message")
            print("2. 🔓 Decrypt a message (with bit display)")
            print("3. 📁 Manage stored messages")
            print("4. 🎬 Run demonstration")
            print("5. ℹ️  System information")
            print("6. ⚙️  Reconfigure system")
            print("7. 🚪 Exit")
            print("="*50)
            
            choice = input("\nEnter your choice (1-7): ").strip()
            
            if choice == "1":
                self.encrypt_message_flow()
            elif choice == "2":
                self.decrypt_message_flow()
            elif choice == "3":
                self.manage_stored_messages()
            elif choice == "4":
                self.run_demo()
            elif choice == "5":
                self.lwe_system.display_system_info()
            elif choice == "6":
                self.setup_system()
            elif choice == "7":
                print("\n👋 Thank you for using the LWE Cryptosystem!")
                print("All messages are saved automatically.")
                break
            else:
                print("❌ Invalid choice. Please try again.")

# Run the application
if __name__ == "__main__":
    try:
        print("Starting Enhanced LWE Cryptosystem...")
        console = LWEConsoleInterface()
        console.main_menu()
    except KeyboardInterrupt:
        print("\n\n👋 Program interrupted. Goodbye!")
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        import traceback
        traceback.print_exc()