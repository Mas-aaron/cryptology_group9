import math

def encrypt_columnar_transposition(plaintext, key):
    """
    Encrypt using Columnar Transposition Cipher
    key: number of columns
    """
    # Remove spaces and convert to uppercase for simplicity
    plaintext = plaintext.replace(" ", "").upper()
    
    # Calculate number of rows needed
    num_rows = math.ceil(len(plaintext) / key)
    
    # Create the grid
    grid = []
    for i in range(num_rows):
        start = i * key
        end = start + key
        row = list(plaintext[start:end])
        # Pad with 'X' if needed
        if len(row) < key:
            row.extend(['X'] * (key - len(row)))
        grid.append(row)
    
    # Read columns to get ciphertext
    ciphertext = []
    for col in range(key):
        for row in range(num_rows):
            ciphertext.append(grid[row][col])
    
    return ''.join(ciphertext)

def decrypt_columnar_transposition(ciphertext, key):
    """
    Decrypt Columnar Transposition Cipher
    key: number of columns
    """
    ciphertext = ciphertext.upper()
    num_rows = math.ceil(len(ciphertext) / key)
    
    # Create empty grid
    grid = [[''] * key for _ in range(num_rows)]
    
    # Fill grid column by column (encryption process)
    index = 0
    for col in range(key):
        for row in range(num_rows):
            if index < len(ciphertext):
                grid[row][col] = ciphertext[index]
                index += 1
    
    # Read row by row to get plaintext
    plaintext = []
    for row in range(num_rows):
        for col in range(key):
            plaintext.append(grid[row][col])
    
    return ''.join(plaintext).rstrip('X')

# Example usage
if __name__ == "__main__":
    # Test the cipher
    plaintext = "HELLO WORLD THIS IS A SECRET MESSAGE"
    key = 5
    
    print("=== Columnar Transposition Cipher ===")
    print(f"Plaintext: {plaintext}")
    
    encrypted = encrypt_columnar_transposition(plaintext, key)
    print(f"Encrypted: {encrypted}")
    
    decrypted = decrypt_columnar_transposition(encrypted, key)
    print(f"Decrypted: {decrypted}")
    print(f"Correct: {plaintext.replace(' ', '').upper() == decrypted}")