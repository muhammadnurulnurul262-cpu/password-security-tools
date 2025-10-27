# password-security-tools
A strict, safety-first Python toolkit for generating and auditing secure passwords.

import re
import secrets
import string

def check_password_strength(password):
    """
    Memeriksa kekuatan password berdasarkan kriteria umum.
    Mengembalikan skor (0-10) dan saran perbaikan.
    """
    score = 0
    suggestions = []
    
    # Panjang minimal 8 karakter
    if len(password) >= 8:
        score += 2
    else:
        suggestions.append("Password harus minimal 8 karakter.")
    
    # Variasi karakter
    if re.search(r'[a-z]', password):  # Huruf kecil
        score += 1
    else:
        suggestions.append("Tambahkan huruf kecil (a-z).")
    
    if re.search(r'[A-Z]', password):  # Huruf besar
        score += 1
    else:
        suggestions.append("Tambahkan huruf besar (A-Z).")
    
    if re.search(r'\d', password):  # Angka
        score += 1
    else:
        suggestions.append("Tambahkan angka (0-9).")
    
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password):  # Simbol
        score += 1
    else:
        suggestions.append("Tambahkan simbol khusus (misalnya !@#$%).")
    
    # Bonus untuk panjang lebih dari 12
    if len(password) >= 12:
        score += 2
    
    # Penalti untuk pola umum (misalnya "password123")
    if re.search(r'(password|123456|qwerty)', password.lower()):
        score -= 2
        suggestions.append("Hindari pola umum seperti 'password' atau '123456'.")
    
    # Pastikan skor tidak negatif
    score = max(0, score)
    
    # Kategori kekuatan
    if score <= 3:
        strength = "Lemah"
    elif score <= 6:
        strength = "Sedang"
    else:
        strength = "Kuat"
    
    return score, strength, suggestions

def generate_strong_password(length=12):
    """
    Menghasilkan password acak yang kuat dengan panjang tertentu.
    Menggunakan kombinasi huruf, angka, dan simbol.
    """
    if length < 8:
        raise ValueError("Panjang password minimal 8 karakter untuk keamanan.")
    
    # Karakter yang digunakan
    chars = string.ascii_letters + string.digits + string.punctuation
    
    # Pastikan ada setidaknya satu dari setiap kategori
    password = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation)
    ]
    
    # Isi sisanya secara acak
    for _ in range(length - 4):
        password.append(secrets.choice(chars))
    
    # Acak urutan
    secrets.SystemRandom().shuffle(password)
    
    return ''.join(password)

# Menu utama tools
def main():
    print("=== Password Security Toolkit ===")
    while True:
        print("\nPilih opsi:")
        print("1. Periksa Kekuatan Password")
        print("2. Generate Password Kuat")
        print("3. Keluar")
        
        choice = input("Masukkan pilihan (1/2/3): ").strip()
        
        if choice == "1":
            password = input("Masukkan password untuk diperiksa: ")
            score, strength, suggestions = check_password_strength(password)
            print(f"\nKekuatan Password: {strength} (Skor: {score}/10)")
            if suggestions:
                print("Saran perbaikan:")
                for sug in suggestions:
                    print(f"- {sug}")
            else:
                print("Password Anda sudah kuat!")
        
        elif choice == "2":
            try:
                length = int(input("Masukkan panjang password (minimal 8): "))
                password = generate_strong_password(length)
                print(f"\nPassword yang dihasilkan: {password}")
                print("Simpan dan gunakan dengan bijak!")
            except ValueError as e:
                print(f"Error: {e}")
        
        elif choice == "3":
            print("Terima kasih telah menggunakan tools ini!")
            break
        
        else:
            print("Pilihan tidak valid. Coba lagi.")

if __name__ == "__main__":
    main()
