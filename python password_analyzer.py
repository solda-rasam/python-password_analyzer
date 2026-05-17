import re
import secrets
import string
import sqlite3
from hashlib import sha256

class PasswordAnalyzer:
    def __init__(self, db_name="password_history.db"):
        self.conn = sqlite3.connect(db_name)
        self.cursor = self.conn.cursor()
        self.create_table()

    def create_table(self):
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password_hash TEXT NOT NULL
            )
        ''')
        self.conn.commit()

    def _hash_password(self, password):
        return sha256(password.encode()).hexdigest()

    def is_reused(self, password):
        """Check if the password has been used before."""
        pwd_hash = self._hash_password(password)
        self.cursor.execute("SELECT 1 FROM password_history WHERE password_hash = ?", (pwd_hash,))
        return self.cursor.fetchone() is not None

    def add_to_history(self, password):
        """Add a new password hash to the database history."""
        if not self.is_reused(password):
            pwd_hash = self._hash_password(password)
            self.cursor.execute("INSERT INTO password_history (password_hash) VALUES (?)", (pwd_hash,))
            self.conn.commit()

    def analyze_strength(self, password):
        """Evaluate password length, complexity, and uniqueness."""
        score = 0
        feedback = []

        
        if len(password) >= 12:
            score += 2
        elif len(password) >= 8:
            score += 1
        else:
            feedback.append("⚠️ Password is too short (Minimum 8 characters required, 12+ recommended).")

       
        if re.search(r"[a-z]", password):
            score += 1
        else:
            feedback.append("❌ Password should include lowercase letters (a-z).")

        if re.search(r"[A-Z]", password):
            score += 1
        else:
            feedback.append("❌ Password should include uppercase letters (A-Z).")

        if re.search(r"\d", password):
            score += 1
        else:
            feedback.append("❌ Password should include digits (0-9).")

        if re.search(r"[@$!%*?&#_]", password):
            score += 1
        else:
            feedback.append("❌ Password should include special characters (@$!%*?&#_).")

       
        if len(set(password)) < len(password) / 2:
            score -= 1
            feedback.append("⚠️ Too many repeating characters; try a more diverse pattern.")

        
        if self.is_reused(password):
            feedback.append("🚨 This password has been used before! Please choose a fresh password.")
            return "REUSED / VERY WEAK", feedback

        
        if score >= 6:
            strength = "STRONG 💪"
        elif score >= 4:
            strength = "MEDIUM ⚠️"
        else:
            strength = "WEAK ❌"

        return strength, feedback

    @staticmethod
    def generate_strong_alternative(length=14):
        """Generate a cryptographically secure strong alternative password."""
        alphabet = string.ascii_letters + string.digits + "@$!%*?&#_"
        while True:
            password = ''.join(secrets.choice(alphabet) for _ in range(length))
            if (any(c.islower() for c in password)
                    and any(c.isupper() for c in password)
                    and any(c.isdigit() for c in password)
                    and any(c in "@$!%*?&#_" for c in password)):
                return password

    def close(self):
        self.conn.close()


if __name__ == "__main__":
    analyzer = PasswordAnalyzer()
    
    print("--- Password Strength Analyzer ---")
    user_pwd = input("Enter password to analyze: ")
    
    
    strength, feedback = analyzer.analyze_strength(user_pwd)
    
    print(f"\nPassword Strength: {strength}")
    
    if feedback:
        print("\nSuggestions for improvement:")
        for item in feedback:
            print(item)
            
    
    print(f"\n💡 Suggested strong password: {analyzer.generate_strong_alternative()}")
    
   
    if strength == "STRONG 💪":
        analyzer.add_to_history(user_pwd)
        print("✅ Password successfully saved to history.")
        
    analyzer.close()