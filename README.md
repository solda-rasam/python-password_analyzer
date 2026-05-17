# Cryptographic Password Strength Analyzer & Policy Enforcer

A robust, enterprise-grade password security auditing and management tool engineered in Python. This system implements dynamic pattern evaluation via Regular Expressions (RegEx), historical reuse detection utilizing an isolated SQLite database layer, and automated, cryptographically secure strong-password generation using hardware-level pseudo-randomness.

## 🌟 Security & Architecture Features

- **Granular Complexity Evaluation:** Implements deep string parsing with **RegEx** to evaluate structural entropy across multiple logical boundaries (lowercase, uppercase, numerical, and unique symbols like `@$!%*?&#_`).
- **Cryptographic Entropy Check:** Dynamically monitors character distribution ratios to detect and flag repetitive character strings or low-entropy patterns that are vulnerable to frequency analysis attacks.
- **Persistent Credential History Tracking:** Utilizes a local **SQLite database** to securely index cryptographic **SHA-256** hashes of successfully registered user passwords. This enforces a strict zero-reuse policy without ever archiving plaintext credentials.
- **Hardware-Level Token Generator:** Features a secure alternative generator backed by Python's `secrets` module (utilizing OS-level sources like `/dev/urandom`), ensuring that alternative prompts are cryptographically unpredictable and safe from brute-force forecasting.
- **Interactive Policy Feedback Engine:** Compiles real-time defensive suggestions based on missing criteria, helping guide system operators or end-users toward maximum credential resilience.

## 🛠️ Cyber Security Tech Stack

- **Core Runtime:** Python 3.x
- **Database Engine:** SQLite3 (Embedded Persistent Storage Architecture)
- **Cryptographic Subsystem:** Native `hashlib` (SHA-256 Engine) and `secrets` (CSPRNG Module)
- **Pattern Matching:** Native `re` (Regular Expressions Engine)

## 📁 Repository Structure

```text
password-analyzer/
├── password_analyzer.py    # Core structural Python engine (Logic & DB Handlers)
├── password_history.db     # Local isolated SQLite hash datastore (Auto-generated)
└── README.md               # In-depth technical documentation & deployment map
🚀 Installation & Running
​Installation
​This security module is entirely dependency-free, leveraging Python's native high-performance standard libraries. No external pip packages are required.
​Execution
​To activate the interactive policy engine and check a custom credential parameter, run the main script inside your terminal shell:

python password_analyzer.py

📊 Technical Execution Lifecycle
​User Ingestion: The scanner prompts for a raw text password payload via a clean command-line terminal boundary.
​Re-use Validation: The pipeline instantly computes the SHA-256 signature of the input string and queries the SQLite database index. If a match occurs, processing instantly terminates with a REUSED / VERY WEAK threat flag.
​Entropy & Rules Calculation: The text is passed through specific regex checking gates. Missing rules lower the security weight score and append defensive remediation suggestions.
​CSPRNG Recommendation: Simultaneously, the tool invokes its static alternative method to calculate a 14-character high-entropy alternative string featuring true entropy.
​History Commitment: If the candidate text earns a STRONG 💪 score rating, its hashed state is safely appended to the SQLite register to enforce the policy for future checks.
​🛡️ Educational & Strategic Application
​This utility serves as a core programmatic component for implementing Identity and Access Management (IAM) gatekeepers. It replicates the administrative security controls required by modern cybersecurity frameworks to block dictionary attacks and promote strong credential hygiene. It stands as an excellent technical showcase for secure coding and data management portfolios.
