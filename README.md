# 🛡️ SentinelAI-LogAnalyzer

An automated Linux SSH log analyzer built with Python that detects brute-force attacks, enriches alerts using **Google Gemini AI**, stores incident history in **SQLite**, and visualizes threats through an interactive **Streamlit** dashboard.

## ✨ Key Features
- **Modular Architecture:** Clean separation between log parsing (`parsers/`), detection & AI analysis (`analyzers/`), reporting (`reporters/`), and storage (`database/`).
- **SSH Log Parsing:** Extracts timestamps, targeted usernames, and attacker IPs from Linux auth logs using Named Regex Groups.
- **Brute-Force Detection:** Filters out noise with a configurable failure threshold, deduplicates targeted usernames, and tracks attack timeframes (`first_seen` → `last_seen`).
- **AI Threat Intelligence:** Uses Gemini API with structured JSON output to classify attack types, assign severity levels, explain the threat, and recommend ready-to-use `ufw` firewall commands.
- **SQLite Persistence:** Stores historical alerts safely using parameterized SQL queries to prevent SQL injection.
- **Interactive Dashboard:** Built with Streamlit and Pandas for live `.log` file uploads, KPI metrics, severity/IP filtering, analytics charts, and one-click copyable firewall commands.

## 📂 Project Structure
```text
SentinelAI-LogAnalyzer/
├── data/               # Sample SSH log files
├── parsers/            # Regex-based log parsers
├── analyzers/          # Anomaly detector & Gemini AI advisor
├── reporters/          # Formatted CLI security reports
├── database/           # SQLite database manager (logs.db auto-generated)
├── main.py             # CLI entry point
├── dashboard.py        # Streamlit web dashboard
└── requirements.txt    # Project dependencies
```

## 🚀 Quick Start

1. **Clone the repository and install dependencies:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/SentinelAI-LogAnalyzer.git](https://github.com/YOUR_USERNAME/SentinelAI-LogAnalyzer.git)
   cd SentinelAI-LogAnalyzer
   pip install -r requirements.txt
   ```

2. **Configure your environment variable:**
   Create a `.env` file in the root directory and add your Gemini API key:
   ```env
   GEMINI_API_KEY=your_api_key_here
   ```

3. **Run the tool:**
   - **CLI Mode:**
     ```bash
     python main.py
     ```
   - **Interactive Dashboard Mode:**
     ```bash
     streamlit run dashboard.py
     ```

## 🛠️ Tech Stack
- **Language:** Python 3
- **AI Engine:** Google Gemini API (`google-genai`)
- **Database:** SQLite (`sqlite3`)
- **Dashboard & Analytics:** Streamlit, Pandas

## 🔮 Future Enhancements
- Support for local, privacy-first LLMs via **Ollama**.
- Parsers for additional log sources (Nginx, Apache, Windows Event Logs).
- Automated real-time alerts via Telegram or Slack webhooks.