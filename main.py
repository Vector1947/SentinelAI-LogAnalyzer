from parsers.ssh_parser import parse_ssh_logs
from analyzers.anomaly_detector import detect_brute_force
from analyzers.ai_advisor import analyze_threats_with_ai
from reporters.console_reporter import print_security_report
from database.db_manager import init_db, save_alerts, get_all_alerts

def main():
    # 1. Operational settings and database configuration
    log_file_path = "data/sample_auth.log"
    failed_threshold = 3
    init_db()

    # 2. Reading and Extraction Phase (Parsing)
    failed_attempts = parse_ssh_logs(log_file_path)

    # 3. Analysis and Anomaly Detection Phase (Analysis)
    suspicious_ips = detect_brute_force(failed_attempts, threshold=failed_threshold)

    # 4. AI-Powered Analysis Phase
    ai_report = {}
    if suspicious_ips:
        print("[*] Suspicious activity found. Requesting AI analysis from Gemini...\n")
        ai_report = analyze_threats_with_ai(suspicious_ips)

    # 5. Report Presentation Phase (Reporting)
    print_security_report(suspicious_ips, threshold=failed_threshold, ai_report=ai_report)

    #6. The New Database Restart Phase (Durability)
    if suspicious_ips:
        saved_count = save_alerts(suspicious_ips, ai_report=ai_report)
        total_records = len(get_all_alerts())
        print(f"\n[DB] Saved {saved_count} new alert(s) to database/logs.db "
              f"(Total historical alerts: {total_records}).")

if __name__ == "__main__":
    main()