def analyze_logs(file_name, threshold):
    failed_attempts = {}
    suspicious_ips = []

    total_logs = 0
    total_failed = 0
    total_success = 0

    with open(file_name, "r") as file:
        for line in file:
            total_logs += 1

            if "FAILED_LOGIN" in line:
                total_failed += 1
                parts = line.strip().split()
                ip = parts[-1]

                if ip in failed_attempts:
                    failed_attempts[ip] += 1
                else:
                    failed_attempts[ip] = 1

            elif "SUCCESS_LOGIN" in line:
                total_success += 1

    report = []
    report.append("========== SECURITY LOG ANALYSIS REPORT ==========")
    report.append(f"Total Log Entries      : {total_logs}")
    report.append(f"Total Failed Logins    : {total_failed}")
    report.append(f"Total Successful Logins: {total_success}")

    report.append("\n--- Failed Login Count Per IP ---")
    for ip, count in failed_attempts.items():
        report.append(f"IP: {ip} | Failed Attempts: {count}")

        if count >= threshold:
            suspicious_ips.append(ip)

    report.append("\n--- Suspicious IPs (Possible Brute Force) ---")
    if suspicious_ips:
        for ip in suspicious_ips:
            report.append(ip)
    else:
        report.append("No suspicious activity detected.")

    report.append("\n=================================================")

    for line in report:
        print(line)

    with open("report.txt", "w") as r:
        for line in report:
            r.write(line + "\n")


try:
    file_name = input("Enter log file name: ")
    threshold = int(input("Enter failed login threshold: "))

    analyze_logs(file_name, threshold)

except FileNotFoundError:
    print("Error: Log file not found. Please check file name.")

except ValueError:
    print("Error: Threshold must be a number.")