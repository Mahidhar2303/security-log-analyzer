# Security Log Analyzer

A simple Python-based tool that analyzes server authentication logs and detects suspicious login attempts.

## Features
- Reads log files
- Detects failed login attempts
- Tracks IP addresses with multiple failures
- Identifies potential brute-force attacks
- Generates a security analysis report

## Technologies Used
- Python
- File Handling
- Dictionaries
- Exception Handling

## How It Works
1. The program reads a log file.
2. It counts failed login attempts per IP address.
3. If an IP exceeds the threshold value, it is flagged as suspicious.
4. A summary security report is generated.

## Example Log Format