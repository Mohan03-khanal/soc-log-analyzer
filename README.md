# SOC Log Analyzer

## Overview

This project is a Python-based SOC-style log analyzer designed to detect suspicious activity from web server logs.

The tool parses log entries, identifies attack patterns, and generates structured JSON reports for analysis.

---

## Features

- Structured log parsing using regex
- Brute force detection
- Suspicious path detection
- High request rate detection
- Server error spike detection
- JSON alert reporting

---

## Technologies Used

- Python
- Regex
- JSON

---

## Project Structure

```text
logs/       -> input log files
reports/    -> generated reports
analyzer.py -> main analysis tool
```
# How to Run

- Clone repository
- Navigate to project directory
- Run:
```Bash
python analyzer.py -f logs/sample.log
```
## Example Detections

- Multiple failed login attempts
- Access to sensitive endpoints
- Abnormal traffic spikes
- Repeated server-side errors

## Output

- Alerts are saved in:
```text
reports/report.json
```
## Purpose

This project demonstrates basic SOC analysis workflows including log parsing, detection engineering, and automated reporting.
