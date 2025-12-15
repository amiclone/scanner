import argparse
import sys
import os
from scanner.modules.code_scanner import CodeScanner
from scanner.modules.web_scanner import WebScanner

def main():
    parser = argparse.ArgumentParser(description="Simple Vulnerability Scanner")
    subparsers = parser.add_subparsers(dest="command", help="Mode of operation")

    # Code Scan Subcommand
    code_parser = subparsers.add_parser("code", help="Scan source code or scripts")
    code_parser.add_argument("path", help="Path to the file or directory to scan")

    # Web Scan Subcommand
    web_parser = subparsers.add_parser("web", help="Scan a website URL")
    web_parser.add_argument("url", help="URL to scan")

    args = parser.parse_args()

    if args.command == "code":
        if not os.path.exists(args.path):
            print(f"Error: Path '{args.path}' not found.")
            sys.exit(1)
        
        print(f"[*] Starting Code Scan on: {args.path}")
        scanner = CodeScanner()
        result = scanner.scan(args.path)
        print_report(result)

    elif args.command == "web":
        print(f"[*] Starting Web Scan on: {args.url}")
        scanner = WebScanner()
        result = scanner.scan(args.url)
        print_report(result)
    
    else:
        parser.print_help()

def print_report(result):
    print("\n--- Scan Report ---")
    print(f"Target: {result.target}")
    if not result.vulnerabilities:
        print("[+] No issues found.")
    else:
        print(f"[!] Found {len(result.vulnerabilities)} issues:")
        for v in result.vulnerabilities:
            print(f"\n  - Name: {v.name}")
            print(f"    Severity: {v.severity}")
            print(f"    Location: {v.location}")
            print(f"    Description: {v.description}")
            if v.remediation:
                print(f"    Remediation: {v.remediation}")
    print("\n-------------------")

if __name__ == "__main__":
    main()
