import re
import os
import ast
from scanner.core import ScannerModule, ScanResult, Vulnerability

class CodeScanner(ScannerModule):
    def __init__(self):
        self.patterns = [
            (r"AWS_ACCESS_KEY_ID\s*=\s*['\"](AKIA[0-9A-Z]{16})['\"]", "Hardcoded AWS Access Key", "HIGH"),
            (r"BEGIN PRIVATE KEY", "Hardcoded Private Key", "CRITICAL"),
            (r"password\s*=\s*['\"].+['\"]", "Possible Hardcoded Password", "MEDIUM"),
            (r"api_key\s*=\s*['\"].+['\"]", "Possible Hardcoded API Key", "MEDIUM"),
        ]

    def scan(self, target_path: str) -> ScanResult:
        result = ScanResult(target=target_path)
        
        if os.path.isfile(target_path):
            self._scan_file(target_path, result)
        elif os.path.isdir(target_path):
            for root, _, files in os.walk(target_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    # Skip common vendor/git dirs
                    if any(x in file_path for x in ['.git', '__pycache__', 'node_modules', 'venv', '.env']):
                        continue
                    self._scan_file(file_path, result)
        
        return result

    def _scan_file(self, file_path: str, result: ScanResult):
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
                # Regex Checks
                for pattern, name, severity in self.patterns:
                    matches = re.finditer(pattern, content)
                    for match in matches:
                        line_no = content[:match.start()].count('\n') + 1
                        result.vulnerabilities.append(Vulnerability(
                            name=name,
                            description=f"Found suspicious pattern matching {name}",
                            severity=severity,
                            location=f"{file_path}:{line_no}",
                            remediation="Store secrets in environment variables or a secrets manager."
                        ))
                
                # Python AST Checks (only for .py files)
                if file_path.endswith('.py'):
                    self._check_ast(content, file_path, result)

        except Exception as e:
            # Silently fail on unreadable files for now or log error
            pass

    def _check_ast(self, content: str, file_path: str, result: ScanResult):
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        if node.func.id in ['eval', 'exec']:
                            result.vulnerabilities.append(Vulnerability(
                                name=f"Dangerous Function Usage: {node.func.id}",
                                description=f"Usage of {node.func.id} detected. This can lead to RCE.",
                                severity="HIGH",
                                location=f"{file_path}:{node.lineno}",
                                remediation="Avoid using eval/exec. Use safer alternatives like ast.literal_eval."
                            ))
        except SyntaxError:
            pass
