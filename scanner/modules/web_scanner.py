import urllib.request
import urllib.error
from urllib.parse import urljoin
from scanner.core import ScannerModule, ScanResult, Vulnerability

class WebScanner(ScannerModule):
    def scan(self, target_url: str) -> ScanResult:
        if not target_url.startswith("http"):
            target_url = "http://" + target_url
            
        result = ScanResult(target=target_url)
        
        try:
            self._check_headers(target_url, result)
            self._check_common_paths(target_url, result)
        except Exception as e:
            result.vulnerabilities.append(Vulnerability(
                name="Connection Error",
                description=f"Could not connect to target: {str(e)}",
                severity="INFO",
                location=target_url
            ))
        
        return result

    def _make_request(self, url):
        req = urllib.request.Request(url)
        # Add a user agent to avoid basic blocks
        req.add_header('User-Agent', 'Mozilla/5.0 (compatible; VulnerabilityScanner/1.0)')
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status, response.headers, response.read().decode('utf-8', errors='ignore')
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode('utf-8', errors='ignore')
        except urllib.error.URLError as e:
            raise e

    def _check_headers(self, url: str, result: ScanResult):
        try:
            status, headers, _ = self._make_request(url)
            
            missing_headers = []
            if 'X-Content-Type-Options' not in headers:
                missing_headers.append('X-Content-Type-Options')
            if 'X-Frame-Options' not in headers:
                missing_headers.append('X-Frame-Options')
            if 'Strict-Transport-Security' not in headers and url.startswith("https"):
                 missing_headers.append('Strict-Transport-Security')

            if missing_headers:
                 result.vulnerabilities.append(Vulnerability(
                    name="Missing Security Headers",
                    description=f"The following security headers are missing: {', '.join(missing_headers)}",
                    severity="LOW",
                    location=url,
                    remediation="Configure the web server to send these headers."
                ))
                
            if 'Server' in headers:
                 result.vulnerabilities.append(Vulnerability(
                    name="Server Banner Disclosure",
                    description=f"Server header reveals technology: {headers['Server']}",
                    severity="LOW",
                    location=url,
                    remediation="Configure server to suppress the 'Server' header."
                ))
        except Exception:
            pass # Already handled in main loop

    def _check_common_paths(self, url: str, result: ScanResult):
        paths_to_check = [
            (".env", "Environment file exposed", "HIGH"),
            (".git/config", "Git configuration exposed", "HIGH"),
        ]
        
        for path, name, severity in paths_to_check:
            full_url = urljoin(url, path)
            try:
                status, _, content = self._make_request(full_url)
                if status == 200:
                    if path == ".env" and "=" not in content:
                        continue
                    if path == ".git/config" and "repository" not in content:
                        continue
                    
                    result.vulnerabilities.append(Vulnerability(
                        name=name,
                        description=f"Accessible file found at {full_url}",
                        severity=severity,
                        location=full_url,
                        remediation=f"Ensure {path} is not accessible publicly."
                    ))
            except Exception:
                continue
