import requests
import urllib3
from urllib.parse import urljoin, urlparse
import json
import sys
from datetime import datetime

# 禁用不安全请求警告（用于自签名证书测试）
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class SimpleVulnScanner:
    def __init__(self, target_url):
        self.target = target_url.rstrip('/')
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (SecurityResearch/1.0)'
        })
        self.findings = []

    def log(self, severity, title, detail=""):
        """记录发现"""
        finding = {
            "severity": severity,
            "title": title,
            "detail": detail,
            "url": self.target
        }
        self.findings.append(finding)
        color = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m", "INFO": "\033[90m"}
        reset = "\033[0m"
        print(f"{color.get(severity, '')}[{severity}] {title}{reset}")
        if detail:
            print(f"       └─ {detail}")

    # --- 检测模块 ---

    def check_sensitive_files(self):
        """检测敏感文件和备份文件"""
        paths = [
            "/.git/config", "/.env", "/wp-config.php.bak",
            "/config.php.bak", "/database.yml", "/.htaccess",
            "/robots.txt", "/sitemap.xml", "/.DS_Store",
            "/web.config", "/server-status", "/.svn/entries"
        ]
        print("\n[*] 检测敏感文件泄露...")
        for path in paths:
            try:
                url = urljoin(self.target, path)
                resp = self.session.get(url, timeout=8)
                if resp.status_code == 200 and len(resp.text) > 0:
                    # 简单排除自定义404页面
                    if "404" not in resp.text[:200].lower():
                        self.log("HIGH", f"敏感文件可访问: {path}",
                                 f"状态码: {resp.status_code}, 大小: {len(resp.text)} bytes")
            except Exception:
                pass

    def check_security_headers(self):
        """检查安全响应头"""
        print("\n[*] 检查HTTP安全响应头...")
        required_headers = {
            "Strict-Transport-Security": "缺少HSTS头，存在降级攻击风险",
            "Content-Security-Policy": "缺少CSP头，XSS防护减弱",
            "X-Content-Type-Options": "缺少MIME嗅探防护",
            "X-Frame-Options": "缺少点击劫持防护",
            "X-XSS-Protection": "缺少浏览器XSS过滤器",
            "Referrer-Policy": "缺少Referer策略控制"
        }
        try:
            resp = self.session.get(self.target, timeout=10)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            for header, desc in required_headers.items():
                if header.lower() not in headers_lower:
                    self.log("MEDIUM", f"缺失安全头: {header}", desc)
        except Exception as e:
            self.log("INFO", "无法获取响应头", str(e))

    def check_common_dirs(self):
        """枚举常见管理后台和目录"""
        dirs = [
            "/admin", "/administrator", "/login", "/wp-admin",
            "/phpmyadmin", "/console", "/manager", "/api",
            "/swagger-ui.html", "/actuator", "/debug",
            "/backup", "/test", "/temp", "/uploads"
        ]
        print("\n[*] 枚举常见目录...")
        for d in dirs:
            try:
                url = urljoin(self.target, d)
                resp = self.session.get(url, timeout=8, allow_redirects=False)
                if resp.status_code in [200, 301, 302, 403]:
                    severity = "MEDIUM" if resp.status_code == 200 else "LOW"
                    self.log(severity, f"发现目录/端点: {d}",
                             f"状态码: {resp.status_code}")
            except Exception:
                pass

    def check_basic_xss_sqli(self):
        """基础反射型XSS和SQL注入检测（仅概念验证）"""
        print("\n[*] 基础XSS/SQLi反射检测...")
        test_params = [
            ("?id=1' OR '1'='1", "SQLi"),
            ("?q=<script>alert(1)</script>", "XSS"),
            ("?search=test'--", "SQLi"),
        ]
        for payload, vuln_type in test_params:
            try:
                url = self.target + payload
                resp = self.session.get(url, timeout=8)
                if vuln_type == "XSS" and "<script>alert(1)</script>" in resp.text:
                    self.log("HIGH", f"疑似反射型XSS", f"Payload在响应中未编码: {payload}")
                elif vuln_type == "SQLi" and any(kw in resp.text.lower()
                      for kw in ["sql syntax", "mysql error", "ora-", "sqlite"]):
                    self.log("HIGH", f"疑似SQL注入错误回显", f"Payload: {payload}")
            except Exception:
                pass

    def run(self):
        """执行全部扫描"""
        print(f"\n{'='*60}")
        print(f"  简易漏洞扫描器 | 目标: {self.target}")
        print(f"  时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")

        self.check_security_headers()
        self.check_sensitive_files()
        self.check_common_dirs()
        self.check_basic_xss_sqli()

        # 汇总报告
        print(f"\n{'='*60}")
        print(f"  扫描完成 | 共发现 {len(self.findings)} 个问题")
        high = sum(1 for f in self.findings if f['severity'] == 'HIGH')
        med = sum(1 for f in self.findings if f['severity'] == 'MEDIUM')
        low = sum(1 for f in self.findings if f['severity'] == 'LOW')
        print(f"  HIGH: {high} | MEDIUM: {med} | LOW: {low}")
        print(f"{'='*60}\n")

        return self.findings


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("用法: python vuln_scanner.py <target_url>")
        print("示例: python vuln_scanner.py https://example.com")
        sys.exit(1)

    target = sys.argv[1]
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    scanner = SimpleVulnScanner(target)
    results = scanner.run()

    # 可选：导出JSON报告
    with open("scan_report.json", "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print("详细报告已保存至 scan_report.json")