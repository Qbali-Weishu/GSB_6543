#!/usr/bin/env python3
"""
Web Vulnerability Scanner - 快速检测SQL注入、反射型XSS和命令注入
"""

import argparse
import json
import re
import time
from urllib.parse import urlparse, urlencode, parse_qs
import requests
from requests.exceptions import RequestException


class VulnerabilityScanner:
    """漏洞扫描器核心类"""
    
    def __init__(self, options):
        self.target_url = options.get('target_url')
        self.vuln_types = options.get('vuln_types', ['sqli', 'xss', 'cmd'])
        self.method = options.get('method', 'GET').upper()
        self.post_data = options.get('post_data', {})
        self.cookies = options.get('cookies', {})
        self.timeout = options.get('timeout', 10)
        self.headers = options.get('headers', {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.results = []
        
        # SQL注入payloads - 基于时间盲注和布尔盲注
        self.sqli_time_payloads = [
            "' AND SLEEP(5)-- ",
            "' OR SLEEP(5)-- ",
            "1' AND SLEEP(5)-- ",
            "1 OR SLEEP(5)-- ",
            "1 AND SLEEP(5)#",
            "1' OR '1'='1",
            "admin'-- ",
            "' UNION SELECT NULL-- ",
        ]
        
        self.sqli_error_payloads = [
            "'",
            "\"",
            "1'",
            "' OR '1'='1",
            "' OR 1=1-- ",
            "1' OR '1'='1'-- ",
            "UNION SELECT 1,2,3-- ",
        ]
        
        # XSS payloads
        self.xss_payloads = [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert(1)",
            "';alert(1)//",
            "\"><script>alert(1)</script>",
        ]
        
        # 命令注入payloads - 基于时间延迟
        self.cmd_payloads = [
            "; sleep 5 #",
            "| sleep 5 #",
            "&& sleep 5 #",
            "|| sleep 5 #",
            "; ping -c 5 127.0.0.1 #",
            "| ping -c 5 127.0.0.1 #",
            "`sleep 5`",
            "$(sleep 5)",
        ]
    
    def scan(self):
        """执行扫描"""
        print(f"[*] 开始扫描目标: {self.target_url}")
        print(f"[*] 检测类型: {', '.join(self.vuln_types)}")
        print(f"[*] 请求方法: {self.method}")
        print("=" * 60)
        
        # 解析URL参数
        parsed_url = urlparse(self.target_url)
        query_params = parse_qs(parsed_url.query)
        
        # 检测URL参数中的注入点
        if query_params:
            print(f"[*] 检测URL参数: {list(query_params.keys())}")
            for param in query_params:
                for vuln_type in self.vuln_types:
                    if vuln_type == 'sqli':
                        self._test_sqli(param, 'url')
                    elif vuln_type == 'xss':
                        self._test_xss(param, 'url')
                    elif vuln_type == 'cmd':
                        self._test_cmd_injection(param, 'url')
        
        # 检测POST数据中的注入点
        if self.method == 'POST' and self.post_data:
            print(f"[*] 检测POST参数: {list(self.post_data.keys())}")
            for param in self.post_data:
                for vuln_type in self.vuln_types:
                    if vuln_type == 'sqli':
                        self._test_sqli(param, 'post')
                    elif vuln_type == 'xss':
                        self._test_xss(param, 'post')
                    elif vuln_type == 'cmd':
                        self._test_cmd_injection(param, 'post')
        
        # 输出结果
        self._print_results()
        return self.results
    
    def _send_request(self, params=None, data=None, cookies=None):
        """发送HTTP请求并测量响应时间"""
        try:
            start_time = time.time()
            response = requests.request(
                method=self.method,
                url=self.target_url,
                params=params,
                data=data,
                cookies=cookies or self.cookies,
                headers=self.headers,
                timeout=self.timeout
            )
            end_time = time.time()
            response_time = end_time - start_time
            return response, response_time
        except RequestException as e:
            return None, None
    
    def _get_normal_response_time(self):
        """获取正常请求的响应时间（基准值）"""
        response_times = []
        for _ in range(3):
            _, rt = self._send_request()
            if rt:
                response_times.append(rt)
            time.sleep(0.5)
        
        if not response_times:
            return 2.0  # 默认基准值
        
        avg_time = sum(response_times) / len(response_times)
        return avg_time
    
    def _test_sqli(self, param, location):
        """测试SQL注入"""
        print(f"[*] 测试SQL注入: {location} 参数 {param}")
        
        # 首先获取基准响应时间
        base_time = self._get_normal_response_time()
        
        # 测试时间盲注
        for payload in self.sqli_time_payloads:
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                try:
                    start = time.time()
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout + 10
                    )
                    elapsed = time.time() - start
                    
                    # 如果响应时间明显增加（大于基准时间 + 3秒），则可能存在SQL注入
                    if elapsed > base_time + 3:
                        result = {
                            'type': 'SQL Injection (Time-Based)',
                            'location': location,
                            'parameter': param,
                            'payload': payload,
                            'confidence': 'HIGH',
                            'evidence': f"响应时间 {elapsed:.2f}s > 基准时间 {base_time:.2f}s + 3s"
                        }
                        self.results.append(result)
                        print(f"[+] 发现潜在SQL注入 (时间盲注): {param}")
                        break  # 找到一个高置信度结果即可
                except RequestException:
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                try:
                    start = time.time()
                    response = requests.post(
                        self.target_url,
                        data=test_data,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout + 10
                    )
                    elapsed = time.time() - start
                    
                    if elapsed > base_time + 3:
                        result = {
                            'type': 'SQL Injection (Time-Based)',
                            'location': location,
                            'parameter': param,
                            'payload': payload,
                            'confidence': 'HIGH',
                            'evidence': f"响应时间 {elapsed:.2f}s > 基准时间 {base_time:.2f}s + 3s"
                        }
                        self.results.append(result)
                        print(f"[+] 发现潜在SQL注入 (时间盲注): {param}")
                        break
                except RequestException:
                    continue
        
        # 测试错误注入
        for payload in self.sqli_error_payloads:
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                try:
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    # 检查常见的SQL错误消息
                    sql_errors = [
                        'SQL syntax', 'MySQL', 'ORA-', 'PostgreSQL', 'SQLite',
                        'unclosed quotation', 'quoted string not properly terminated',
                        'You have an error in your SQL', 'Warning: mysql_',
                        'Unclosed quotation mark after the character string',
                    ]
                    
                    for error in sql_errors:
                        if error.lower() in response.text.lower():
                            result = {
                                'type': 'SQL Injection (Error-Based)',
                                'location': location,
                                'parameter': param,
                                'payload': payload,
                                'confidence': 'HIGH',
                                'evidence': f"检测到SQL错误消息: {error}"
                            }
                            self.results.append(result)
                            print(f"[+] 发现潜在SQL注入 (错误注入): {param}")
                            return
                except RequestException:
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                try:
                    response = requests.post(
                        self.target_url,
                        data=test_data,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    sql_errors = [
                        'SQL syntax', 'MySQL', 'ORA-', 'PostgreSQL', 'SQLite',
                        'unclosed quotation', 'quoted string not properly terminated',
                        'You have an error in your SQL', 'Warning: mysql_',
                        'Unclosed quotation mark after the character string',
                    ]
                    
                    for error in sql_errors:
                        if error.lower() in response.text.lower():
                            result = {
                                'type': 'SQL Injection (Error-Based)',
                                'location': location,
                                'parameter': param,
                                'payload': payload,
                                'confidence': 'HIGH',
                                'evidence': f"检测到SQL错误消息: {error}"
                            }
                            self.results.append(result)
                            print(f"[+] 发现潜在SQL注入 (错误注入): {param}")
                            return
                except RequestException:
                    continue
    
    def _test_xss(self, param, location):
        """测试反射型XSS"""
        print(f"[*] 测试XSS: {location} 参数 {param}")
        
        for payload in self.xss_payloads:
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                try:
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    # 检查payload是否回显在响应中
                    # 注意：需要检查原始payload和URL编码后的版本
                    if payload in response.text:
                        result = {
                            'type': 'Reflected XSS',
                            'location': location,
                            'parameter': param,
                            'payload': payload,
                            'confidence': 'HIGH',
                            'evidence': f"Payload完整回显在响应中"
                        }
                        self.results.append(result)
                        print(f"[+] 发现潜在XSS: {param}")
                        break
                    
                    # 检查部分匹配（可能有HTML编码）
                    # 检查关键函数如alert、onerror等
                    xss_indicators = ['alert(', 'onerror=', 'javascript:', '<script>']
                    for indicator in xss_indicators:
                        if indicator in response.text:
                            # 更仔细检查，确保是我们注入的
                            if payload[:20] in response.text or indicator in payload:
                                result = {
                                    'type': 'Reflected XSS',
                                    'location': location,
                                    'parameter': param,
                                    'payload': payload,
                                    'confidence': 'MEDIUM',
                                    'evidence': f"检测到XSS指示器: {indicator}"
                                }
                                self.results.append(result)
                                print(f"[+] 发现潜在XSS: {param}")
                                break
                except RequestException:
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                try:
                    response = requests.post(
                        self.target_url,
                        data=test_data,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    if payload in response.text:
                        result = {
                            'type': 'Reflected XSS',
                            'location': location,
                            'parameter': param,
                            'payload': payload,
                            'confidence': 'HIGH',
                            'evidence': f"Payload完整回显在响应中"
                        }
                        self.results.append(result)
                        print(f"[+] 发现潜在XSS: {param}")
                        break
                    
                    xss_indicators = ['alert(', 'onerror=', 'javascript:', '<script>']
                    for indicator in xss_indicators:
                        if indicator in response.text:
                            if payload[:20] in response.text or indicator in payload:
                                result = {
                                    'type': 'Reflected XSS',
                                    'location': location,
                                    'parameter': param,
                                    'payload': payload,
                                    'confidence': 'MEDIUM',
                                    'evidence': f"检测到XSS指示器: {indicator}"
                                }
                                self.results.append(result)
                                print(f"[+] 发现潜在XSS: {param}")
                                break
                except RequestException:
                    continue
    
    def _test_cmd_injection(self, param, location):
        """测试命令注入"""
        print(f"[*] 测试命令注入: {location} 参数 {param}")
        
        # 获取基准响应时间
        base_time = self._get_normal_response_time()
        
        for payload in self.cmd_payloads:
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                try:
                    start = time.time()
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout + 10
                    )
                    elapsed = time.time() - start
                    
                    # 检查响应时间延迟
                    if elapsed > base_time + 3:
                        result = {
                            'type': 'Command Injection',
                            'location': location,
                            'parameter': param,
                            'payload': payload,
                            'confidence': 'HIGH',
                            'evidence': f"响应时间 {elapsed:.2f}s > 基准时间 {base_time:.2f}s + 3s"
                        }
                        self.results.append(result)
                        print(f"[+] 发现潜在命令注入: {param}")
                        break
                except RequestException:
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                try:
                    start = time.time()
                    response = requests.post(
                        self.target_url,
                        data=test_data,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout + 10
                    )
                    elapsed = time.time() - start
                    
                    if elapsed > base_time + 3:
                        result = {
                            'type': 'Command Injection',
                            'location': location,
                            'parameter': param,
                            'payload': payload,
                            'confidence': 'HIGH',
                            'evidence': f"响应时间 {elapsed:.2f}s > 基准时间 {base_time:.2f}s + 3s"
                        }
                        self.results.append(result)
                        print(f"[+] 发现潜在命令注入: {param}")
                        break
                except RequestException:
                    continue
    
    def _print_results(self):
        """输出扫描结果"""
        print("\n" + "=" * 60)
        print("[*] 扫描完成")
        print(f"[*] 发现 {len(self.results)} 个潜在漏洞")
        
        if self.results:
            print("\n" + "=" * 60)
            print("漏洞详情:")
            print("=" * 60)
            
            for i, result in enumerate(self.results, 1):
                print(f"\n漏洞 #{i}:")
                print(f"  类型: {result['type']}")
                print(f"  置信度: {result['confidence']}")
                print(f"  位置: {result['location']} 参数 '{result['parameter']}'")
                print(f"  Payload: {result['payload']}")
                print(f"  证据: {result['evidence']}")
        
        print("\n" + "=" * 60)


def load_options():
    """从scanner-options.json加载参数定义"""
    try:
        with open('scanner-options.json', 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def parse_arguments(options_def):
    """解析命令行参数"""
    parser = argparse.ArgumentParser(
        description='Web漏洞扫描器 - 快速检测SQL注入、XSS和命令注入'
    )
    
    # 从配置文件加载参数定义
    if options_def:
        for opt in options_def.get('options', []):
            keyword = opt.get('keyword', '')
            desc = opt.get('desc', '')
            default = opt.get('default')
            required = opt.get('required', False)
            arg_type = opt.get('type', 'string')
            
            # 移除--前缀
            dest_name = keyword.lstrip('-').replace('-', '_')
            
            if arg_type == 'string':
                parser.add_argument(
                    keyword,
                    dest=dest_name,
                    help=desc,
                    default=default,
                    required=required
                )
            elif arg_type == 'int':
                parser.add_argument(
                    keyword,
                    dest=dest_name,
                    type=int,
                    help=desc,
                    default=default,
                    required=required
                )
            elif arg_type == 'list':
                parser.add_argument(
                    keyword,
                    dest=dest_name,
                    nargs='*',
                    help=desc,
                    default=default,
                    required=required
                )
    else:
        # 默认参数定义
        parser.add_argument('--target-url', '-u', required=True, help='目标URL')
        parser.add_argument('--vuln-types', '-t', nargs='*', default=['sqli', 'xss', 'cmd'],
                           help='漏洞类型: sqli, xss, cmd')
        parser.add_argument('--method', '-m', default='GET', help='请求方法: GET 或 POST')
        parser.add_argument('--post-data', '-d', default='{}', help='POST数据 (JSON格式)')
        parser.add_argument('--cookies', '-c', default='{}', help='Cookie (JSON格式)')
        parser.add_argument('--timeout', '-T', type=int, default=10, help='超时时间(秒)')
    
    args = parser.parse_args()
    
    # 解析JSON格式的参数
    options = {
        'target_url': args.target_url if hasattr(args, 'target_url') else args.u,
        'vuln_types': args.vuln_types if hasattr(args, 'vuln_types') else ['sqli', 'xss', 'cmd'],
        'method': args.method if hasattr(args, 'method') else 'GET',
        'timeout': args.timeout if hasattr(args, 'timeout') else 10,
    }
    
    # 解析POST数据
    if hasattr(args, 'post_data') and args.post_data:
        try:
            options['post_data'] = json.loads(args.post_data)
        except json.JSONDecodeError:
            options['post_data'] = {}
    else:
        options['post_data'] = {}
    
    # 解析Cookie
    if hasattr(args, 'cookies') and args.cookies:
        try:
            options['cookies'] = json.loads(args.cookies)
        except json.JSONDecodeError:
            options['cookies'] = {}
    else:
        options['cookies'] = {}
    
    return options


def main():
    """主函数"""
    print("=" * 60)
    print("Web Vulnerability Scanner v1.0")
    print("快速检测SQL注入、反射型XSS和命令注入")
    print("=" * 60)
    
    # 加载参数定义
    options_def = load_options()
    
    # 解析命令行参数
    options = parse_arguments(options_def)
    
    # 创建扫描器并执行扫描
    scanner = VulnerabilityScanner(options)
    results = scanner.scan()
    
    # 保存结果到文件
    if results:
        with open('scan_results.json', 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print("[*] 结果已保存到 scan_results.json")


if __name__ == '__main__':
    main()
