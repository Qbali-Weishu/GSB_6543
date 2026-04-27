#!/usr/bin/env python3
"""
Web Vulnerability Scanner - 快速检测SQL注入、反射型XSS和命令注入
改进版本：统一请求方法、正确URL编码、Debug默认关闭
"""

import argparse
import json
import re
import time
from urllib.parse import urlparse, urlencode, parse_qs, quote_plus, urlunparse
import requests
from requests.exceptions import RequestException


class VulnerabilityScanner:
    """漏洞扫描器核心类"""
    
    def __init__(self, options):
        self.target_url = options.get('target_url')
        self.vuln_types = options.get('vuln_types', ['sqli', 'xss', 'cmd'])
        self.method = options.get('method', 'GET').upper()
        self.post_data = options.get('post_data', {})
        self.post_content_type = options.get('post_content_type', 'form')
        self.cookies = options.get('cookies', {})
        self.timeout = options.get('timeout', 10)
        self.headers = options.get('headers', {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.results = []
        self.debug = options.get('debug', False)
        
        # SQL注入payloads
        self.sqli_time_payloads = [
            "' AND SLEEP(5)-- ",
            "' OR SLEEP(5)-- ",
            "1' AND SLEEP(5)-- ",
            "1 OR SLEEP(5)-- ",
            "1 AND SLEEP(5)#",
            "'; WAITFOR DELAY '0:0:5'--",
            "1' AND SLEEP(5)='1",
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
        
        # XSS payloads - 高置信度
        self.xss_payloads = [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "javascript:alert(1)",
            "';alert(1)//",
            "\"><script>alert(1)</script>",
            "<svg onload=alert(1)>",
            "<body onload=alert(1)>",
        ]
        
        # 命令注入payloads - 兼容Windows和Linux
        self.cmd_payloads = [
            # Linux/Unix
            "; sleep 5 #",
            "| sleep 5 #",
            "&& sleep 5 #",
            "|| sleep 5 #",
            "`sleep 5`",
            "$(sleep 5)",
            # Windows
            "& timeout 5",
            "| timeout 5",
            "&& timeout 5",
            "|| ping -n 5 127.0.0.1",
            "; ping -n 5 127.0.0.1",
        ]
        
        # 时间盲注配置
        self.time_based_config = {
            'delay_seconds': 5,
            'threshold_factor': 2.5,
            'min_delay_difference': 3.0,
            'test_count': 3,
        }
    
    def scan(self):
        """执行扫描"""
        print(f"[*] 开始扫描目标: {self.target_url}")
        print(f"[*] 检测类型: {', '.join(self.vuln_types)}")
        print(f"[*] 请求方法: {self.method}")
        if self.debug:
            print(f"[*] 调试模式: 已启用")
        print("=" * 60)
        
        parsed_url = urlparse(self.target_url)
        query_params = parse_qs(parsed_url.query)
        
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
        
        self._print_results()
        return self.results
    
    def _debug_print(self, message, level='INFO'):
        """调试输出"""
        if self.debug:
            timestamp = time.strftime('%H:%M:%S')
            print(f"[{timestamp}] [{level}] {message}")
    
    def _build_test_url(self, param, payload):
        """
        构建测试URL，正确使用URL编码
        """
        parsed_url = urlparse(self.target_url)
        query_params = parse_qs(parsed_url.query)
        
        original_value = query_params[param][0]
        test_value = original_value + payload
        
        # 使用quote_plus对参数值进行编码
        query_params[param] = [test_value]
        
        # 重新构建URL
        test_url = parsed_url._replace(
            query=urlencode(query_params, doseq=True)
        ).geturl()
        
        return test_url
    
    def _send_request_with_payload(self, param, payload, location, extra_timeout=0):
        """
        统一的请求发送方法
        返回: (response, response_time, response_text)
        """
        try:
            start_time = time.time()
            
            if location == 'url':
                test_url = self._build_test_url(param, payload)
                self._debug_print(f"测试URL: {test_url}")
                
                response = requests.get(
                    test_url,
                    cookies=self.cookies,
                    headers=self.headers,
                    timeout=self.timeout + extra_timeout
                )
            else:
                test_data = self.post_data.copy()
                test_data[param] = self.post_data[param] + payload
                self._debug_print(f"测试POST数据: {test_data}")
                
                if self.post_content_type == 'json':
                    response = requests.post(
                        self.target_url,
                        json=test_data,
                        cookies=self.cookies,
                        headers={**self.headers, 'Content-Type': 'application/json'},
                        timeout=self.timeout + extra_timeout
                    )
                else:
                    response = requests.post(
                        self.target_url,
                        data=test_data,
                        cookies=self.cookies,
                        headers={**self.headers, 'Content-Type': 'application/x-www-form-urlencoded'},
                        timeout=self.timeout + extra_timeout
                    )
            
            end_time = time.time()
            response_time = end_time - start_time
            
            self._debug_print(f"响应时间: {response_time:.3f}s, 状态码: {response.status_code}")
            
            return response, response_time, response.text
            
        except RequestException as e:
            self._debug_print(f"请求失败: {str(e)}", 'ERROR')
            return None, None, None
    
    def _get_normal_response_time(self, test_count=3):
        """获取正常请求的响应时间（基准值）"""
        self._debug_print(f"获取基准响应时间，测试次数: {test_count}")
        
        response_times = []
        for i in range(test_count):
            try:
                start = time.time()
                if self.method == 'GET':
                    requests.get(
                        self.target_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                else:
                    if self.post_content_type == 'json':
                        requests.post(
                            self.target_url,
                            json=self.post_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/json'},
                            timeout=self.timeout
                        )
                    else:
                        requests.post(
                            self.target_url,
                            data=self.post_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/x-www-form-urlencoded'},
                            timeout=self.timeout
                        )
                elapsed = time.time() - start
                response_times.append(elapsed)
                self._debug_print(f"基准测试 {i+1}/{test_count}: {elapsed:.3f}s")
            except RequestException:
                continue
            time.sleep(0.2)
        
        if not response_times:
            self._debug_print("无法获取基准响应时间，使用默认值: 2.0s", 'WARNING')
            return 2.0
        
        if len(response_times) >= 3:
            sorted_times = sorted(response_times)
            filtered_times = sorted_times[1:-1]
            avg_time = sum(filtered_times) / len(filtered_times)
        else:
            avg_time = sum(response_times) / len(response_times)
        
        self._debug_print(f"基准响应时间平均值: {avg_time:.3f}s")
        return avg_time
    
    def _test_sqli(self, param, location):
        """测试SQL注入"""
        print(f"[*] 测试SQL注入: {location} 参数 {param}")
        
        base_time = self._get_normal_response_time(test_count=3)
        
        # 测试时间盲注
        for payload in self.sqli_time_payloads:
            self._debug_print(f"测试时间盲注Payload: {repr(payload)}")
            
            test_times = []
            success_count = 0
            
            for test_round in range(self.time_based_config['test_count']):
                extra_timeout = self.time_based_config['delay_seconds'] + 5
                response, elapsed, text = self._send_request_with_payload(
                    param, payload, location, extra_timeout
                )
                
                if elapsed is not None:
                    test_times.append(elapsed)
                    
                    threshold = base_time * self.time_based_config['threshold_factor']
                    min_threshold = base_time + self.time_based_config['min_delay_difference']
                    effective_threshold = max(threshold, min_threshold)
                    
                    if elapsed > effective_threshold:
                        success_count += 1
                        self._debug_print(f"超过阈值 {effective_threshold:.3f}s，标记为可能存在漏洞")
                
                time.sleep(0.3)
            
            if test_times:
                avg_test_time = sum(test_times) / len(test_times)
                self._debug_print(f"Payload平均响应时间: {avg_test_time:.3f}s")
                
                threshold = base_time * self.time_based_config['threshold_factor']
                min_threshold = base_time + self.time_based_config['min_delay_difference']
                effective_threshold = max(threshold, min_threshold)
                
                required_successes = (self.time_based_config['test_count'] * 2) // 3
                if success_count >= required_successes and avg_test_time > effective_threshold:
                    result = {
                        'type': 'SQL Injection (Time-Based)',
                        'location': location,
                        'parameter': param,
                        'payload': payload,
                        'confidence': 'HIGH',
                        'evidence': f"平均响应时间 {avg_test_time:.2f}s > 阈值 {effective_threshold:.2f}s, 成功测试次数 {success_count}/{self.time_based_config['test_count']}"
                    }
                    self.results.append(result)
                    print(f"[+] 发现潜在SQL注入 (时间盲注): {param}")
                    self._debug_print(f"确认存在时间盲注漏洞: {param}", 'SUCCESS')
                    break
        
        # 测试错误注入
        for payload in self.sqli_error_payloads:
            self._debug_print(f"测试错误注入Payload: {repr(payload)}")
            
            response, elapsed, text = self._send_request_with_payload(
                param, payload, location
            )
            
            if text is None:
                continue
            
            self._debug_print(f"响应内容长度: {len(text)} 字符")
            
            sql_errors = [
                'SQL syntax', 'MySQL', 'ORA-', 'PostgreSQL', 'SQLite',
                'unclosed quotation', 'quoted string not properly terminated',
                'You have an error in your SQL', 'Warning: mysql_',
                'Unclosed quotation mark after the character string',
                'syntax error', 'near', 'error in your SQL',
            ]
            
            for error in sql_errors:
                if error.lower() in text.lower():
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
                    self._debug_print(f"确认存在错误注入漏洞: {param}", 'SUCCESS')
                    return
    
    def _test_xss(self, param, location):
        """测试反射型XSS - 只输出高置信度结果"""
        print(f"[*] 测试XSS: {location} 参数 {param}")
        
        for payload in self.xss_payloads:
            self._debug_print(f"测试XSS Payload: {repr(payload)}")
            
            response, elapsed, text = self._send_request_with_payload(
                param, payload, location
            )
            
            if text is None:
                continue
            
            # 高置信度条件：payload完整回显在响应中
            if payload in text:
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
                self._debug_print(f"确认存在XSS漏洞: {param}", 'SUCCESS')
                break
            
            # 调试输出响应预览
            preview_length = min(500, len(text))
            self._debug_print(f"响应内容预览: {text[:preview_length]}...")
    
    def _test_cmd_injection(self, param, location):
        """测试命令注入 - 兼容Windows和Linux"""
        print(f"[*] 测试命令注入: {location} 参数 {param}")
        
        base_time = self._get_normal_response_time(test_count=3)
        
        for payload in self.cmd_payloads:
            self._debug_print(f"测试命令注入Payload: {repr(payload)}")
            
            extra_timeout = 15
            response, elapsed, text = self._send_request_with_payload(
                param, payload, location, extra_timeout
            )
            
            if elapsed is None:
                continue
            
            threshold = base_time * self.time_based_config['threshold_factor']
            min_threshold = base_time + self.time_based_config['min_delay_difference']
            effective_threshold = max(threshold, min_threshold)
            
            if elapsed > effective_threshold:
                result = {
                    'type': 'Command Injection',
                    'location': location,
                    'parameter': param,
                    'payload': payload,
                    'confidence': 'HIGH',
                    'evidence': f"响应时间 {elapsed:.2f}s > 阈值 {effective_threshold:.2f}s"
                }
                self.results.append(result)
                print(f"[+] 发现潜在命令注入: {param}")
                self._debug_print(f"确认存在命令注入漏洞: {param}", 'SUCCESS')
                break
            
            # 调试输出响应预览
            if text:
                preview_length = min(500, len(text))
                self._debug_print(f"响应内容预览: {text[:preview_length]}...")
    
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
    
    if options_def:
        for opt in options_def.get('options', []):
            keyword = opt.get('keyword', '')
            short_opt = opt.get('short', '')
            desc = opt.get('desc', '')
            default = opt.get('default')
            required = opt.get('required', False)
            arg_type = opt.get('type', 'string')
            
            dest_name = keyword.lstrip('-').replace('-', '_')
            args_list = []
            if short_opt:
                args_list.append(short_opt)
            args_list.append(keyword)
            
            if arg_type == 'string':
                parser.add_argument(
                    *args_list, dest=dest_name, help=desc, default=default, required=required
                )
            elif arg_type == 'int':
                parser.add_argument(
                    *args_list, dest=dest_name, type=int, help=desc, default=default, required=required
                )
            elif arg_type == 'list':
                parser.add_argument(
                    *args_list, dest=dest_name, nargs='*', help=desc, default=default, required=required
                )
            elif arg_type == 'boolean':
                parser.add_argument(
                    *args_list, dest=dest_name, action='store_true', help=desc, default=default
                )
    else:
        parser.add_argument('--target-url', '-u', required=True, help='目标URL')
        parser.add_argument('--vuln-types', '-t', nargs='*', default=['sqli', 'xss', 'cmd'],
                           help='漏洞类型: sqli, xss, cmd')
        parser.add_argument('--method', '-m', default='GET', help='请求方法: GET 或 POST')
        parser.add_argument('--post-data', '-d', default='{}', help='POST数据 (JSON格式)')
        parser.add_argument('--post-content-type', '-c', default='form', 
                           help='POST内容类型: form 或 json')
        parser.add_argument('--cookies', '-k', default='{}', help='Cookie (JSON格式)')
        parser.add_argument('--timeout', '-T', type=int, default=10, help='超时时间(秒)')
        parser.add_argument('--debug', '-D', action='store_true', default=False, 
                           help='启用调试输出')
    
    args = parser.parse_args()
    
    options = {
        'target_url': args.target_url if hasattr(args, 'target_url') else args.u,
        'vuln_types': args.vuln_types if hasattr(args, 'vuln_types') else ['sqli', 'xss', 'cmd'],
        'method': args.method if hasattr(args, 'method') else 'GET',
        'timeout': args.timeout if hasattr(args, 'timeout') else 10,
        'debug': args.debug if hasattr(args, 'debug') else False,
    }
    
    if hasattr(args, 'post_content_type'):
        options['post_content_type'] = args.post_content_type
    else:
        options['post_content_type'] = 'form'
    
    if hasattr(args, 'post_data') and args.post_data:
        try:
            options['post_data'] = json.loads(args.post_data)
        except json.JSONDecodeError:
            options['post_data'] = {}
    else:
        options['post_data'] = {}
    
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
    print("Web Vulnerability Scanner v1.2")
    print("快速检测SQL注入、反射型XSS和命令注入")
    print("=" * 60)
    
    options_def = load_options()
    options = parse_arguments(options_def)
    
    scanner = VulnerabilityScanner(options)
    results = scanner.scan()
    
    if results:
        with open('scan_results.json', 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print("[*] 结果已保存到 scan_results.json")


if __name__ == '__main__':
    main()
