#!/usr/bin/env python3
"""
Web Vulnerability Scanner - 快速检测SQL注入、反射型XSS和命令注入
改进版本：增强检测逻辑、优化参数处理、改进调试输出
"""

import argparse
import json
import re
import time
import sys
from urllib.parse import urlparse, urlencode, parse_qs, quote_plus
import requests
from requests.exceptions import RequestException


class VulnerabilityScanner:
    """漏洞扫描器核心类"""
    
    def __init__(self, options):
        self.target_url = options.get('target_url')
        self.vuln_types = options.get('vuln_types', ['sqli', 'xss', 'cmd'])
        self.method = options.get('method', 'GET').upper()
        self.post_data = options.get('post_data', {})
        self.post_content_type = options.get('post_content_type', 'form')  # form 或 json
        self.cookies = options.get('cookies', {})
        self.timeout = options.get('timeout', 10)
        self.headers = options.get('headers', {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.results = []
        self.debug = options.get('debug', True)  # 启用调试输出
        
        # SQL注入payloads - 基于时间盲注和布尔盲注
        self.sqli_time_payloads = [
            "' AND SLEEP(5)-- ",
            "' OR SLEEP(5)-- ",
            "1' AND SLEEP(5)-- ",
            "1 OR SLEEP(5)-- ",
            "1 AND SLEEP(5)#",
            "'; WAITFOR DELAY '0:0:5'--",  # SQL Server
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
        
        # XSS payloads - 只使用高置信度的payload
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
            # Linux/Unix 兼容
            "; sleep 5 #",
            "| sleep 5 #",
            "&& sleep 5 #",
            "|| sleep 5 #",
            "`sleep 5`",
            "$(sleep 5)",
            # Windows 兼容
            "& timeout 5",
            "| timeout 5",
            "&& timeout 5",
            "|| ping -n 5 127.0.0.1",
            "; ping -n 5 127.0.0.1",
        ]
        
        # 时间盲注配置
        self.time_based_config = {
            'delay_seconds': 5,  # payload中的延迟时间
            'threshold_factor': 2.5,  # 响应时间需要超过基准时间的倍数
            'min_delay_difference': 3.0,  # 最小延迟差异（秒）
            'test_count': 3,  # 每个payload测试次数
        }
    
    def scan(self):
        """执行扫描"""
        print(f"[*] 开始扫描目标: {self.target_url}")
        print(f"[*] 检测类型: {', '.join(self.vuln_types)}")
        print(f"[*] 请求方法: {self.method}")
        print(f"[*] POST内容类型: {self.post_content_type}")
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
    
    def _debug_print(self, message, level='INFO'):
        """调试输出"""
        if self.debug:
            timestamp = time.strftime('%H:%M:%S')
            print(f"[{timestamp}] [{level}] {message}")
    
    def _send_request(self, params=None, data=None, cookies=None, content_type=None):
        """
        发送HTTP请求并测量响应时间
        支持表单和JSON格式的POST数据
        """
        try:
            headers = self.headers.copy()
            
            # 根据内容类型设置请求头
            if content_type == 'json':
                headers['Content-Type'] = 'application/json'
            elif content_type == 'form':
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
            
            start_time = time.time()
            
            if self.method == 'GET':
                response = requests.get(
                    self.target_url,
                    params=params,
                    cookies=cookies or self.cookies,
                    headers=headers,
                    timeout=self.timeout
                )
            elif self.method == 'POST':
                if content_type == 'json':
                    response = requests.post(
                        self.target_url,
                        json=data,
                        cookies=cookies or self.cookies,
                        headers=headers,
                        timeout=self.timeout
                    )
                else:
                    response = requests.post(
                        self.target_url,
                        data=data,
                        cookies=cookies or self.cookies,
                        headers=headers,
                        timeout=self.timeout
                    )
            else:
                return None, None, None
            
            end_time = time.time()
            response_time = end_time - start_time
            return response, response_time, response.text
        except RequestException as e:
            self._debug_print(f"请求失败: {str(e)}", 'ERROR')
            return None, None, None
    
    def _get_normal_response_time(self, test_count=3):
        """
        获取正常请求的响应时间（基准值）
        多次测试取平均值，排除异常值
        """
        self._debug_print(f"获取基准响应时间，测试次数: {test_count}")
        
        response_times = []
        for i in range(test_count):
            _, rt, _ = self._send_request()
            if rt:
                response_times.append(rt)
                self._debug_print(f"基准测试 {i+1}/{test_count}: {rt:.3f}s")
            time.sleep(0.2)  # 短暂间隔避免请求过于频繁
        
        if not response_times:
            self._debug_print("无法获取基准响应时间，使用默认值: 2.0s", 'WARNING')
            return 2.0
        
        # 排序并排除异常值（去掉最高和最低值）
        if len(response_times) >= 3:
            sorted_times = sorted(response_times)
            filtered_times = sorted_times[1:-1]  # 去掉最高和最低
            avg_time = sum(filtered_times) / len(filtered_times)
        else:
            avg_time = sum(response_times) / len(response_times)
        
        self._debug_print(f"基准响应时间平均值: {avg_time:.3f}s")
        return avg_time
    
    def _test_sqli(self, param, location):
        """测试SQL注入"""
        print(f"[*] 测试SQL注入: {location} 参数 {param}")
        
        # 首先获取基准响应时间
        base_time = self._get_normal_response_time(test_count=3)
        
        # 测试时间盲注 - 多次测试取平均值
        for payload in self.sqli_time_payloads:
            self._debug_print(f"测试时间盲注Payload: {repr(payload)}")
            
            # 构造测试请求
            test_times = []
            success_count = 0
            
            for test_round in range(self.time_based_config['test_count']):
                if location == 'url':
                    parsed_url = urlparse(self.target_url)
                    query_params = parse_qs(parsed_url.query)
                    original_value = query_params[param][0]
                    
                    # URL编码payload
                    encoded_payload = quote_plus(original_value + payload)
                    query_params[param] = [original_value + payload]
                    test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                    
                    self._debug_print(f"测试URL: {test_url}")
                    
                    try:
                        start = time.time()
                        response = requests.get(
                            test_url,
                            cookies=self.cookies,
                            headers=self.headers,
                            timeout=self.timeout + self.time_based_config['delay_seconds'] + 5
                        )
                        elapsed = time.time() - start
                        test_times.append(elapsed)
                        
                        self._debug_print(f"响应时间: {elapsed:.3f}s, 状态码: {response.status_code}")
                        
                        # 检查是否超过阈值
                        threshold = base_time * self.time_based_config['threshold_factor']
                        min_threshold = base_time + self.time_based_config['min_delay_difference']
                        effective_threshold = max(threshold, min_threshold)
                        
                        if elapsed > effective_threshold:
                            success_count += 1
                            self._debug_print(f"超过阈值 {effective_threshold:.3f}s，标记为可能存在漏洞")
                        
                    except RequestException as e:
                        self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                        continue
                
                elif location == 'post':
                    original_value = self.post_data[param]
                    test_data = self.post_data.copy()
                    test_data[param] = original_value + payload
                    
                    self._debug_print(f"测试POST数据: {test_data}")
                    
                    try:
                        start = time.time()
                        
                        if self.post_content_type == 'json':
                            response = requests.post(
                                self.target_url,
                                json=test_data,
                                cookies=self.cookies,
                                headers={**self.headers, 'Content-Type': 'application/json'},
                                timeout=self.timeout + self.time_based_config['delay_seconds'] + 5
                            )
                        else:
                            response = requests.post(
                                self.target_url,
                                data=test_data,
                                cookies=self.cookies,
                                headers={**self.headers, 'Content-Type': 'application/x-www-form-urlencoded'},
                                timeout=self.timeout + self.time_based_config['delay_seconds'] + 5
                            )
                        
                        elapsed = time.time() - start
                        test_times.append(elapsed)
                        
                        self._debug_print(f"响应时间: {elapsed:.3f}s, 状态码: {response.status_code}")
                        
                        # 检查是否超过阈值
                        threshold = base_time * self.time_based_config['threshold_factor']
                        min_threshold = base_time + self.time_based_config['min_delay_difference']
                        effective_threshold = max(threshold, min_threshold)
                        
                        if elapsed > effective_threshold:
                            success_count += 1
                            self._debug_print(f"超过阈值 {effective_threshold:.3f}s，标记为可能存在漏洞")
                        
                    except RequestException as e:
                        self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                        continue
                
                # 测试间隔
                time.sleep(0.3)
            
            # 分析测试结果
            if test_times:
                avg_test_time = sum(test_times) / len(test_times)
                self._debug_print(f"Payload平均响应时间: {avg_test_time:.3f}s")
                
                # 计算阈值
                threshold = base_time * self.time_based_config['threshold_factor']
                min_threshold = base_time + self.time_based_config['min_delay_difference']
                effective_threshold = max(threshold, min_threshold)
                
                # 判断条件：多次测试中超过阈值的次数 >= 2/3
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
                    break  # 找到一个高置信度结果即可
        
        # 测试错误注入
        for payload in self.sqli_error_payloads:
            self._debug_print(f"测试错误注入Payload: {repr(payload)}")
            
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                self._debug_print(f"测试URL: {test_url}")
                
                try:
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    self._debug_print(f"响应状态码: {response.status_code}")
                    self._debug_print(f"响应内容长度: {len(response.text)} 字符")
                    
                    # 检查常见的SQL错误消息
                    sql_errors = [
                        'SQL syntax', 'MySQL', 'ORA-', 'PostgreSQL', 'SQLite',
                        'unclosed quotation', 'quoted string not properly terminated',
                        'You have an error in your SQL', 'Warning: mysql_',
                        'Unclosed quotation mark after the character string',
                        'syntax error', 'near', 'error in your SQL',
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
                            self._debug_print(f"确认存在错误注入漏洞: {param}", 'SUCCESS')
                            return
                except RequestException as e:
                    self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                self._debug_print(f"测试POST数据: {test_data}")
                
                try:
                    if self.post_content_type == 'json':
                        response = requests.post(
                            self.target_url,
                            json=test_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/json'},
                            timeout=self.timeout
                        )
                    else:
                        response = requests.post(
                            self.target_url,
                            data=test_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/x-www-form-urlencoded'},
                            timeout=self.timeout
                        )
                    
                    self._debug_print(f"响应状态码: {response.status_code}")
                    
                    sql_errors = [
                        'SQL syntax', 'MySQL', 'ORA-', 'PostgreSQL', 'SQLite',
                        'unclosed quotation', 'quoted string not properly terminated',
                        'You have an error in your SQL', 'Warning: mysql_',
                        'Unclosed quotation mark after the character string',
                        'syntax error', 'near', 'error in your SQL',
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
                            self._debug_print(f"确认存在错误注入漏洞: {param}", 'SUCCESS')
                            return
                except RequestException as e:
                    self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                    continue
    
    def _test_xss(self, param, location):
        """测试反射型XSS - 只输出高置信度结果"""
        print(f"[*] 测试XSS: {location} 参数 {param}")
        
        for payload in self.xss_payloads:
            self._debug_print(f"测试XSS Payload: {repr(payload)}")
            
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                self._debug_print(f"测试URL: {test_url}")
                
                try:
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout
                    )
                    
                    self._debug_print(f"响应状态码: {response.status_code}")
                    self._debug_print(f"响应内容长度: {len(response.text)} 字符")
                    
                    # 高置信度条件：payload完整回显在响应中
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
                        self._debug_print(f"确认存在XSS漏洞: {param}", 'SUCCESS')
                        break
                    
                    # 打印响应内容的前500字符用于调试
                    preview_length = min(500, len(response.text))
                    self._debug_print(f"响应内容预览: {response.text[:preview_length]}...")
                    
                except RequestException as e:
                    self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                self._debug_print(f"测试POST数据: {test_data}")
                
                try:
                    if self.post_content_type == 'json':
                        response = requests.post(
                            self.target_url,
                            json=test_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/json'},
                            timeout=self.timeout
                        )
                    else:
                        response = requests.post(
                            self.target_url,
                            data=test_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/x-www-form-urlencoded'},
                            timeout=self.timeout
                        )
                    
                    self._debug_print(f"响应状态码: {response.status_code}")
                    
                    # 高置信度条件：payload完整回显在响应中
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
                        self._debug_print(f"确认存在XSS漏洞: {param}", 'SUCCESS')
                        break
                    
                    # 打印响应内容的前500字符用于调试
                    preview_length = min(500, len(response.text))
                    self._debug_print(f"响应内容预览: {response.text[:preview_length]}...")
                    
                except RequestException as e:
                    self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                    continue
    
    def _test_cmd_injection(self, param, location):
        """测试命令注入 - 兼容Windows和Linux"""
        print(f"[*] 测试命令注入: {location} 参数 {param}")
        
        # 获取基准响应时间
        base_time = self._get_normal_response_time(test_count=3)
        
        for payload in self.cmd_payloads:
            self._debug_print(f"测试命令注入Payload: {repr(payload)}")
            
            if location == 'url':
                parsed_url = urlparse(self.target_url)
                query_params = parse_qs(parsed_url.query)
                original_value = query_params[param][0]
                query_params[param] = [original_value + payload]
                test_url = parsed_url._replace(query=urlencode(query_params, doseq=True)).geturl()
                
                self._debug_print(f"测试URL: {test_url}")
                
                try:
                    start = time.time()
                    response = requests.get(
                        test_url,
                        cookies=self.cookies,
                        headers=self.headers,
                        timeout=self.timeout + 15  # 增加超时时间以适应命令执行
                    )
                    elapsed = time.time() - start
                    
                    self._debug_print(f"响应时间: {elapsed:.3f}s, 状态码: {response.status_code}")
                    
                    # 计算阈值
                    threshold = base_time * self.time_based_config['threshold_factor']
                    min_threshold = base_time + self.time_based_config['min_delay_difference']
                    effective_threshold = max(threshold, min_threshold)
                    
                    # 检查响应时间延迟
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
                    
                    # 打印响应内容的前500字符用于调试
                    preview_length = min(500, len(response.text))
                    self._debug_print(f"响应内容预览: {response.text[:preview_length]}...")
                    
                except RequestException as e:
                    self._debug_print(f"请求失败: {str(e)}", 'ERROR')
                    continue
            
            elif location == 'post':
                original_value = self.post_data[param]
                test_data = self.post_data.copy()
                test_data[param] = original_value + payload
                
                self._debug_print(f"测试POST数据: {test_data}")
                
                try:
                    start = time.time()
                    
                    if self.post_content_type == 'json':
                        response = requests.post(
                            self.target_url,
                            json=test_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/json'},
                            timeout=self.timeout + 15
                        )
                    else:
                        response = requests.post(
                            self.target_url,
                            data=test_data,
                            cookies=self.cookies,
                            headers={**self.headers, 'Content-Type': 'application/x-www-form-urlencoded'},
                            timeout=self.timeout + 15
                        )
                    
                    elapsed = time.time() - start
                    
                    self._debug_print(f"响应时间: {elapsed:.3f}s, 状态码: {response.status_code}")
                    
                    # 计算阈值
                    threshold = base_time * self.time_based_config['threshold_factor']
                    min_threshold = base_time + self.time_based_config['min_delay_difference']
                    effective_threshold = max(threshold, min_threshold)
                    
                    # 检查响应时间延迟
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
                    
                    # 打印响应内容的前500字符用于调试
                    preview_length = min(500, len(response.text))
                    self._debug_print(f"响应内容预览: {response.text[:preview_length]}...")
                    
                except RequestException as e:
                    self._debug_print(f"请求失败: {str(e)}", 'ERROR')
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
            short_opt = opt.get('short', '')
            desc = opt.get('desc', '')
            default = opt.get('default')
            required = opt.get('required', False)
            arg_type = opt.get('type', 'string')
            
            # 移除--前缀
            dest_name = keyword.lstrip('-').replace('-', '_')
            
            # 准备参数
            args_list = []
            if short_opt:
                args_list.append(short_opt)
            args_list.append(keyword)
            
            if arg_type == 'string':
                parser.add_argument(
                    *args_list,
                    dest=dest_name,
                    help=desc,
                    default=default,
                    required=required
                )
            elif arg_type == 'int':
                parser.add_argument(
                    *args_list,
                    dest=dest_name,
                    type=int,
                    help=desc,
                    default=default,
                    required=required
                )
            elif arg_type == 'list':
                parser.add_argument(
                    *args_list,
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
        parser.add_argument('--post-content-type', '-c', default='form', 
                           help='POST内容类型: form 或 json')
        parser.add_argument('--cookies', '-k', default='{}', help='Cookie (JSON格式)')
        parser.add_argument('--timeout', '-T', type=int, default=10, help='超时时间(秒)')
        parser.add_argument('--debug', action='store_true', default=True, help='启用调试输出')
    
    args = parser.parse_args()
    
    # 解析JSON格式的参数
    options = {
        'target_url': args.target_url if hasattr(args, 'target_url') else args.u,
        'vuln_types': args.vuln_types if hasattr(args, 'vuln_types') else ['sqli', 'xss', 'cmd'],
        'method': args.method if hasattr(args, 'method') else 'GET',
        'timeout': args.timeout if hasattr(args, 'timeout') else 10,
        'debug': args.debug if hasattr(args, 'debug') else True,
    }
    
    # 解析POST内容类型
    if hasattr(args, 'post_content_type'):
        options['post_content_type'] = args.post_content_type
    else:
        options['post_content_type'] = 'form'
    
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
    print("Web Vulnerability Scanner v1.1")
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
