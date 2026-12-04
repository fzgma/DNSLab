"""使用 Python 标准库与本地回环服务器验证真实查询命令。

CTest 使用 --all 运行套件；--list-cases 和 --case 用于单案例调试。
"""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import shutil
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "tls"
CA_FILE = FIXTURES / "ca.pem"
EXECUTABLE = None
CASES = {}


from cli_test_runner import ChineseArgumentParser


def case(function):
    """登记一个可单独调试的测试场景。"""
    CASES[function.__name__] = function
    return function


def require(condition, message):
    """检查测试条件，失败时给出场景说明。"""
    if not condition:
        raise AssertionError(message)


@contextmanager
def crl_server():
    """在回环地址提供签名撤销列表，并在测试结束后关闭服务。"""
    payload = (FIXTURES / "root.crl").read_bytes()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            """仅返回本测试 CA 的撤销列表，拒绝其他路径。"""
            if self.path != "/dnslab-test-root.crl":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/pkix-crl")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            """抑制 HTTP 服务的常规日志，保持测试输出清晰。"""
            pass

    class ExclusiveServer(HTTPServer):
        # POSIX 允许在 TIME_WAIT 后重新绑定，但不允许第二个监听者共享端口。
        allow_reuse_address = os.name != "nt"
        allow_reuse_port = False

        def server_bind(self):
            """按平台规则独占监听端口并允许安全的测试重绑。"""
            if os.name == "nt":
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            super().server_bind()

    try:
        server = ExclusiveServer(("127.0.0.1", 18453), Handler)
    except OSError as error:
        raise RuntimeError("无法绑定测试 CRL 地址 127.0.0.1:18453；"
                           "请检查端口是否被其他测试或进程占用，测试不会终止其他进程。") from error
    worker = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.05),
                              name="dnslab-test-crl")
    worker.start()
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)
        require(not worker.is_alive(), "CRL 测试服务未能停止")


def read_exact(stream, length):
    """读取指定长度的数据，提前关闭或超时立即失败。"""
    result = bytearray()
    while len(result) < length:
        chunk = stream.recv(length - len(result))
        if not chunk:
            raise EOFError(f"对端在读取 {len(result)}/{length} 字节后关闭连接")
        result.extend(chunk)
    return bytes(result)


def response_packet(query, kind="A", rcode=0, truncated=False):
    """以请求为基础构造指定回答与状态码的 DNS 报文。"""
    result = bytearray(query)
    result[2:4] = struct.pack("!H", 0x8180 | (0x0200 if truncated else 0) | rcode)
    if kind is None:
        return bytes(result)
    result[6:8] = b"\x00\x01"
    record_type, payload = {
        "A": (1, b"\xc0\x00\x02\x0a"),
        "AAAA": (28, bytes.fromhex("20010db8000000000000000000000001")),
        "CNAME": (5, b"\x05alias\xc0\x0c"),
    }[kind]
    result.extend(b"\xc0\x0c" + struct.pack("!HHIH", record_type, 1, 60, len(payload)))
    result.extend(payload)
    return bytes(result)


def send_http(stream, body, status=200, content_type="application/dns-message",
              extra_headers=(), chunked=False, fragmented=False):
    """发送具有指定类型、状态及分块方式的 HTTP 测试响应。"""
    headers = [f"HTTP/1.1 {status} OK", f"Content-Type: {content_type}",
               "Connection: close"]
    if chunked:
        headers.append("Transfer-Encoding: chunked")
    else:
        headers.append(f"Content-Length: {len(body)}")
    headers.extend(extra_headers)
    stream.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
    if chunked:
        for offset in range(0, len(body), 7):
            part = body[offset:offset + 7]
            stream.sendall(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
        stream.sendall(b"0\r\n\r\n")
    elif fragmented:
        for offset in range(0, len(body), 3):
            stream.sendall(body[offset:offset + 3])
    else:
        stream.sendall(body)


class ServerTlsStream:
    """在固定截止时间内完成可取消的非阻塞 TLS 操作，仅由工作线程使用。"""

    def __init__(self, stream, stop, deadline, waiting):
        """保存同一连接的套接字、停止信号、截止时间及实际等待事件。"""
        self.stream = stream
        self.stop = stop
        self.deadline = deadline
        self.waiting = waiting
        self.stream.setblocking(False)

    def _remaining(self):
        """在每次操作和等待前检查取消与绝对截止时间。"""
        if self.stop.is_set():
            raise ConnectionAbortedError("TLS 测试服务已取消当前操作")
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("TLS 测试服务操作超时")
        return remaining

    def _perform(self, operation, name):
        """按 TLS 实际需要等待读或写，重试原操作且不重置总预算。"""
        while True:
            self._remaining()
            try:
                return operation()
            except ssl.SSLWantReadError:
                readable, writable = [self.stream], []
                self.waiting[name, "read"].set()
            except ssl.SSLWantWriteError:
                readable, writable = [], [self.stream]
                self.waiting[name, "write"].set()
            select.select(readable, writable, [], min(0.05, self._remaining()))

    def do_handshake(self):
        """完成可被停止信号及时中断的 TLS 握手。"""
        self._perform(self.stream.do_handshake, "handshake")

    def recv(self, length):
        """读取解密后的数据，并保留 EOF 与 TLS 原始异常。"""
        return self._perform(lambda: self.stream.recv(length), "recv")

    def sendall(self, data):
        """发送全部数据，等待重试时保留原片段，仅在成功写入后推进偏移。"""
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            part = view[offset:offset + 16384]
            written = self._perform(lambda: self.stream.send(part), "send")
            if written == 0:
                raise EOFError("TLS 测试服务发送时连接关闭")
            offset += written

    def selected_alpn_protocol(self):
        """读取握手完成后协商的应用协议。"""
        return self.stream.selected_alpn_protocol()

    def setsockopt(self, *arguments):
        """在工作线程设置回归场景需要的套接字选项。"""
        self.stream.setsockopt(*arguments)


class TlsServer:
    """由工作线程独占 TLS 对象，主线程只发送停止信号并有界回收。"""

    def __init__(self, transport, handler, certificate="server", handshake_delay=0,
                 expect_tls_failure=False, permit_disconnect=False):
        """准备回环监听套接字和本场景的 TLS 服务状态。"""
        self.transport = transport
        self.handler = handler
        self.certificate = certificate
        self.handshake_delay = handshake_delay
        self.expect_tls_failure = expect_tls_failure
        self.permit_disconnect = permit_disconnect
        self.stop = threading.Event()
        self.requests = []
        self.server_names = []
        self.errors = []
        self.accepted = 0
        self.waiting = {(operation, direction): threading.Event()
                        for operation in ("handshake", "recv", "send")
                        for direction in ("read", "write")}
        self.phase = "准备 TLS"
        self.client_result = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        # 未能回收线程仍判为失败；守护属性仅防止异常路径再次拖住测试进程退出。
        self.thread = threading.Thread(target=self._serve, name="dnslab-test-tls", daemon=True)

    def __enter__(self):
        """先准备证书和 TLS 上下文，再启动服务，避免客户端预算包含夹具初始化。"""
        try:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.context.load_cert_chain(FIXTURES / (self.certificate + ".pem"),
                                        FIXTURES / (self.certificate + ".key"))
            self.context.set_servername_callback(
                lambda stream, name, selected: self.server_names.append(name))
            if self.transport == "doh":
                self.context.set_alpn_protocols(["http/1.1"])
        except BaseException:
            self.listener.close()
            raise
        self.thread.start()
        return self

    def __exit__(self, exception_type, exception, tb):
        """通知工作线程取消操作并有界回收，保留调用方原始失败及客户端诊断。"""
        self.stop.set()
        self.thread.join(2)
        self.listener.close()
        reason = "TLS 测试服务未能停止" if self.thread.is_alive() else \
            (f"TLS 测试服务失败: {self.errors!r}" if self.errors else None)
        if reason is not None:
            detail = f"{reason}；阶段={self.phase}，已接受连接={self.accepted}，已收请求={len(self.requests)}"
            if self.client_result is not None:
                detail += (f"\n客户端退出码={self.client_result.returncode}"
                           f"\n客户端标准输出:\n{self.client_result.stdout}"
                           f"\n客户端标准错误:\n{self.client_result.stderr}")
            if exception_type is None:
                raise AssertionError(detail)
            # 清理信息作为附加诊断，不能覆盖超时或客户端断言的原始异常。
            if hasattr(exception, "add_note"):
                exception.add_note(detail)
            else:
                print(detail, file=sys.stderr)

    def _serve(self):
        """在固定时限内完成 TLS 握手、读取请求并执行场景响应。"""
        end = time.monotonic() + 5
        try:
            while not self.stop.is_set() and time.monotonic() < end:
                self.phase = "等待连接"
                try:
                    raw, _ = self.listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self.stop.is_set():
                        return
                    raise
                self.accepted += 1
                with raw:
                    raw.setblocking(False)
                    if self.stop.wait(self.handshake_delay):
                        return
                    # 创建、握手、读写及关闭都在此线程，避免跨线程破坏 TLS 内部状态。
                    with self.context.wrap_socket(raw, server_side=True,
                                                  do_handshake_on_connect=False) as secured:
                        stream = ServerTlsStream(secured, self.stop, end, self.waiting)
                        self.phase = "TLS 握手"
                        try:
                            stream.do_handshake()
                        except (ssl.SSLError, ConnectionError):
                            if self.expect_tls_failure or self.permit_disconnect:
                                return
                            raise
                        self.phase = "读取请求"
                        if self.transport == "doh":
                            request = self._read_http(stream)
                        else:
                            length = struct.unpack("!H", read_exact(stream, 2))[0]
                            request = {"body": read_exact(stream, length),
                                       "alpn": stream.selected_alpn_protocol()}
                        self.requests.append(request)
                        self.phase = "发送响应"
                        self.handler(self, stream, request)
        except (OSError, EOFError) as error:
            if not (self.stop.is_set() or self.permit_disconnect or
                    (self.expect_tls_failure and not self.requests)):
                self.errors.append(error)
        except BaseException as error:
            self.errors.append(error)

    @staticmethod
    def _read_http(stream):
        """有界读取 HTTP 请求头与指定长度的 DNS 正文。"""
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = stream.recv(4096)
            if not chunk:
                raise EOFError("HTTP 请求头不完整")
            data.extend(chunk)
            require(len(data) <= 16384, "HTTP 请求头超长")
        header_bytes, body = bytes(data).split(b"\r\n\r\n", 1)
        lines = header_bytes.decode("ascii").split("\r\n")
        method, path, version = lines[0].split(" ")
        headers = {}
        for line in lines[1:]:
            name, value = line.split(":", 1)
            headers[name.lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        require(0 < length <= 65535, "HTTP 中 DNS 请求长度无效")
        require(len(body) <= length, "HTTP 查询后出现多余字节")
        body += read_exact(stream, length - len(body))
        return {"method": method, "path": path, "version": version,
                "headers": headers, "body": body}


def invoke(server, *, transport=None, ca=True, timeout=1500, query_type="A", env=None,
           host="127.0.0.1", ca_file=None, endpoint=None):
    """运行真实查询命令并收集退出码及 UTF-8 输出。"""
    transport = transport or server.transport
    if endpoint is None:
        endpoint = (f"https://{host}:{server.port}/dns-query?fixture=1" if transport == "doh"
                    else f"{host}:{server.port}")
    command = [str(EXECUTABLE), "query", "example.com", ("--server" if transport == "doh" else "--dot"), endpoint,
               "--type", query_type, "--timeout-ms", str(timeout)]
    if ca:
        command.extend(["--ca-file", str(ca_file if ca_file is not None else CA_FILE)])
    environment = os.environ.copy()
    if env:
        environment.update(env)
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=7, env=environment)
    server.client_result = result
    return result


def check_success(result, transport, rcode="NOERROR", answer=None):
    """核对成功响应中的传输、状态码和预期回答。"""
    require(result.returncode == 0, f"退出码={result.returncode}\n{result.stdout}\n{result.stderr}")
    require(f"传输: {transport}" in result.stdout, result.stdout)
    require(f"响应码: {rcode}" in result.stdout, result.stdout)
    if answer is not None:
        require(answer in result.stdout, result.stdout)


def check_failure(result, label=None):
    """核对查询失败的退出码和中文错误分类。"""
    require(result.returncode == 1, f"预期查询失败，实际退出码={result.returncode}\n"
                                  f"{result.stdout}\n{result.stderr}")
    require("查询失败:" in result.stderr, result.stderr)
    if label is not None:
        require(label.lower() in result.stderr.lower(), result.stderr)


def check_request(server, query_type=1):
    """独立检查客户端发送的 DNS 报文字节及传输约定。"""
    require(server.accepted == 1, f"预期一个连接，实际为 {server.accepted}")
    require(len(server.requests) == 1, f"预期一个查询，实际为 {server.requests}")
    request = server.requests[0]
    wire = request["body"]
    require(len(wire) == 29, f"查询长度错误: {wire.hex()}")
    require(wire[2:12] == bytes.fromhex("01000001000000000000"), wire.hex())
    require(wire[12:] == b"\x07example\x03com\x00" + struct.pack("!HH", query_type, 1),
            wire.hex())
    if server.transport == "doh":
        require(wire[:2] == b"\x00\x00", "DoH 默认事务 ID 应为零")
        require(request["method"] == "POST", request)
        require(request["path"] == "/dns-query?fixture=1", request)
        require(request["headers"].get("content-type") == "application/dns-message", request)
        require(request["headers"].get("accept") == "application/dns-message", request)
    else:
        require(request["alpn"] is None, "DoT 不应协商 HTTP ALPN")


def answer_handler(kind="A", rcode=0):
    """生成发送指定记录类型和响应码的服务器处理器。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        response = response_packet(request["body"], kind, rcode)
        if server.transport == "doh":
            send_http(stream, response)
        else:
            stream.sendall(struct.pack("!H", len(response)) + response)
    return handler


@case
def doh_completes_scheme_and_path():
    """通过真实 HTTPS 请求验证默认补齐，并保留已有路径和查询参数。"""
    for prefix, suffix, expected_path in (
            ("", "", "/dns-query"),
            ("https://", "", "/dns-query"),
            ("", "/?fixture=1", "/dns-query?fixture=1"),
            ("", "/dns-query?fixture=1", "/dns-query?fixture=1"),
            ("https://", "/dns-query?fixture=1", "/dns-query?fixture=1"),
            ("", "/custom?fixture=1", "/custom?fixture=1"),
            ("https://", "/custom?fixture=1", "/custom?fixture=1")):
        with TlsServer("doh", answer_handler()) as server:
            endpoint = f"{prefix}localhost:{server.port}{suffix}"
            result = invoke(server, endpoint=endpoint)
        check_success(result, "doh", answer="192.0.2.10")
        require(len(server.requests) == 1, server.requests)
        require(server.requests[0]["path"] == expected_path, server.requests)
        require(f"https://localhost:{server.port}{expected_path}" in result.stdout, result.stdout)


@case
def doh_post_answers():
    """验证 DoH POST 查询能展示 A、AAAA 与 CNAME 回答。"""
    for kind, query_type, text in (("A", "a", "192.0.2.10"),
                                   ("AAAA", "AAAA", "2001:db8::1"),
                                   ("CNAME", "A", "alias.example.com.")):
        with TlsServer("doh", answer_handler(kind)) as server:
            result = invoke(server, query_type=query_type)
        check_success(result, "doh", answer=text)
        check_request(server, 28 if query_type == "AAAA" else 1)


@case
def dot_framed_answers():
    """验证 DoT 长度帧查询能展示各类支持的回答。"""
    for kind, query_type, text in (("A", "A", "192.0.2.10"),
                                   ("AAAA", "aaaa", "2001:db8::1"),
                                   ("CNAME", "A", "alias.example.com.")):
        with TlsServer("dot", answer_handler(kind)) as server:
            result = invoke(server, query_type=query_type)
        check_success(result, "dot", answer=text)
        check_request(server, 28 if query_type.upper() == "AAAA" else 1)


@case
def doh_hostname_resolution_and_sni():
    """验证 DoH 主机名解析及握手服务器名称。"""
    with TlsServer("doh", answer_handler()) as server:
        result = invoke(server, host="localhost")
    check_success(result, "doh", answer="192.0.2.10")
    check_request(server)
    require(server.server_names == ["localhost"],
            f"TLS 服务器名称不正确: {server.server_names!r}")


@case
def dot_hostname_resolution_and_sni():
    """验证 DoT 主机名解析及握手服务器名称。"""
    with TlsServer("dot", answer_handler()) as server:
        result = invoke(server, host="localhost")
    check_success(result, "dot", answer="192.0.2.10")
    check_request(server)
    require(server.server_names == ["localhost"],
            f"TLS 服务器名称不正确: {server.server_names!r}")


@case
def encrypted_dns_error_responses():
    """DNS 错误码与加密传输成功区分。"""
    for transport, rcode, label in (("doh", 3, "NXDOMAIN"), ("dot", 2, "SERVFAIL")):
        with TlsServer(transport, answer_handler(None, rcode)) as server:
            result = invoke(server)
        check_success(result, transport, label)
        check_request(server)


def check_certificate_failure(transport, certificate, use_ca):
    """验证证书失败会阻止 DNS 请求发送。"""
    with TlsServer(transport, answer_handler(), certificate,
                   expect_tls_failure=True) as server:
        result = invoke(server, ca=use_ca)
    check_failure(result, "证书验证失败")
    require(not server.requests, "未通过证书验证的 TLS 对端收到了 DNS 查询")


@case
def encrypted_certificate_failures():
    """用传输/证书矩阵验证信任链、服务器身份和有效期，不重复搭建案例入口。"""
    for transport in ("doh", "dot"):
        for certificate, use_ca in (("server", False), ("wrong-host", True), ("expired", True)):
            print(f"  证书场景: {transport} / {certificate} / CA={use_ca}", flush=True)
            check_certificate_failure(transport, certificate, use_ca)


@case
def doh_rejects_http_error_status():
    """验证 DoH 不把 HTTP 错误页面作为 DNS 响应。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        send_http(stream, response_packet(request["body"]), status=503)
    with TlsServer("doh", handler, permit_disconnect=True) as server:
        result = invoke(server)
    check_failure(result, "HTTP 状态异常")
    require("503" in result.stderr, result.stderr)
    check_request(server)


@case
def doh_rejects_wrong_content_type():
    """验证 DoH 拒绝错误的响应媒体类型。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        send_http(stream, response_packet(request["body"]), content_type="text/plain")
    with TlsServer("doh", handler) as server:
        result = invoke(server)
    check_failure(result, "响应媒体类型无效")
    check_request(server)


@case
def doh_does_not_follow_redirects():
    """验证 DoH 拒绝重定向且不连接新的目标。"""
    with socket.socket() as redirect_target:
        redirect_target.bind(("127.0.0.1", 0))
        redirect_target.listen(1)
        redirect_target.settimeout(0.1)
        port = redirect_target.getsockname()[1]
        def handler(server, stream, request):
            """发送当前测试场景需要的响应，复现相应边界条件。"""
            send_http(stream, b"", status=302,
                      extra_headers=(f"Location: https://127.0.0.1:{port}/other",))
        with TlsServer("doh", handler) as server:
            result = invoke(server)
        check_failure(result, "HTTP 状态异常")
        require("302" in result.stderr, result.stderr)
        try:
            connection, _ = redirect_target.accept()
        except TimeoutError:
            pass
        else:
            connection.close()
            raise AssertionError("客户端跟随了 HTTP 重定向")


@case
def doh_accepts_chunked_fragmented_body():
    """验证 DoH 能重组分块和分段到达的正文。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        send_http(stream, response_packet(request["body"]), chunked=True)
    with TlsServer("doh", handler) as server:
        result = invoke(server)
    check_success(result, "doh", answer="192.0.2.10")
    check_request(server)


@case
def doh_accepts_content_type_case_and_parameter():
    """验证媒体类型大小写与参数不会误拒有效 DoH 回答。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        send_http(stream, response_packet(request["body"]),
                  content_type="Application/DNS-Message; fixture=test")
    with TlsServer("doh", handler) as server:
        result = invoke(server)
    check_success(result, "doh")


@case
def doh_rejects_oversized_content_length():
    """验证 DoH 拒绝声明超出上限的正文长度。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                       b"Content-Length: 65536\r\nConnection: close\r\n\r\n")
        stream.sendall(b"x" * 65536)
    with TlsServer("doh", handler, permit_disconnect=True) as server:
        result = invoke(server)
    check_failure(result, "消息长度无效")
    check_request(server)


@case
def doh_rejects_oversized_chunked_body():
    """验证 DoH 在分块正文超过上限时停止接收。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                       b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        for _ in range(16):
            stream.sendall(b"1000\r\n" + b"x" * 4096 + b"\r\n")
        stream.sendall(b"0\r\n\r\n")
    with TlsServer("doh", handler, permit_disconnect=True) as server:
        result = invoke(server)
    check_failure(result, "消息长度无效")
    check_request(server)


def check_maximum_message(transport):
    """验证最大合法 DNS 报文能够完整接收和展示。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        response = bytearray(response_packet(request["body"], None))
        response[6:8] = b"\x00\x01"
        response.extend(b"\xc0\x0c" + struct.pack("!HHIH", 65000, 1, 60, 65494))
        response.extend(b"\xa5" * 65494)
        require(len(response) == 65535, "测试夹具的最大 DNS 报文长度错误")
        if transport == "doh":
            send_http(stream, response)
        else:
            stream.sendall(b"\xff\xff" + response)
    with TlsServer(transport, handler) as server:
        # 本例验证消息容量，给首次证书验证留出预算；800ms 共享截止时间案例仍单独约束超时。
        result = invoke(server, timeout=5000)
        check_success(result, transport)
    require("TYPE65000 \\# 65494 " + "a5" * 65494 in result.stdout,
            "最大报文的未知记录内容未完整展示")
    check_request(server)


@case
def encrypted_maximum_dns_message():
    """在两种加密传输上保留最大合法报文的容量验证。"""
    for transport in ("doh", "dot"):
        print(f"  最大报文场景: {transport}", flush=True)
        check_maximum_message(transport)


@case
def doh_rejects_premature_http_eof():
    """验证 HTTP 正文提前结束被报告为网络失败。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                       b"Content-Length: 29\r\nConnection: close\r\n\r\n\x00\x00")
    with TlsServer("doh", handler) as server:
        result = invoke(server)
    check_failure(result, "网络失败")
    check_request(server)


@case
def dot_accepts_fragmented_prefix_and_body():
    """验证 DoT 能重组分别到达的前缀与正文。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        response = response_packet(request["body"])
        stream.sendall(b"\x00")
        if server.stop.wait(0.02):
            return
        stream.sendall(bytes([len(response)]))
        for offset in range(0, len(response), 3):
            stream.sendall(response[offset:offset + 3])
    with TlsServer("dot", handler) as server:
        result = invoke(server)
    check_success(result, "dot", answer="192.0.2.10")
    check_request(server)


@case
def dot_rejects_short_frame():
    """验证 DoT 拒绝不足 DNS 头部长度的消息。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        stream.sendall(b"\x00\x0b" + b"x" * 11)
    with TlsServer("dot", handler) as server:
        result = invoke(server)
    check_failure(result, "消息长度无效")
    check_request(server)


@case
def dot_reports_eof_during_body():
    """验证 DoT 正文中途关闭不会返回部分成功。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        stream.sendall(b"\x00\x0c\x12\x34")
    with TlsServer("dot", handler) as server:
        result = invoke(server)
    check_failure(result, "网络失败")
    check_request(server)


def check_invalid_dns(transport, malformed):
    """验证畸形报文或事务不匹配会产生对应的响应错误。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        response = bytearray(response_packet(request["body"]))
        if malformed:
            response = response[:12]
        else:
            response[1] ^= 1
        if transport == "doh":
            send_http(stream, response)
        else:
            stream.sendall(struct.pack("!H", len(response)) + response)
    with TlsServer(transport, handler) as server:
        result = invoke(server)
    check_failure(result, "响应无效")
    expected_detail = "DNS 报文解析失败" if malformed else "事务 ID 不匹配"
    require(expected_detail in result.stderr, result.stderr)
    check_request(server)


@case
def encrypted_invalid_dns_responses():
    """覆盖两种传输的报文损坏和事务 ID 不匹配。"""
    for transport in ("doh", "dot"):
        for malformed in (True, False):
            print(f"  DNS 响应场景: {transport} / malformed={malformed}", flush=True)
            check_invalid_dns(transport, malformed)


def check_shared_deadline(transport):
    """通过握手与响应延迟验证两阶段共用同一预算。"""
    def handler(server, stream, request):
        """发送当前测试场景需要的响应，复现相应边界条件。"""
        if server.stop.wait(0.5):
            return
        answer_handler()(server, stream, request)
    with TlsServer(transport, handler, handshake_delay=0.4,
                   permit_disconnect=True) as server:
        result = invoke(server, timeout=800)
    check_failure(result, "查询超时")
    check_request(server)


@case
def encrypted_shared_deadline():
    """两种传输的握手与 DNS 交换都不能续期预算。"""
    for transport in ("doh", "dot"):
        print(f"  截止时间场景: {transport}", flush=True)
        check_shared_deadline(transport)


@case
def interactive_encrypted_queries_and_cancellation():
    """在真实终端验证 DoH/DoT 的正常收发、取消响应等待和取消后的连接恢复。"""
    from terminal_fixture import TerminalProcess
    with TerminalProcess(EXECUTABLE) as terminal, tempfile.TemporaryDirectory(prefix="dnslab-cancel-") as directory:
        terminal.expect("dns>")
        for transport in ("doh", "dot"):
            for cancel in (False, True, False):
                ready = threading.Event()

                def handler(server, stream, request):
                    """通知请求已到达，取消场景保留响应直到客户端中断。"""
                    ready.set()
                    if cancel:
                        server.stop.wait(3)
                    else:
                        answer_handler()(server, stream, request)

                with TlsServer(transport, handler, permit_disconnect=cancel) as server:
                    target = f"https://127.0.0.1:{server.port}/dns-query" if transport == "doh" else f"127.0.0.1:{server.port}"
                    option = "-s" if transport == "doh" else "--dot"
                    report = Path(directory) / f"{transport}.json"
                    output = f' -o "{report}"' if cancel else ""
                    start = len(terminal.output)
                    terminal.send(f'query example.com {option} {target} --ca-file "{CA_FILE}" --timeout-ms 10000{output}\r')
                    require(ready.wait(3), f"交互 TLS 请求未到达: {bytes(terminal.output[start:])!r}")
                    if cancel:
                        terminal.send("\x03")
                        terminal.expect("已取消，返回会话。", start, timeout=2)
                        require(not report.exists(), "取消任务不应生成完整报告")
                    else:
                        terminal.expect("响应码: NOERROR", start)
                    terminal.expect("dns>", start)
        terminal.send("exit\r")
        require(terminal.wait() == 0, "加密查询取消后无法正常退出")


@case
def encrypted_queries_accept_unicode_ca_path():
    """验证 DoH 和 DoT 能从中文目录及文件名加载同一测试 CA。"""
    with tempfile.TemporaryDirectory(prefix="DNSLab-中文证书-") as directory:
        ca_file = Path(directory) / "信任根证书.pem"
        shutil.copyfile(CA_FILE, ca_file)
        for transport in ("doh", "dot"):
            with TlsServer(transport, answer_handler()) as server:
                result = invoke(server, ca_file=ca_file)
            check_success(result, transport, answer="192.0.2.10")
            check_request(server)


@case
def encrypted_queries_ignore_proxy_environment():
    """验证加密查询不使用环境变量指定的代理。"""
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(1)
        proxy.settimeout(0.1)
        proxy_url = f"http://127.0.0.1:{proxy.getsockname()[1]}"
        environment = {"https_proxy": proxy_url, "HTTPS_PROXY": proxy_url,
                       "all_proxy": proxy_url, "ALL_PROXY": proxy_url,
                       "no_proxy": "", "NO_PROXY": ""}
        for transport in ("doh", "dot"):
            with TlsServer(transport, answer_handler()) as server:
                result = invoke(server, env=environment)
            check_success(result, transport)
            check_request(server)
        try:
            connection, _ = proxy.accept()
        except TimeoutError:
            pass
        else:
            connection.close()
            raise AssertionError("客户端连接了环境变量中的代理")


def fixture_client(server, use_tls=False):
    """为生命周期回归创建有界客户端，保持小接收缓冲以复现发送背压。"""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        raw.settimeout(2)
        raw.connect(("127.0.0.1", server.port))
        if not use_tls:
            return raw
        context = ssl.create_default_context(cafile=str(CA_FILE))
        return context.wrap_socket(raw, server_hostname="127.0.0.1")
    except BaseException:
        raw.close()
        raise


def check_fixture_pending_handshake():
    """验证客户端不发握手数据时，退出夹具仍能主动终止真实 TLS 握手。"""
    client = None
    server = TlsServer("doh", answer_handler())
    try:
        with server:
            client = fixture_client(server)
            require(server.waiting["handshake", "read"].wait(1), "TLS 握手未实际进入等待读取")
            require(server.phase == "TLS 握手", "沉默客户端不应完成 TLS 握手")
        require(not server.thread.is_alive(), "握手被取消后服务线程仍存活")
    finally:
        # 保持客户端存活直至服务器退出，不能靠客户端关闭掩盖取消缺陷。
        if client is not None:
            client.close()


def check_fixture_pending_read_and_write():
    """验证请求未收全及客户端不读大响应时，退出夹具都能取消阻塞收发。"""
    for sending in (False, True):
        completed = threading.Event()

        def handler(server, stream, request):
            """向不读取响应的客户端发送足以填满本地缓冲区的数据。"""
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            stream.sendall(b"x" * (8 * 1024 * 1024))
            completed.set()

        client = None
        server = TlsServer("doh", handler)
        try:
            with server:
                client = fixture_client(server, use_tls=True)
                if sending:
                    query = (bytes.fromhex("123401000001000000000000") +
                             b"\x07example\x03com\x00\x00\x01\x00\x01")
                    client.sendall(b"POST /dns-query HTTP/1.1\r\nContent-Length: 29\r\n\r\n" + query)
                    require(server.waiting["send", "write"].wait(1), "TLS 发送未实际进入等待可写")
                    require(not completed.is_set(), "测试客户端未形成预期的发送背压")
                else:
                    client.sendall(b"POST /dns-query HTTP/1.1\r\n")
                    require(server.waiting["recv", "read"].wait(1), "TLS 读取未实际进入等待读取")
                    require(not server.requests, "不完整请求不应交给响应处理器")
            require(not server.thread.is_alive(), "取消收发后服务线程仍存活")
        finally:
            if client is not None:
                client.close()


@case
def tls_fixture_cancels_pending_operations():
    """保留夹具主动取消握手、读取和背压发送的生命周期验证。"""
    check_fixture_pending_handshake()
    check_fixture_pending_read_and_write()


@case
def automatic_targets_and_mixed_compare():
    """真实混合 UDP/DoH 比较保留实际目标、证书验证及完整版本二报告。"""
    import json
    import plain_query_cli_tests as plain
    from jsonschema import Draft202012Validator
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as udp, \
            TlsServer("doh", answer_handler()) as server:
        def serve(deadline):
            """普通目标只收到一个 DNS 数据报。"""
            query, sender = udp.recvfrom(65535)
            plain.check_request(query)
            udp.sendto(plain.answer_response(query, "A"), sender)
        report = Path(directory) / "mixed.json"
        with plain.worker(serve):
            result = subprocess.run([str(EXECUTABLE), "compare", "example.com", "-s", plain.endpoint(udp),
                "-s", f"localhost:{server.port}/dns-query?fixture=1", "--ca-file", str(CA_FILE),
                "-T", "udp", "-o", str(report)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7)
        require(result.returncode == 0, f"{result.stdout}\n{result.stderr}")
        require("其余 1 台响应一致。" in result.stdout, result.stdout)
        document = json.loads(report.read_text(encoding="utf-8"))
        schema = json.loads((FIXTURES.parents[2] / "schemas" / "report-v2.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(document)
        require(document["schema_version"] == 2 and document["options"]["transport"] == "mixed", str(document))
        require(document["options"]["plain_transport"] == "udp", str(document["options"]))
        require([r["transport_used"] for r in document["results"]] == ["udp", "doh"], str(document["results"]))
        require(document["results"][1]["server"].startswith(f"https://localhost:{server.port}/"), str(document["results"][1]))
        check_request(server)


def main():
    """运行共享套件入口，支持全部案例及单案例调试。"""
    from cli_test_runner import run_suite
    return run_suite(sys.modules[__name__], crl_server)


if __name__ == "__main__":
    sys.exit(main())
