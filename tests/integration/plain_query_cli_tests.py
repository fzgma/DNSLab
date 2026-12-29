"""使用 Python 标准库与本地回环服务器验证真实查询命令。

CTest 使用 --all 运行套件；--list-cases 和 --case 用于单案例调试。
"""

from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import select
import socket
import struct
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
import traceback


EXECUTABLE = None
CASES = {}
QUESTION_NAME = b"\x07example\x03com\x00"


from cli_test_runner import ChineseArgumentParser


def case(function):
    """登记一个可单独调试的测试场景。"""
    CASES[function.__name__] = function
    return function


def require(condition, message):
    """检查测试条件，失败时给出场景说明。"""
    if not condition:
        raise AssertionError(message)


def invoke(endpoint, *options, expected_code=0):
    """运行真实查询命令并收集退出码及 UTF-8 输出。"""
    result = subprocess.run(
        [EXECUTABLE, "query", "example.com", "--server", endpoint, *options],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7,
    )
    require(result.returncode == expected_code,
            f"预期退出码 {expected_code}，实际为 {result.returncode}\n"
            f"标准输出:\n{result.stdout}\n标准错误:\n{result.stderr}")
    if expected_code == 0:
        require(not result.stderr, f"查询成功时出现错误输出: {result.stderr}")
    return result


def check_request(query, record_type=1):
    """独立检查客户端发送的 DNS 报文字节及传输约定。"""
    expected = b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    expected += QUESTION_NAME + struct.pack("!HH", record_type, 1)
    require(query[2:] == expected, f"DNS 请求不符合预期: {query.hex()}")


def record(owner, record_type, data):
    """编码一条用于构造测试回答的资源记录。"""
    return owner + struct.pack("!HHIH", record_type, 1, 60, len(data)) + data


def response(query, answers=(), authority=(), additional=(), rcode=0, truncated=False):
    """组合问题与三个记录分组，生成完整 DNS 响应。"""
    flags = 0x8180 | (0x0200 if truncated else 0) | rcode
    header = query[:2] + struct.pack("!HHHHH", flags, 1, len(answers), len(authority), len(additional))
    return header + query[12:] + b"".join((*answers, *authority, *additional))


def answer_response(query, kind):
    """构造 A、AAAA 或 CNAME 链测试回答。"""
    if kind == "A":
        answers = [record(b"\xc0\x0c", 1, socket.inet_pton(socket.AF_INET, "192.0.2.10"))]
    elif kind == "AAAA":
        answers = [record(b"\xc0\x0c", 28, socket.inet_pton(socket.AF_INET6, "2001:db8::10"))]
    else:
        alias = b"\x05alias" + QUESTION_NAME
        answers = [
            record(b"\xc0\x0c", 5, alias),
            record(alias, 1, socket.inet_pton(socket.AF_INET, "192.0.2.10")),
        ]
    return response(query, answers)


def read_exact(stream, length, deadline):
    """读取指定长度的数据，提前关闭或超时立即失败。"""
    result = bytearray()
    while len(result) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("本地 TCP 测试服务器读取超时")
        stream.settimeout(remaining)
        chunk = stream.recv(length - len(result))
        if not chunk:
            raise EOFError(f"对端在读取 {len(result)}/{length} 字节后关闭连接")
        result.extend(chunk)
    return bytes(result)


def read_frame(stream, deadline):
    """先校验长度前缀，再完整读取一个 DNS 帧。"""
    length, = struct.unpack("!H", read_exact(stream, 2, deadline))
    require(12 <= length <= 65535, f"发出的帧长度不符合预期: {length}")
    return read_exact(stream, length, deadline)


def send_frame(stream, packet):
    """为 DNS 报文加上两字节长度前缀并发送。"""
    stream.sendall(struct.pack("!H", len(packet)) + packet)


@contextmanager
def worker(handler):
    """启动有界服务器任务并在退出时核对线程结果。"""
    failures = []

    def guarded():
        """捕获服务器线程的异常，交由主测试线程报告。"""
        try:
            handler(time.monotonic() + 3)
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=guarded, name="dnslab-plain-cli-server", daemon=True)
    thread.start()
    try:
        yield
    finally:
        thread.join(4)
        require(not thread.is_alive(), "本地服务器线程未在预算内结束")
        if failures:
            raise AssertionError(f"本地服务器失败: {failures[0]}") from failures[0]


def bind_socket(kind, port=0):
    """绑定 IPv4 回环端点并设置有限等待时间。"""
    server = socket.socket(socket.AF_INET, kind)
    try:
        server.bind(("127.0.0.1", port))
        server.settimeout(3)
        return server
    except BaseException:
        server.close()
        raise


def endpoint(server):
    """读取服务器实际端口并生成命令行端点文本。"""
    return f"127.0.0.1:{server.getsockname()[1]}"


def udp_exchange(reply, *options, record_type=1, expected_code=0):
    """执行一次真实 UDP 命令并验证服务端只收到一个请求。"""
    with bind_socket(socket.SOCK_DGRAM) as server:
        requests = []

        def serve(_deadline):
            """在给定截止时间内处理本场景的回环查询。"""
            query, sender = server.recvfrom(65535)
            requests.append(query)
            check_request(query, record_type)
            server.sendto(reply(query), sender)

        with worker(serve):
            result = invoke(endpoint(server), *options, expected_code=expected_code)
        require(len(requests) == 1, "UDP 服务器收到的查询数量不是一个")
        return result


def interactive_session(lines, expected_code=0):
    """通过 UTF-8 标准输入驱动真实会话，限制运行时间并保留完整输出。"""
    result = subprocess.run(
        [EXECUTABLE, "interactive"], input="\n".join(lines), capture_output=True,
        text=True, encoding="utf-8", errors="strict", timeout=10,
    )
    require(result.returncode == expected_code,
            f"交互退出码错误: {result.returncode}\n{result.stdout}\n{result.stderr}")
    require("dns>" not in result.stdout, "重定向会话不应显示终端提示符")
    return result


@case
def interactive_settings_errors_and_eof():
    """无效设置不覆盖会话，语法错误后继续，EOF 与显式退出均正常结束。"""
    result = interactive_session([
        "", "show", "help reverse", "server dns.alidns.com:8443", "type aaaa", "timeout 0100",
        "server 223.5.5.999", "type SRV", "timeout 99", "server", "type A extra",
        'server "unterminated', "interactive", "exit extra", "show",
        "help", "help query", "query --help", "help compare", "help diagnose", "help trace",
        "compare example.com", "diagnose example.com", "trace bad..name", "show",
    ])
    require("DNS 服务器：" in result.stdout and "系统默认" in result.stdout and "PTR" in result.stdout, result.stdout)
    require("引号未闭合" in result.stderr, "没有检测未闭合引号")
    require(result.stderr.count("参数错误:") >= 10, "无效会话输入未被拒绝")
    require(result.stdout.rstrip().endswith("类型：AAAA；超时：100 毫秒"),
            f"无效设置或单次命令修改了会话: {result.stdout}")
    require("https://dns.alidns.com:8443/dns-query" in result.stdout, "DoH 未规范化")
    require("--profile" in result.stdout and "--root" in result.stdout, "完整命令帮助没有复用")
    result = interactive_session(["show", "exit", "type AAAA", "show"])
    require("系统默认" in result.stdout and "类型：A；超时：1500" in result.stdout, "会话设置泄漏到新进程")
    require("AAAA" not in result.stdout, "exit 后仍执行了输入")


@case
def interactive_queries_overrides_and_reports():
    """连续真实查询验证继承、单次类型和服务器覆盖、中文带空格路径及失败恢复。"""
    with tempfile.TemporaryDirectory(prefix="dnslab-交互 ") as directory:
        report = Path(directory) / "会话 报告.json"
        with (bind_socket(socket.SOCK_DGRAM) as default,
              bind_socket(socket.SOCK_DGRAM) as alternate,
              bind_socket(socket.SOCK_DGRAM) as silent):
            requests = []

            def serve(_deadline):
                """按会话输入顺序核对端点与类型并返回有效响应。"""
                for server, kind in ((default, "AAAA"), (default, "A"), (alternate, "AAAA"), (default, "AAAA")):
                    query, sender = server.recvfrom(65535)
                    check_request(query, 28 if kind == "AAAA" else 1)
                    requests.append((server.getsockname()[1], kind))
                    server.sendto(answer_response(query, kind), sender)

            with worker(serve):
                result = interactive_session([
                    f"server {endpoint(default)}", "type AAAA", "timeout 500",
                    f'example.com -o "{report}"',
                    "query example.com -t A --timeout-ms 1000",
                    f"query example.com -s {endpoint(alternate)}",
                    f"query example.com -s {endpoint(silent)} --timeout-ms 100",
                    "query bad..name", "example.com", "show", "exit",
                ])
            require(len(requests) == 4, "连续查询次数不正确")
            require(result.stdout.count("响应码: NOERROR") == 4, "连续查询未全部成功")
            require(result.stdout.rstrip().endswith("类型：AAAA；超时：500 毫秒"), "单次覆盖改变会话")
            require("参数错误:" in result.stderr, "无效查询没有报告错误")
            require("查询超时" in result.stderr, "查询失败后没有报告错误或继续会话")
            document = json.loads(report.read_text(encoding="utf-8"))
            require(document["query"]["type"] == 28, "报告未保存会话类型")
            require(document["options"]["timeout_ms"] == 500, "报告未保存会话预算")


@case
def interactive_reverse_and_system_reset():
    with bind_socket(socket.SOCK_DGRAM) as default, bind_socket(socket.SOCK_DGRAM) as alternate:
        def serve(_deadline):
            for server in (default, alternate, default):
                query, sender = server.recvfrom(65535)
                require(query[12:] == b"\x011\x012\x010\x03192\x07in-addr\x04arpa\0\0\x0c\0\x01", query.hex())
                server.sendto(response(query, [record(b"\xc0\x0c", 12, QUESTION_NAME)]), sender)

        with worker(serve):
            result = interactive_session([
                "type AAAA", f"server {endpoint(default)}", "reverse 192.0.2.1",
                f"192.0.2.1 -s {endpoint(alternate)}", "192.0.2.1", "server system", "show", "exit",
            ])
        require(not result.stderr and result.stdout.count("PTR example.com.") == 3, result)
        require(result.stdout.count(f"DNS 服务器: {endpoint(default)}") == 2, result.stdout)
        require(f"DNS 服务器: {endpoint(alternate)}" in result.stdout, result.stdout)
        require("系统默认" in result.stdout.splitlines()[-2] and "类型：AAAA" in result.stdout.splitlines()[-1], result.stdout)


@case
def interactive_terminal_keys_and_cancellation():
    """真实终端验证历史、补全、草稿、Unicode 和 UDP/TCP/比较/诊断/追踪取消。"""
    from terminal_fixture import TerminalProcess
    with TerminalProcess(EXECUTABLE) as terminal:
        terminal.expect("dns>")
        start = len(terminal.output)
        terminal.send("ty\tAAAA\r")
        terminal.expect("类型：AAAA", start)
        start = len(terminal.output)
        terminal.send("\x1b[A\x7f\x7f\x7f\r")
        terminal.expect("类型：A", start)
        start = len(terminal.output)
        terminal.send("show\x1b[A\x1b[B\r")
        terminal.expect("类型：A；超时：1500", start)
        terminal.send("server 不存在")
        terminal.expect("不存在")
        terminal.send("\x03")
        start = len(terminal.output)
        terminal.send("show\r")
        terminal.expect("系统默认", start)
        terminal.send("diag\t--help\r")
        terminal.expect("--profile")
        with (bind_socket(socket.SOCK_DGRAM) as silent,
              bind_socket(socket.SOCK_DGRAM) as unused,
              tempfile.TemporaryDirectory(prefix="dnslab-交互诊断 ") as directory):
            profile = Path(directory) / "配置.json"
            profile.write_text(json.dumps({"version": 1, "targets": [
                {"id": "first", "transport": "udp", "server": endpoint(silent)},
                {"id": "next", "transport": "udp", "server": endpoint(unused)},
            ]}), encoding="utf-8")
            terminal.send(f"server {endpoint(silent)}\r")
            terminal.expect(f"服务器：{endpoint(silent)}")
            for command in (
                "example.com --timeout-ms 10000",
                f"compare example.com -s {endpoint(silent)} -s {endpoint(unused)} --timeout-ms 10000",
                f'diagnose example.com --profile "{profile}" --timeout-ms 10000',
                f"trace example.com --root {endpoint(silent)} --timeout-ms 10000",
            ):
                terminal.send(command + "\r")
                silent.recvfrom(65535)
                start = len(terminal.output)
                terminal.send("\x03")
                terminal.expect("已取消，返回会话。", start, timeout=2)
                terminal.expect("dns>", start)
            unused.settimeout(0.1)
            try:
                unused.recvfrom(65535)
                raise AssertionError("取消比较后仍查询了后续目标")
            except socket.timeout:
                pass
            output = Path(directory) / "联动.json"
            unused.settimeout(2)
            terminal.send(f'diagnose example.com --profile "{profile}" --trace --root {endpoint(silent)} '
                          f'--timeout-ms 10000 -o "{output}"\r')
            for server in (silent, unused):
                query, peer = server.recvfrom(65535)
                check_request(query)
                server.sendto(answer_response(query, "A"), peer)
            query, _ = silent.recvfrom(65535)
            require(query[2:4] == b"\0\0", "追加追踪未关闭递归")
            start = len(terminal.output)
            terminal.send("\x03")
            terminal.expect("已取消，返回会话。", start, timeout=2)
            terminal.expect("dns>", start)
            require(not output.exists(), "追踪取消后仍发布了联动报告")
        with bind_socket(socket.SOCK_STREAM) as listener:
            listener.listen(1)
            terminal.send(f"query example.com -s {endpoint(listener)} -T tcp --timeout-ms 10000\r")
            stream, _ = listener.accept()
            with stream:
                read_exact(stream, 2, time.monotonic() + 2)
                start = len(terminal.output)
                terminal.send("\x03")
                terminal.expect("已取消，返回会话。", start, timeout=2)
        terminal.send("show\r")
        terminal.expect("类型：A；超时：1500", start)
        terminal.send("exit\r")
        require(terminal.wait() == 0, "取消后不能正常退出会话")


@case
def plain_udp_records_and_sections():
    """验证普通 UDP 查询的记录格式与分组展示。"""
    for kind, option in (("A", "a"), ("AAAA", "aAaA"), ("CNAME", "A")):
        result = udp_exchange(lambda query: answer_response(query, kind),
                              "--transport", "udp", "--type", option,
                              record_type=28 if kind == "AAAA" else 1)
        for text in ("DNS 服务器: 127.0.0.1:", "传输: udp", "耗时:",
                     "响应码: NOERROR (0)", "问题: example.com. IN", "尝试: 1"):
            require(text in result.stdout, f"缺少输出 {text!r}: {result.stdout}")
        if kind == "A":
            require("example.com. 60 IN A 192.0.2.10" in result.stdout, result.stdout)
            require("的直接" not in result.stdout, result.stdout)
        elif kind == "AAAA":
            require("example.com. 60 IN AAAA 2001:db8::10" in result.stdout, result.stdout)
            require("的直接" not in result.stdout, result.stdout)
        else:
            require("example.com. 60 IN CNAME alias.example.com." in result.stdout, result.stdout)
            require("alias.example.com. 60 IN A 192.0.2.10" in result.stdout, result.stdout)
            require("NOERROR 响应没有 example.com. 的直接 A 回答" in result.stdout,
                    "不能将 CNAME 目标的地址描述为直接回答")

    def sections(query):
        """构造分别包含回答、权威和附加记录的测试响应。"""
        nameserver = b"\x02ns" + QUESTION_NAME
        return response(query,
                        [record(b"\xc0\x0c", 1, b"\xc0\x00\x02\x0a")],
                        [record(b"\xc0\x0c", 2, nameserver)],
                        [record(nameserver, 1, b"\xc0\x00\x02\x35")])

    result = udp_exchange(sections, "-T", "udp")
    for text in ("回答: 1", "权威记录: 1", "附加记录: 1",
                 "ns.example.com. 60 IN A 192.0.2.53"):
        require(text in result.stdout, f"缺少记录分组 {text!r}: {result.stdout}")


@case
def plain_tcp_aaaa():
    """验证直接 TCP 查询能正确显示 IPv6 回答。"""
    with bind_socket(socket.SOCK_STREAM) as server:
        server.listen(1)
        requests = []

        def serve(deadline):
            """在给定截止时间内处理本场景的回环查询。"""
            stream, _ = server.accept()
            with stream:
                query = read_frame(stream, deadline)
                requests.append(query)
                check_request(query, 28)
                send_frame(stream, answer_response(query, "AAAA"))

        with worker(serve):
            result = invoke(endpoint(server), "-T", "tcp", "-t", "aaaa")
        require(len(requests) == 1, "TCP 服务器收到的查询数量不是一个")
        for text in ("传输: tcp", "响应码: NOERROR (0)", "尝试: 1",
                     "example.com. 60 IN AAAA 2001:db8::10"):
            require(text in result.stdout, f"缺少 TCP 输出 {text!r}: {result.stdout}")


@case
def plain_auto_fallback_uses_identical_query():
    """验证默认回退复用同一问题和事务 ID。"""
    with bind_socket(socket.SOCK_STREAM) as tcp:
        tcp.listen(1)
        with bind_socket(socket.SOCK_DGRAM, tcp.getsockname()[1]) as udp:
            requests = []

            def serve(deadline):
                """在给定截止时间内处理本场景的回环查询。"""
                query, sender = udp.recvfrom(65535)
                check_request(query)
                requests.append(query)
                udp.sendto(response(query, truncated=True), sender)
                stream, _ = tcp.accept()
                with stream:
                    tcp_query = read_frame(stream, deadline)
                    requests.append(tcp_query)
                    send_frame(stream, answer_response(tcp_query, "A"))

            with worker(serve):
                # 默认模式应为自动回退，由客户端生成事务 ID。
                result = invoke(endpoint(tcp), "-t", "a", "--timeout-ms", "1500")
            require(len(requests) == 2 and requests[0] == requests[1],
                    "UDP 与 TCP 必须使用同一报文和事务 ID")
            for text in ("传输: tcp", "尝试: 2", "1. udp", "2. tcp",
                         "TC=1", "TC=0", "example.com. 60 IN A 192.0.2.10"):
                require(text in result.stdout, f"缺少回退输出 {text!r}: {result.stdout}")


@case
def plain_dns_rcodes_and_empty_answer():
    """验证空回答提示与 DNS 错误响应码的区别。"""
    for rcode, name in ((0, "NOERROR"), (2, "SERVFAIL"), (3, "NXDOMAIN"), (5, "REFUSED")):
        result = udp_exchange(lambda query: response(query, rcode=rcode), "-T", "udp")
        require(f"响应码: {name} ({rcode})" in result.stdout, result.stdout)
        require("回答: 0" in result.stdout, result.stdout)
        require(("NOERROR 响应没有 example.com. 的直接 A 回答" in result.stdout) == (rcode == 0),
                "空回答与 DNS 错误响应码必须区分")


@case
def plain_query_failures_exit_one():
    """验证超时与不匹配响应都使用查询失败退出码。"""
    with bind_socket(socket.SOCK_DGRAM) as server:
        result = invoke(endpoint(server), "--timeout-ms", "100", expected_code=1)
        require("查询失败: 查询超时" in result.stderr, result.stderr)
        require("尝试: 1" in result.stdout, result.stdout)
        query, _ = server.recvfrom(65535)
        check_request(query)

    def mismatched(query):
        """构造事务 ID 与请求不同的有效 DNS 报文。"""
        packet = bytearray(response(query))
        packet[0] ^= 1
        return bytes(packet)

    result = udp_exchange(mismatched, "--timeout-ms", "150", expected_code=1)
    require("查询失败: 响应无效: 事务 ID 不匹配" in result.stderr, result.stderr)
    require("已忽略=1" in result.stdout, result.stdout)


@case
def plain_invalid_inputs_do_not_use_the_network():
    """验证非法参数在 UDP 发包和 TCP 连接之前被拒绝。"""
    with bind_socket(socket.SOCK_STREAM) as tcp:
        tcp.listen(1)
        with bind_socket(socket.SOCK_DGRAM, tcp.getsockname()[1]) as udp:
            for options in (("--type", "SRV"), ("--type", "A", "-t", "A")):
                result = invoke(endpoint(tcp), *options, expected_code=2)
                require("参数错误:" in result.stderr, result.stderr)
            readable, _, _ = select.select([udp, tcp], [], [], 0.05)
            require(not readable, "非法命令参数发送了 UDP 数据或建立了 TCP 连接")


def main():
    """运行共享套件入口，支持全部案例及单案例调试。"""
    from cli_test_runner import run_suite
    return run_suite(sys.modules[__name__])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(1)
