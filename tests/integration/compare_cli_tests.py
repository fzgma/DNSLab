"""通过本地回环服务器验证真实比较命令，不访问外部 DNS 服务。

CTest 使用 --all 运行套件；--list-cases 和 --case 用于单案例调试。
"""

from contextlib import ExitStack
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import traceback

# 复用已有协议辅助时，不在源代码目录写入字节码缓存。
sys.dont_write_bytecode = True
import plain_query_cli_tests as plain


EXECUTABLE = None
CASES = {}


def case(function):
    """登记一个可单独调试的比较场景。"""
    CASES[function.__name__] = function
    return function


def run_arguments(arguments, expected_code):
    """执行真实命令并检查退出码，保留完整输出供断言使用。"""
    result = subprocess.run(
        [EXECUTABLE, "compare", *arguments], capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=7,
    )
    plain.require(result.returncode == expected_code,
                  f"预期退出码 {expected_code}，实际为 {result.returncode}\n"
                  f"标准输出:\n{result.stdout}\n标准错误:\n{result.stderr}")
    if expected_code == 0:
        plain.require(not result.stderr, f"比较成功时出现错误输出: {result.stderr}")
    return result


def invoke(endpoints, *options, expected_code=0):
    """运行比较并核对公共上下文只出现一次。"""
    arguments = ["example.com"]
    for index, endpoint in enumerate(endpoints):
        arguments.extend(("--server" if index % 2 == 0 else "-s", endpoint))
    result = run_arguments([*arguments, *options], expected_code)
    plain.require(f"比较: {len(endpoints)} 台服务器" in result.stdout, result.stdout)
    plain.require("总耗时:" in result.stdout and result.stdout.count("问题:") == 1, result.stdout)
    plain.require("事务 ID:" not in result.stdout and "尝试:" not in result.stdout, "比较重复显示查询元信息")
    return result


def server_output(result, index, count):
    """定位参照或差异区块；一致目标没有独立区块。"""
    marker = re.search(rf"^(?:参照服务器: {index} |服务器 {index}/{count} ).*$", result.stdout, re.MULTILINE)
    plain.require(marker is not None, f"缺少服务器区块 {index}: {result.stdout}")
    tail = result.stdout[marker.end():]
    end = re.search(r"^(?:服务器 \d+/\d+ |其余 \d+ 台|有效响应不足)", tail, re.MULTILINE)
    return marker.group() + tail[:end.start() if end else len(tail)]


def summary(result, successes, count):
    """核对成功计数，不以重复查询输出作为依据。"""
    plain.require(f"成功响应: {successes}/{count}" in result.stdout, result.stdout)
    return result.stdout


def record(owner, record_type, data, ttl=60):
    """编码带独立 TTL 的测试记录，不依赖被测程序的报文实现。"""
    return owner + struct.pack("!HHIH", record_type, 1, ttl, len(data)) + data


def a_response(query, address="192.0.2.10", ttl=60):
    """构造指定 IPv4 地址和 TTL 的单条回答。"""
    answer = record(b"\xc0\x0c", 1, socket.inet_pton(socket.AF_INET, address), ttl)
    return plain.response(query, [answer])


def exchange_udp(replies, *options, expected_code=0, delays=None):
    """为多台 UDP 服务器执行一次比较，并验证各台仅收到一个有效查询。"""
    delays = delays or [0] * len(replies)
    requests = [[] for _ in replies]
    with ExitStack() as stack:
        servers = [stack.enter_context(plain.bind_socket(socket.SOCK_DGRAM)) for _ in replies]
        endpoints = [plain.endpoint(server) for server in servers]
        with ExitStack() as workers:
            for index, (server, reply, delay) in enumerate(zip(servers, replies, delays)):
                if reply is None:
                    continue

                def serve(_deadline, server=server, reply=reply, index=index, delay=delay):
                    """接收一次请求并按场景发送响应，延迟仅用于验证超时预算。"""
                    query, sender = server.recvfrom(65535)
                    requests[index].append(query)
                    plain.check_request(query)
                    if delay:
                        threading.Event().wait(delay)
                    server.sendto(reply(query), sender)

                workers.enter_context(plain.worker(serve))
            result = invoke(endpoints, *options, expected_code=expected_code)
        for index, (server, reply) in enumerate(zip(servers, replies)):
            if reply is None:
                readable, _, _ = select.select([server], [], [], 0)
                plain.require(bool(readable), f"服务器 {index + 1} 未收到查询")
                query, _ = server.recvfrom(65535)
                requests[index].append(query)
                plain.check_request(query)
            plain.require(len(requests[index]) == 1, f"服务器 {index + 1} 查询次数错误")
        readable, _, _ = select.select(servers, [], [], 0)
        plain.require(not readable, "比较对同一 UDP 服务器重复发送了查询")
    return result, endpoints


@case
def compare_answer_and_metadata_matrix():
    """一次比较覆盖相同答案、内容、TTL、顺序/大小写及记录区差异。"""
    alias = b"\x05alias" + plain.QUESTION_NAME
    upper_owner = b"\x07EXAMPLE\x03COM\x00"
    upper_alias = b"\x05ALIAS" + upper_owner

    def reply(query, *, changed_address=False, changed_ttl=False, reordered=False, metadata=False):
        """从同一基准构造彼此独立的差异，确保摘要不串项。"""
        owner = upper_owner if reordered else b"\xc0\x0c"
        target = upper_alias if reordered else alias
        answers = [record(owner, 5, target),
                   record(target, 1, socket.inet_pton(socket.AF_INET, "192.0.2.20" if changed_address else "192.0.2.10"),
                          ttl=300 if changed_ttl else 60)]
        if reordered:
            answers.reverse()
        nameserver = (b"\x03ns2" if metadata else b"\x03ns1") + plain.QUESTION_NAME
        result = bytearray(plain.response(query, answers,
            [record(b"\xc0\x0c", 2, nameserver)],
            [record(nameserver, 1, socket.inet_pton(socket.AF_INET, "192.0.2.53"))]))
        if metadata:
            result[2] |= 0x04
        return bytes(result)

    result, endpoints = exchange_udp([reply, reply,
        lambda q: reply(q, changed_address=True), lambda q: reply(q, changed_ttl=True),
        lambda q: reply(q, reordered=True), lambda q: reply(q, metadata=True)])
    text = summary(result, 6, 6)
    plain.require(f"参照服务器: 1 {endpoints[0]}" in text, text)
    for index in (2, 5):
        plain.require(endpoints[index - 1] not in text, "一致目标仍被单独显示")
    plain.require("其余 2 台响应一致。" in text, text)
    changed = server_output(result, 3, 6)
    plain.require("- alias.example.com. 60 IN A 192.0.2.10" in changed and
                  "+ alias.example.com. 60 IN A 192.0.2.20" in changed, changed)
    plain.require("CNAME" not in changed and "权威记录" not in changed and "TTL:" not in changed, changed)
    ttl = server_output(result, 4, 6)
    plain.require("TTL: 60 → 300" in ttl and "CNAME" not in ttl and "  + " not in ttl and "  - " not in ttl, ttl)
    metadata = server_output(result, 6, 6)
    plain.require("标志 AA: 0 → 1" in metadata and "权威记录:" in metadata and "附加记录:" in metadata, metadata)
    plain.require("回答:" not in metadata and "标志 RA" not in metadata, metadata)


@case
def compare_rcode_only_difference():
    """验证不同 DNS 错误响应码仍成功退出，并与其他标志差异分开。"""
    result, _ = exchange_udp([
        lambda query: plain.response(query, rcode=2),
        lambda query: plain.response(query, rcode=3),
    ])
    plain.require("响应码: SERVFAIL (2)" in server_output(result, 1, 2), result.stdout)
    second = server_output(result, 2, 2)
    plain.require("响应码: SERVFAIL (2) → NXDOMAIN (3)" in second and "回答:" not in second, second)
    summary(result, 2, 2)


@case
def compare_timeout_preserves_later_results_and_budget():
    """验证首台耗尽预算后后续仍有完整预算，且参照选择首个成功响应。"""
    result, endpoints = exchange_udp(
        [None, a_response, a_response], "--timeout-ms", "500",
        expected_code=1, delays=[0, 0.25, 0],
    )
    plain.require("查询失败: 查询超时" in result.stderr, result.stderr)
    failed = server_output(result, 1, 3)
    plain.require("响应码:" not in failed, failed)
    block = server_output(result, 2, 3)
    plain.require("响应码: NOERROR (0)" in block and "example.com. 60 IN A 192.0.2.10" in block, block)
    plain.require(endpoints[2] not in result.stdout, "后续一致响应仍展开")
    text = summary(result, 2, 3)
    plain.require(f"参照服务器: 2 {endpoints[1]}" in text, text)
    plain.require("其余 1 台响应一致。" in text, text)


@case
def compare_failed_responses_are_not_empty_answers():
    """验证错误响应和无响应保留失败信息，仅一台或零台成功时不比较。"""
    def mismatched(query):
        """构造结构合法但事务 ID 不匹配的回答。"""
        packet = bytearray(a_response(query))
        packet[0] ^= 1
        return bytes(packet)

    for final_reply, successes in ((a_response, 1), (None, 0)):
        result, _ = exchange_udp([mismatched, final_reply], "--timeout-ms", "150", expected_code=1)
        plain.require("查询失败: 响应无效: 事务 ID 不匹配" in result.stderr, result.stderr)
        first = server_output(result, 1, 2)
        plain.require("响应码:" not in first, first)
        if successes:
            plain.require("example.com. 60 IN A 192.0.2.10" in server_output(result, 2, 2), result.stdout)
        else:
            plain.require("查询失败: 查询超时" in result.stderr, result.stderr)
        text = summary(result, successes, 2)
        plain.require(f"有效响应不足两份，无法比较响应差异（成功 {successes} 台，失败 {2 - successes} 台）。"
                      in text, text)
        plain.require("与参照响应一致" not in text and "=不同" not in text, text)


@case
def compare_tcp_aaaa():
    """验证同一类型和显式 TCP 模式应用于每台服务器。"""
    requests = [[], []]
    with ExitStack() as stack:
        servers = [stack.enter_context(plain.bind_socket(socket.SOCK_STREAM)) for _ in requests]
        for server in servers:
            server.listen(1)
        with ExitStack() as workers:
            for index, server in enumerate(servers):
                def serve(deadline, server=server, index=index):
                    """读取一个 TCP DNS 帧并返回 AAAA 回答。"""
                    stream, _ = server.accept()
                    with stream:
                        query = plain.read_frame(stream, deadline)
                        requests[index].append(query)
                        plain.check_request(query, 28)
                        plain.send_frame(stream, plain.answer_response(query, "AAAA"))

                workers.enter_context(plain.worker(serve))
            result = invoke([plain.endpoint(server) for server in servers], "-T", "tcp", "-t", "aAaA")
        for index, packets in enumerate(requests, start=1):
            plain.require(len(packets) == 1, "每台 TCP 服务器必须只执行一次查询")
        plain.require("（tcp，" in server_output(result, 1, 2), result.stdout)
        plain.require("问题: example.com. IN AAAA" in result.stdout and
                      "example.com. 60 IN AAAA 2001:db8::10" in result.stdout, result.stdout)
        plain.require(plain.endpoint(servers[1]) not in result.stdout, "一致 TCP 目标仍显示")
        readable, _, _ = select.select(servers, [], [], 0)
        plain.require(not readable, "比较向 TCP 服务器重复建立了连接")
    text = summary(result, 2, 2)
    plain.require("其余 1 台响应一致。" in text, text)


@case
def compare_auto_fallback():
    """验证每台独立应用自动回退，保留 UDP 与 TCP 尝试且不影响响应比较。"""
    with plain.bind_socket(socket.SOCK_STREAM) as tcp:
        tcp.listen(1)
        with plain.bind_socket(socket.SOCK_DGRAM, tcp.getsockname()[1]) as first_udp, \
                plain.bind_socket(socket.SOCK_DGRAM) as second_udp:
            requests = []

            def first(deadline):
                """对第一台返回截断响应，再通过 TCP 返回完整相同问题的回答。"""
                query, sender = first_udp.recvfrom(65535)
                requests.append(query)
                plain.check_request(query)
                first_udp.sendto(plain.response(query, truncated=True), sender)
                stream, _ = tcp.accept()
                with stream:
                    packet = plain.read_frame(stream, deadline)
                    requests.append(packet)
                    plain.send_frame(stream, a_response(packet))

            def second(_deadline):
                """对第二台直接返回未截断的 UDP 回答。"""
                query, sender = second_udp.recvfrom(65535)
                plain.check_request(query)
                second_udp.sendto(a_response(query), sender)

            with plain.worker(first), plain.worker(second):
                result = invoke([plain.endpoint(first_udp), plain.endpoint(second_udp)], "--transport", "auto")
            plain.require(len(requests) == 2 and requests[0] == requests[1],
                          "同一服务器回退必须复用 UDP 请求与事务 ID")
            first_block = server_output(result, 1, 2)
            plain.require("（tcp，" in first_block, first_block)
            plain.require(plain.endpoint(second_udp) not in result.stdout, "仅传输不同也重复显示了一致响应")
            readable, _, _ = select.select([first_udp, second_udp, tcp], [], [], 0)
            plain.require(not readable, "自动模式发生额外请求或多次回退")
    text = summary(result, 2, 2)
    plain.require("其余 1 台响应一致。" in text, text)


def reject_without_network(argument_sets, expected_detail=None):
    """监听两个普通端点，确认全部非法参数在任何发送或连接之前失败。"""
    with ExitStack() as stack:
        monitored = []
        endpoints = []
        for _ in range(2):
            tcp = stack.enter_context(plain.bind_socket(socket.SOCK_STREAM))
            tcp.listen(1)
            udp = stack.enter_context(plain.bind_socket(socket.SOCK_DGRAM, tcp.getsockname()[1]))
            monitored.extend((tcp, udp))
            endpoints.append(plain.endpoint(tcp))
        for arguments in argument_sets(*endpoints):
            result = run_arguments(arguments, 2)
            plain.require("参数错误:" in result.stderr, result.stderr)
            if expected_detail is not None:
                plain.require(expected_detail in result.stderr, result.stderr)
            readable, _, _ = select.select(monitored, [], [], 0.01)
            plain.require(not readable, f"非法参数触发了网络请求: {arguments!r}")


@case
def compare_invalid_arguments_send_nothing():
    """验证数量、名称、地址、禁用选项及重复单值参数均在全部请求前拒绝。"""
    def arguments(first, second):
        """生成包含有效前置服务器的非法输入，暴露边校验边查询的问题。"""
        base = ["example.com", "-s", first, "-s", second]
        yield ["example.com"]
        yield ["example.com", "-s", first]
        yield ["-s", first, "-s", second]
        yield [*base, "extra.example"]
        yield ["example.com", "-s", first, second]
        yield ["123", "-s", first, "-s", second]
        yield [*base, "-s", "223.5.5.999"]
        yield [*base, "-s", "127.0.0.1:0"]
        yield [*base, "-s", "dns.example:65536"]
        yield [*base, "-s", "dns.example", "--ca-file", "missing-ca.pem"]
        yield [*base, "-s", "dns.example", "-s", "https://DNS.EXAMPLE:443/dns-query"]
        for options in (
            ("--unknown",), ("--server", "http://localhost/dns-query"),
            ("--dot", "localhost"), ("--ca-file", "unused.pem"),
            ("--output", ""), ("--force",),
            ("--type", "SRV"), ("--transport", "UDP"), ("--timeout-ms", "99"),
            ("--type", "A", "-t", "A"), ("-T", "udp", "--transport", "udp"),
            ("--timeout-ms", "100", "--timeout-ms", "100"), ("--server",),
        ):
            yield [*base, *options]

    reject_without_network(arguments)


@case
def compare_duplicate_endpoints_send_nothing():
    """验证重复地址及带前导零端口的规范重复地址都不会被静默去重。"""
    def arguments(first, second):
        """生成完全相同和仅端口文本不同的重复地址组合。"""
        host, port = first.rsplit(":", 1)
        normalized_duplicate = f"{host}:0{port}"
        yield ["example.com", "-s", first, "-s", first]
        yield ["example.com", "-s", first, "-s", normalized_duplicate]
        yield ["example.com", "-s", first, "-s", second, "-s", normalized_duplicate]
        yield ["example.com", "-T", "tcp", "-s", first, "-s", normalized_duplicate]

    reject_without_network(arguments, expected_detail="重复")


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
