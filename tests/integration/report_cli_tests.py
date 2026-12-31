"""通过本地模拟服务器验证 JSON 报告、Schema 和文件保存行为。"""

from contextlib import contextmanager
from datetime import datetime, timezone
import copy
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import plain_query_cli_tests as plain
import encrypted_query_tests as encrypted

try:
    from jsonschema import Draft202012Validator
except ImportError as error:
    raise SystemExit("报告测试需要 Python jsonschema，请按编译开发文档准备依赖。") from error


SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "report-v1.schema.json"
VALIDATOR = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
Draft202012Validator.check_schema(VALIDATOR.schema)
CASES = {}
EXECUTABLE = None
require = plain.require


def case(function):
    """登记一个可单独调试的报告场景。"""
    CASES[function.__name__] = function
    return function


def run(arguments, expected=0, limit_write=False):
    """运行真实命令，保留全部输出并检查退出码。"""
    command = [str(EXECUTABLE), *map(str, arguments)]
    if limit_write:
        # 在独立解释器中限制写入，避免在线程已运行的父进程使用 preexec_fn。
        bootstrap = ("import os,resource,signal,sys; "
                     "signal.signal(signal.SIGXFSZ,signal.SIG_IGN); "
                     "resource.setrlimit(resource.RLIMIT_FSIZE,(512,512)); "
                     "os.execv(sys.argv[1],sys.argv[1:])")
        command = [sys.executable, "-c", bootstrap, *command]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=7)
    require(result.returncode == expected,
            f"预期退出码 {expected}，实际 {result.returncode}\n{result.stdout}\n{result.stderr}")
    if expected == 0:
        require(not result.stderr, result.stderr)
        require("报告已保存:" in result.stdout, result.stdout)
    if expected == 3:
        require("报告保存失败" in result.stderr or "报告生成" in result.stderr, result.stderr)
        require("报告已保存:" not in result.stdout, result.stdout)
    return result


def load_report(path):
    """严格解析 UTF-8 报告并验证 Schema、UTC 时间和记录字节长度。"""
    def unique_object(pairs):
        """拒绝重复 JSON 键，防止格式错误被解码器覆盖。"""
        result = {}
        for key, value in pairs:
            require(key not in result, f"报告包含重复键 {key}")
            result[key] = value
        return result

    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    validator = VALIDATOR if document["schema_version"] == 1 else Draft202012Validator(json.loads((SCHEMA.parent / "report-v2.schema.json").read_text(encoding="utf-8")))
    validator.validate(document)
    started = datetime.fromisoformat(document["started_at"].replace("Z", "+00:00"))
    require(started.utcoffset() == timezone.utc.utcoffset(started), "报告时间必须使用 UTC")
    for result in document["results"]:
        messages = [result, *[attempt["response"] for attempt in result["attempts"]
                             if attempt["response"] is not None]]
        for message in messages:
            for section in ("answers", "authority", "additional"):
                for record in message[section]:
                    if record["rdata_kind"] == "opaque":
                        value = record["value"]
                        require(len(bytes.fromhex(value["hex"])) == value["length"],
                                "原始记录长度与十六进制数据不符")
    return document


def no_temporary_files(directory):
    """核对成功或失败后均已清理本次临时文件。"""
    require(not list(directory.glob(".dnslab-*.tmp")), "报告遗留临时文件")


@contextmanager
def udp_server(reply, count=1):
    """在回环端点处理指定数量的 DNS 请求。"""
    with plain.bind_socket(socket.SOCK_DGRAM) as server:
        def serve(deadline):
            """在已有服务器预算内回复每个收到的查询。"""
            for index in range(count):
                query, sender = server.recvfrom(65535)
                server.sendto(reply(query), sender)
        with plain.worker(serve):
            yield plain.endpoint(server)


def udp_query(path, *options, expected=0, reply=None, limit_write=False):
    """向本地服务器查询并按指定条件保存报告。"""
    reply = reply or (lambda query: plain.answer_response(query, "A"))
    with udp_server(reply) as endpoint:
        return run(["query", "example.com", "-s", endpoint, "-T", "udp", "-o", path,
                    *options], expected, limit_write)


@case
def report_schema_sidecars():
    """集中核对交付 Schema，并校验随仓库提供的目标配置示例。"""
    names = ("report-v1.schema.json", "report-v2.schema.json", "diagnosis-v1.schema.json",
             "diagnostic-profile-v1.schema.json", "trace-v1.schema.json",
             "mail-v1.schema.json")
    for name in names:
        schema = json.loads((SCHEMA.parent / name).read_text(encoding="utf-8"))
        bundled = EXECUTABLE.parent / name
        require(bundled.is_file(), f"缺少交付 Schema: {name}")
        require(json.loads(bundled.read_text(encoding="utf-8")) == schema, f"交付 Schema 不一致: {name}")
        Draft202012Validator.check_schema(schema)
    schema = json.loads((SCHEMA.parent / "diagnostic-profile-v1.schema.json").read_text(encoding="utf-8"))
    example = json.loads((SCHEMA.parent.parent / "examples" / "resolvers.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(example)


@case
def report_udp_records_and_schema():
    """验证三个记录区、未知数据、原始名称和 Schema。"""
    def reply(query):
        """返回最大 TTL、带转义名称及未知类型的记录。"""
        unusual_name = b'\x05a.\\"\xff\x00'
        opaque = plain.record(unusual_name, 65000, b'\x00\xff"\\')
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 4294967295, 4)
        answer += socket.inet_pton(socket.AF_INET, "192.0.2.10")
        return plain.response(query, [answer], [opaque], [plain.record(b"\xc0\x0c", 28,
            socket.inet_pton(socket.AF_INET6, "2001:db8::10"))])

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        output = udp_query(path, reply=reply)
        document = load_report(path)
        item = document["results"][0]
        require(document["command"] == "query", document)
        require(document["query"] == {"name": "example.com.", "type": 1, "class": 1}, document)
        require(document["options"]["transport"] == "udp", document)
        require(item["answers"][0]["ttl"] == 4294967295, item)
        require(item["authority"][0]["type"] == 65000, item)
        require(item["authority"][0]["name"] == r'a\046\092"\255.', item)
        require(item["authority"][0]["value"] == {"length": 4, "hex": "00ff225c"}, item)
        require(item["additional"][0]["value"] == "2001:db8::10", item)
        require("响应码: NOERROR" in output.stdout, output.stdout)
        no_temporary_files(path.parent)


@case
def report_mx_txt_records_and_wire_compatibility():
    """验证 MX 压缩名称、TXT 分段转义和下划线名称，以及 UDP/TCP 报告契约。"""
    scenarios = (
        ("MX", 15, "example.com", b"\x00\x0a\x04mail\xc0\x0c", "MX 10 mail.example.com.", socket.SOCK_DGRAM),
        ("TXT", 16, "_test.example.com", b'\x03one\x00\x05a"\x00\\\xff', r'TXT "one" "" "a\"\000\\\255"', socket.SOCK_STREAM),
    )
    with tempfile.TemporaryDirectory() as directory:
        for kind, code, name, data, display, transport in scenarios:
            with plain.bind_socket(transport) as server:
                if transport == socket.SOCK_STREAM:
                    server.listen(1)

                def serve(deadline):
                    """检查真实请求类型和标签，返回带原问题的测试回答。"""
                    def answer(query):
                        """按请求类型及完整名称生成回答。"""
                        expected = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
                        require(query[12:] == expected + struct.pack("!HH", code, 1), "MX/TXT 请求编码错误")
                        return plain.response(query, answers=[plain.record(b"\xc0\x0c", code, data)])
                    if transport == socket.SOCK_STREAM:
                        with server.accept()[0] as stream:
                            query = plain.read_frame(stream, deadline)
                            plain.send_frame(stream, answer(query))
                    else:
                        query, sender = server.recvfrom(65535)
                        server.sendto(answer(query), sender)

                path = Path(directory) / f"{kind}.json"
                with plain.worker(serve):
                    result = run(["query", name, "-s", plain.endpoint(server), "-t", kind.lower(),
                                  "-T", "tcp" if transport == socket.SOCK_STREAM else "udp", "-o", path])
                require(display in result.stdout, f"MX/TXT 输出有误: {result.stdout}")
                document = load_report(path)
                require(document["query"]["type"] == code, "报告查询类型有误")
                item = document["results"][0]["answers"][0]
                require(item["rdata_kind"] == "opaque" and item["value"] == {"length": len(data), "hex": data.hex()},
                        "新增类型没有遵守既有报告契约")


@case
def report_reverse_ipv4_ipv6_and_ptr():
    with tempfile.TemporaryDirectory() as directory:
        for index, (command, address) in enumerate((("reverse", "192.0.2.34"), ("reverse", "2001:DB8::ab"),
                                                    ("query", "::ffff:192.0.2.34"))):
            name = ipaddress.ip_address(address).reverse_pointer
            wire = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"

            def reply(query):
                require(query[12:] == wire + struct.pack("!HH", 12, 1), query.hex())
                first = plain.record(b"\xc0\x0c", 12, plain.QUESTION_NAME)
                pointer = struct.pack("!H", 0xc000 | (len(query) + 12))
                second = plain.record(b"\xc0\x0c", 12, b"\x03www" + pointer)
                return plain.response(query, [first, second])

            path = Path(directory) / f"ptr-{index}.json"
            options = ["-t", "ptr"] if command == "query" else []
            with udp_server(reply) as endpoint:
                result = run([command, address, *options, "-s", endpoint, "-o", path])
            require(f"DNS 服务器: {endpoint}" in result.stdout and "PTR www.example.com." in result.stdout, result.stdout)
            document = load_report(path)
            require(document["command"] == command and document["query"] == {"name": name + ".", "type": 12, "class": 1}, document)
            item = document["results"][0]
            require(item["server"] == endpoint and [record["value"] for record in item["answers"]] ==
                    ["example.com.", "www.example.com."], item)


@case
def report_tcp_aaaa():
    """验证显式 TCP 的 IPv6 回答和请求选项。"""
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_STREAM) as server:
        server.listen(1)
        def serve(deadline):
            """读取并回复一个完整 TCP DNS 帧。"""
            stream, _ = server.accept()
            with stream:
                query = plain.read_frame(stream, deadline)
                plain.send_frame(stream, plain.answer_response(query, "AAAA"))
        path = Path(directory) / "tcp.json"
        with plain.worker(serve):
            run(["query", "example.com", "-s", plain.endpoint(server), "-T", "tcp",
                 "-t", "AAAA", "-o", path])
        document = load_report(path)
        require(document["query"]["type"] == 28, document)
        require(document["results"][0]["transport_used"] == "tcp", document)
        require(document["results"][0]["answers"][0]["value"] == "2001:db8::10", document)


@case
def report_fallback_success_and_failure():
    """验证回退成功及连接拒绝时均保留有效 UDP 截断响应。"""
    for succeeds in (True, False):
        with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_STREAM) as tcp:
            if succeeds:
                tcp.listen(1)
            with plain.bind_socket(socket.SOCK_DGRAM, tcp.getsockname()[1]) as udp:
                def serve(deadline):
                    """先返回 UDP 截断响应，再按场景完成 TCP 回答。"""
                    query, sender = udp.recvfrom(65535)
                    udp.sendto(plain.response(query, truncated=True), sender)
                    if succeeds:
                        stream, _ = tcp.accept()
                        with stream:
                            second = plain.read_frame(stream, deadline)
                            require(second == query, "回退改变了请求")
                            plain.send_frame(stream, plain.answer_response(second, "A"))
                path = Path(directory) / "fallback.json"
                with plain.worker(serve):
                    # Windows 连接拒绝可能在两秒后返回，预算耗尽由独立案例验证。
                    run(["query", "example.com", "-s", plain.endpoint(udp), "-o", path,
                         "--timeout-ms", "5000"],
                        0 if succeeds else 1)
                result = load_report(path)["results"][0]
                require(result["transport_used"] == "tcp", result)
                require(len(result["attempts"]) == 2, result)
                require(result["attempts"][0]["response"]["flags"]["tc"], result)
                if succeeds:
                    require(result["answers"][0]["value"] == "192.0.2.10", result)
                else:
                    require(result["transport_status"] == "connection_refused", result)
                    require(result["rcode"] is None and result["flags"] is None, result)
                    require(result["elapsed_ms"] is None and result["duration_ms"] > 0, result)
                    require(result["attempts"][1]["error"]["detail"]["system_code"] != 0, result)


@case
def report_timeout_and_invalid_response():
    """验证超时和收到无效报文的失败项保持可区分。"""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "failure.json"
        with plain.bind_socket(socket.SOCK_DGRAM) as server:
            run(["query", "example.com", "-s", plain.endpoint(server), "--timeout-ms", "100",
                 "-o", path], 1)
        item = load_report(path)["results"][0]
        require(item["transport_status"] == "timeout", item)
        require(item["elapsed_ms"] is None and item["duration_ms"] > 0, item)
        udp_query(path, "--force", "--timeout-ms", "100", expected=1, reply=lambda query: b"bad")
        item = load_report(path)["results"][0]
        require(item["transport_status"] == "invalid_response", item)
        require(item["error"]["detail"] == {"kind": "dns_parse", "code": "packet_too_short", "offset": 3}, item)
        require(item["ignored_messages"] >= 1, item)


@case
def report_dns_rcodes_and_empty_answers():
    """有效 DNS 错误响应码和空回答仍为成功结果。"""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "rcode.json"
        for rcode in (0, 2, 3, 5):
            udp_query(path, "--force", reply=lambda query: plain.response(query, rcode=rcode))
            item = load_report(path)["results"][0]
            require(item["transport_status"] == "success" and item["rcode"] == rcode, item)
            require(item["answers"] == [] and item["error"] is None, item)


@case
def report_compare_partial_failure():
    """保留按输入顺序排列的失败项与后续成功项。"""
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as silent:
        path = Path(directory) / "compare.json"
        with udp_server(lambda query: plain.answer_response(query, "A")) as good:
            output = run(["compare", "example.com", "-s", plain.endpoint(silent), "-s", good,
                          "--timeout-ms", "100", "-o", path], 1)
        document = load_report(path)
        require(document["command"] == "compare", document)
        require([item["server"] for item in document["results"]] == [plain.endpoint(silent), good], document)
        require([item["transport_status"] for item in document["results"]] == ["timeout", "success"], document)
        require(document["duration_ms"] >= document["results"][0]["duration_ms"], document)
        require("比较: 2 台服务器" in output.stdout, output.stdout)


@case
def report_encrypted_queries():
    """验证 DoH 和 DoT 的成功、证书错误及无效响应报告。"""
    with tempfile.TemporaryDirectory() as directory, encrypted.crl_server():
        path = Path(directory) / "encrypted.json"
        for transport in ("doh", "dot"):
            for valid_ca in (True, False):
                with encrypted.TlsServer(transport, encrypted.answer_handler(),
                                         expect_tls_failure=not valid_ca) as server:
                    endpoint = (f"https://localhost:{server.port}/dns-query?fixture=1"
                                if transport == "doh" else f"localhost:{server.port}")
                    arguments = ["query", "example.com", ("--server" if transport == "doh" else "--dot"), endpoint,
                                 "-o", path, "--force"]
                    if valid_ca:
                        arguments.extend(["--ca-file", encrypted.CA_FILE])
                    output = run(arguments, 0 if valid_ca else 1)
                    server.client_result = output
                document = load_report(path)
                result = document["results"][0]
                require(document["options"]["transport"] == transport, document)
                require(result["transport_used"] == transport, result)
                require(result["transport_status"] == ("success" if valid_ca else "tls_error"), result)
                require(len(result["attempts"]) == 1, result)
                if not valid_ca:
                    require(result["error"]["detail"]["backend_code"] != 0, result)

            def malformed(server, stream, request):
                """通过有效 TLS 连接返回结构无效的 DNS 消息。"""
                packet = b"\x00" * 12
                if transport == "doh":
                    encrypted.send_http(stream, packet)
                else:
                    plain.send_frame(stream, packet)
            with encrypted.TlsServer(transport, malformed) as server:
                endpoint = (f"https://localhost:{server.port}/dns-query?fixture=1"
                            if transport == "doh" else f"localhost:{server.port}")
                server.client_result = run(["query", "example.com", ("--server" if transport == "doh" else "--dot"), endpoint,
                    "--ca-file", encrypted.CA_FILE, "-o", path, "--force"], 1)
            result = load_report(path)["results"][0]
            require(result["transport_status"] == "invalid_response", result)
            require(result["error"]["detail"]["kind"] == "response_mismatch", result)


@case
def report_overwrite_protection():
    """默认保护已有文件，显式允许后完整替换，失败后清理临时文件。"""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "existing.json"
        original = b"existing report must survive\n"
        path.write_bytes(original)
        udp_query(path, expected=3)
        require(path.read_bytes() == original, "拒绝覆盖时改变了旧文件")
        no_temporary_files(path.parent)
        udp_query(path, "-f")
        load_report(path)
        no_temporary_files(path.parent)


@case
def report_publication_failures():
    """验证无法创建、目标为目录及查询失败同时发生时的优先级。"""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        folder = root / "folder"
        folder.mkdir()
        sentinel = folder / "keep"
        sentinel.write_text("keep", encoding="utf-8")
        parent_file = root / "file"
        parent_file.write_text("keep", encoding="utf-8")
        for path in (folder, root / "missing" / "report.json", parent_file / "report.json"):
            udp_query(path, "--force", expected=3)
        require(sentinel.read_text(encoding="utf-8") == "keep", "保存失败改变了目标目录")
        require(parent_file.read_text(encoding="utf-8") == "keep", "保存失败改变了父路径文件")
        output = udp_query(root / "missing" / "failure.json", "--timeout-ms", "100", expected=3,
                           reply=lambda query: b"bad")
        require("查询失败:" in output.stderr, output.stderr)
        no_temporary_files(root)


@case
def report_concurrent_create_and_overwrite():
    """并发创建只有一个成功，并发覆盖后文件仍是完整报告。"""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "concurrent.json"
        for overwrite in (False, True):
            with udp_server(lambda query: plain.answer_response(query, "A"), count=2) as endpoint:
                command = [str(EXECUTABLE), "query", "example.com", "-s", endpoint,
                           "-T", "udp", "-o", str(path)]
                if overwrite:
                    command.append("--force")
                clients = [subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                           for index in range(2)]
                for client in clients:
                    client.communicate(timeout=7)
                codes = sorted(client.returncode for client in clients)
                require(codes == ([0, 0] if overwrite else [0, 3]), codes)
            load_report(path)
            no_temporary_files(path.parent)


@case
def report_unicode_path():
    """验证包含中文与空格的目录和报告文件名。"""
    with tempfile.TemporaryDirectory(prefix="DNSLab-报告-") as directory:
        path = Path(directory) / "查询 结果.json"
        udp_query(path)
        require(load_report(path)["results"][0]["transport_status"] == "success", path)
        udp_query(path, "--force")
        load_report(path)
        no_temporary_files(path.parent)


@case
def report_invalid_arguments_without_network():
    """参数错误和帮助请求不会发起查询或生成报告。"""
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as server:
        path = Path(directory) / "unused.json"
        base = ["query", "example.com", "-s", plain.endpoint(server)]
        cases = [
            [*base, "--force"], [*base, "--force=false"], [*base, "-o", ""], [*base, "--output"],
            [*base, "-o", path, "--output", path],
            [*base, "-o", path, "-t", "SRV"],
            ["compare", "example.com", "-s", plain.endpoint(server), "-s", plain.endpoint(server), "-o", path],
            ["compare", "example.com", "-s", plain.endpoint(server), "-s", "127.0.0.2", "--force"],
        ]
        for arguments in cases:
            result = run(arguments, 2)
            require("参数错误:" in result.stderr, result.stderr)
        result = subprocess.run([str(EXECUTABLE), "query", "--help", "-o", str(path)],
                                capture_output=True, text=True, encoding="utf-8", timeout=7)
        require(result.returncode == 0 and "--output" in result.stdout, result.stdout)
        require(not path.exists(), "参数错误生成了报告")
        server.settimeout(0.05)
        try:
            server.recvfrom(65535)
        except TimeoutError:
            pass
        else:
            raise AssertionError("参数错误或帮助请求发起了网络查询")


@case
def report_schema_rejects_corruption():
    """Schema 拒绝错误版本、缺失字段、错误类型及成功失败状态矛盾。"""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "schema.json"
        udp_query(path)
        document = load_report(path)
        mutations = [
            lambda value: value.update(schema_version=2),
            lambda value: value.pop("query"),
            lambda value: value.update(unexpected=True),
            lambda value: value["results"][0].update(rcode=None),
            lambda value: value["results"][0].update(transport_status="timeout"),
            lambda value: value["results"][0]["flags"].update(tc=1),
            lambda value: value["results"][0]["answers"][0].update(ttl=-1),
            lambda value: value["results"].append(value["results"][0]),
            lambda value: value["results"][0]["attempts"][0].update(response=None),
        ]
        for mutate in mutations:
            broken = copy.deepcopy(document)
            mutate(broken)
            require(not VALIDATOR.is_valid(broken), broken)


if os.name == "posix":
    @case
    def report_symlink_protection():
        """默认保护悬空链接，显式覆盖替换链接自身并保留被链接文件。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            path = root / "link.json"
            path.symlink_to(target)
            udp_query(path, expected=3)
            require(path.is_symlink() and not target.exists(), "默认保存改变了悬空链接")
            target.write_bytes(b"original target")
            udp_query(path, "--force")
            require(not path.is_symlink(), "覆盖没有替换链接本身")
            load_report(path)
            require(target.read_bytes() == b"original target", "覆盖改变了被链接文件")
            no_temporary_files(root)


    @case
    def report_partial_write_preserves_original():
        """限制子进程文件大小，验证部分写入失败保留旧文件并清理临时文件。"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.json"
            original = b"preserve original"
            path.write_bytes(original)
            udp_query(path, "--force", expected=3, limit_write=True)
            require(path.read_bytes() == original, "部分写入失败破坏了原报告")
            no_temporary_files(path.parent)


if os.name == "nt":
    @case
    def report_locked_target_preserves_original():
        """Windows 目标被打开且禁止删除共享时替换失败，旧文件仍完整。"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "locked.json"
            original = b"preserve locked report"
            path.write_bytes(original)
            with path.open("rb"):
                udp_query(path, "--force", expected=3)
            require(path.read_bytes() == original, "替换失败改变了旧文件")
            no_temporary_files(path.parent)


def main():
    """运行共享套件入口，支持全部案例及单案例调试。"""
    from cli_test_runner import run_suite
    return run_suite(sys.modules[__name__])


if __name__ == "__main__":
    sys.exit(main())
