"""通过本地普通和加密 DNS 服务验证解析差异诊断及其证据报告。"""

import json
from contextlib import ExitStack, contextmanager
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import plain_query_cli_tests as plain
import encrypted_query_tests as encrypted
import report_cli_tests as reports
import trace_cli_tests as tracing
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

EXECUTABLE = None
CASES = {}
require = plain.require
SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"
VALIDATOR = Draft202012Validator(json.loads((SCHEMAS / "diagnosis-v1.schema.json").read_text(encoding="utf-8")))
Draft202012Validator.check_schema(VALIDATOR.schema)
REGISTRY = Registry().with_resources((schema["$id"], Resource.from_contents(schema))
                                     for schema in (VALIDATOR.schema, tracing.VALIDATOR.schema))
COMBINED = Draft202012Validator(json.loads((SCHEMAS / "diagnosis-v2.schema.json").read_text(encoding="utf-8")),
                                registry=REGISTRY)
Draft202012Validator.check_schema(COMBINED.schema)


def case(function):
    """登记 CTest 可单独执行的场景。"""
    CASES[function.__name__] = function
    return function


def target(identifier, transport, server, **options):
    """构造版本一配置目标。"""
    return dict(id=identifier, transport=transport, server=server, **options)


def invoke(root, targets, expected=0, extra=(), timeout=1000, raw=None):
    """运行真实命令并验证报告结构和所有证据引用。"""
    profile = root / "解析目标.json"
    report = root / "诊断报告.json"
    profile.write_text(raw if raw is not None else json.dumps(dict(version=1, targets=targets)), encoding="utf-8")
    result = subprocess.run([str(EXECUTABLE), "diagnose", "example.com", "--profile", str(profile),
                             "--timeout-ms", str(timeout), "-o", str(report), *extra],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7)
    require(result.returncode == expected, f"预期 {expected}，实际 {result.returncode}\n{result.stdout}\n{result.stderr}")
    if expected in (0, 1):
        document = json.loads(report.read_text(encoding="utf-8"))
        if "--trace" in extra:
            COMBINED.validate(document)
            trace = document["trace_report"]
            require(trace["query"] == document["query"], "追踪问题不同于诊断问题")
            require(document["duration_ms"] >= trace["duration_ms"], "总耗时不含追踪阶段")
            comparison = document["trace_comparison"]
            require([g["result_indices"] for g in comparison["groups"]] ==
                    [g["result_indices"] for g in document["diagnosis"]["groups"]], "对照与答案组不对应")
            require(all(i < len(trace["results"]) for i in comparison["step_indices"]), "追踪证据索引越界")
        else:
            VALIDATOR.validate(document)
        require(len(document["targets"]) == len(document["results"]), "目标和证据数量不同")
        for item in [*document["diagnosis"]["groups"], *document["diagnosis"]["findings"]]:
            require(all(0 <= i < len(targets) for i in item["result_indices"]), "证据索引越界")
        require("分组不代表答案正确性" in result.stdout, result.stdout)
        return result, document
    return result, None


@contextmanager
def tcp_server():
    """提供一条普通 TCP DNS 回答。"""
    with plain.bind_socket(socket.SOCK_STREAM) as server:
        server.listen(1)
        def serve(deadline):
            """读取并校验一条 TCP 问题后返回答案。"""
            with server.accept()[0] as stream:
                query = plain.read_frame(stream, deadline)
                plain.check_request(query)
                plain.send_frame(stream, plain.answer_response(query, "A"))
        with plain.worker(serve):
            yield plain.endpoint(server)


@case
def diagnose_mx_txt_groups():
    """MX 忽略交换机名称大小写，TXT 的分段差异进入不同答案组。"""
    for kind, code, values, groups in (
        ("MX", 15, (b"\x00\x0a\x04mail\xc0\x0c", b"\x00\x0a\x04MAIL\xc0\x0c"), 1),
        ("TXT", 16, (b"\x03one\x03two", b"\x06onetwo"), 2),
    ):
        def reply(data):
            """为当前目标生成独立 TXT/MX 回答并核对问题类型。"""
            def answer(query):
                """保留当前 RDATA，生成匹配事务的 DNS 响应。"""
                plain.check_request(query, code)
                return plain.response(query, answers=[plain.record(b"\xc0\x0c", code, data)])
            return answer
        with tempfile.TemporaryDirectory() as directory, reports.udp_server(reply(values[0])) as first, reports.udp_server(reply(values[1])) as second:
            _, document = invoke(Path(directory), [target("first", "udp", first), target("second", "udp", second)], extra=["-t", kind])
            require(document["query"]["type"] == code, "诊断类型未保留")
            require(len(document["diagnosis"]["groups"]) == groups, "MX/TXT 分组语义有误")


@case
def diagnose_mixed_transports_and_schema():
    """四种传输组成同一答案组，并保存各自的查询尝试。"""
    with tempfile.TemporaryDirectory(prefix="dnslab-诊断-") as directory, encrypted.crl_server(), \
            reports.udp_server(lambda q: plain.answer_response(q, "A")) as udp, tcp_server() as tcp, \
            encrypted.TlsServer("doh", encrypted.answer_handler()) as doh, \
            encrypted.TlsServer("dot", encrypted.answer_handler()) as dot:
        ca = Path(directory) / "私有证书.pem"
        ca.write_bytes(encrypted.CA_FILE.read_bytes())
        targets = [target("udp", "udp", udp), target("tcp", "tcp", tcp),
                   target("doh", "doh", f"https://127.0.0.1:{doh.port}/dns-query?fixture=1", ca_file=str(ca)),
                   target("dot", "dot", f"127.0.0.1:{dot.port}", ca_file=str(ca))]
        _, document = invoke(Path(directory), targets, timeout=1500)
        require(document["diagnosis"]["groups"] == [{"result_indices": [0, 1, 2, 3]}], str(document["diagnosis"]))
        require([r["transport_used"] for r in document["results"]] == ["udp", "tcp", "doh", "dot"], "实际传输错误")
        require(all(len(r["attempts"]) == 1 for r in document["results"]), "丢失查询过程")
        encrypted.check_request(doh)
        encrypted.check_request(dot)


@case
def diagnose_differences_and_response_statuses():
    """答案分组忽略 TTL，否定、空答案、DNS 错误和截断单独说明。"""
    def address(query, last=10, ttl=60):
        """按地址和 TTL 构造用于分组比较的回答。"""
        record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + bytes([192, 0, 2, last])
        return plain.response(query, [record])
    replies = [address, lambda q: address(q, ttl=30), lambda q: address(q, last=11),
               lambda q: plain.response(q, rcode=3), lambda q: plain.response(q),
               lambda q: plain.response(q, rcode=2), lambda q: plain.response(q, truncated=True)]
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        endpoints = [stack.enter_context(reports.udp_server(reply)) for reply in replies]
        targets = [target(f"s{i}", "udp", endpoint) for i, endpoint in enumerate(endpoints)]
        output, document = invoke(Path(directory), targets)
        summary = document["diagnosis"]
        require(summary["valid_responses"] == 7 and len(summary["groups"]) == 5, str(summary))
        require(summary["groups"][0]["result_indices"] == [0, 1], str(summary))
        require({"code": "ttl_difference", "result_indices": [0, 1]} in summary["findings"], "缺少 TTL 证据")
        codes = {f["code"] for f in summary["findings"]}
        require({"answer_difference", "rcode_difference", "nxdomain", "no_direct_answer",
                 "dns_error_response", "truncated_response"} <= codes, str(codes))
        require("证据 [7:s6]" in output.stdout, output.stdout)


@case
def diagnose_partial_and_total_failure():
    """失败不取消后续目标，也不作为空答案参与比较。"""
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as silent, \
            reports.udp_server(lambda q: plain.answer_response(q, "A")) as good:
        targets = [target("silent", "udp", plain.endpoint(silent)), target("good", "udp", good)]
        _, document = invoke(Path(directory), targets, expected=1, timeout=100)
        require(document["results"][0]["transport_status"] == "timeout", "未保留超时")
        require(document["results"][1]["transport_status"] == "success", "失败后未继续查询")
        require(document["diagnosis"]["groups"] == [{"result_indices": [1]}], "失败被当作空答案")
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as one, \
            plain.bind_socket(socket.SOCK_DGRAM) as two:
        targets = [target("one", "udp", plain.endpoint(one)), target("two", "udp", plain.endpoint(two))]
        _, document = invoke(Path(directory), targets, expected=1, timeout=100)
        require(not document["diagnosis"]["groups"], "全失败仍产生答案组")
        require(document["diagnosis"]["valid_responses"] == 0, "全失败统计错误")


def with_trace(lab, *options):
    """固定全部根与委派地址端口，避免访问公网。"""
    return ["--trace", "--root", f"127.0.0.1:{lab.port}", "--authority-port", str(lab.port), *options]


@case
def diagnose_trace_groups_and_delegation():
    """只追踪一次，目标失败和截断不参与权威对照，差异不影响追踪。"""
    replies = [lambda q: plain.answer_response(q, "A"),
               lambda q: plain.response(q, [tracing.address("example.com", "192.0.2.11")]),
               lambda q: plain.response(q, rcode=3), lambda q: plain.response(q, truncated=True)]
    with tempfile.TemporaryDirectory() as directory, tracing.Lab(tracing.chain) as lab, ExitStack() as stack, \
            plain.bind_socket(socket.SOCK_DGRAM) as silent:
        targets = [target(f"s{i}", "udp", stack.enter_context(reports.udp_server(reply))) for i, reply in enumerate(replies)]
        targets.append(target("silent", "udp", plain.endpoint(silent)))
        output, doc = invoke(Path(directory), targets, expected=1, timeout=300, extra=with_trace(lab, "-v"))
        require(len(lab.requests) == 3, str(lab.requests))
        require(doc["trace_report"]["trace"]["final_step"] == 2, "追踪终点丢失")
        require(doc["trace_comparison"] == {"step_indices": [2], "groups": [
            {"code": "match", "result_indices": [0]}, {"code": "answer_difference", "result_indices": [1]},
            {"code": "rcode_difference", "result_indices": [2]}]}, str(doc["trace_comparison"]))
        require("权威对照" in output.stdout and "[步骤 3]" in output.stdout and "地址来源" in output.stdout, output.stdout)


@case
def diagnose_trace_alias_path():
    """只使用成功链中的 CNAME 和独立终点，不采信别名响应夹带的地址。"""
    def alias_chain(host, name, kind, query, transport):
        """原名称附带错误终点地址，独立查询时返回正确地址。"""
        if host.endswith(".3") and name == "example.com":
            return tracing.packet(query, [tracing.rr(name, 5, tracing.wire("ALIAS.example.com")),
                                          tracing.address("alias.example.com", "192.0.2.99")], aa=True)
        return tracing.chain(host, name, kind, query, transport)
    with tempfile.TemporaryDirectory() as directory, tracing.Lab(alias_chain) as lab, \
            reports.udp_server(lambda q: plain.answer_response(q, "CNAME")) as first, \
            reports.udp_server(lambda q: plain.answer_response(q, "A")) as second:
        _, doc = invoke(Path(directory), [target("alias", "udp", first), target("direct", "udp", second)], extra=with_trace(lab))
        comparison = doc["trace_comparison"]
        require(comparison["step_indices"] == [2, 5], str(comparison))
        require([g["code"] for g in comparison["groups"]] == ["match", "answer_difference"], str(comparison))


@case
def diagnose_trace_negative_and_empty():
    """区分 NXDOMAIN 与权威 NODATA，不把普通空响应升级为已证实的否定。"""
    for rcode, expected in [(3, "match"), (0, "no_terminal_answer")]:
        def negative(host, name, kind, query, transport):
            """终点提供 SOA 否定证据。"""
            if host.endswith(".3"):
                return tracing.packet(query, authority=[tracing.soa("example.com")], aa=True, rcode=rcode)
            return tracing.chain(host, name, kind, query, transport)
        with tempfile.TemporaryDirectory() as directory, tracing.Lab(negative) as lab, \
                reports.udp_server(lambda q: plain.response(q, rcode=rcode)) as first, \
                reports.udp_server(lambda q: plain.response(q, rcode=rcode)) as second:
            _, doc = invoke(Path(directory), [target("one", "udp", first), target("two", "udp", second)], extra=with_trace(lab))
            require(doc["trace_comparison"]["groups"] == [{"code": expected, "result_indices": [0, 1]}], str(doc["trace_comparison"]))


@case
def diagnose_trace_incomplete():
    """追踪达到查询上限时保留全部递归结果和中间委派，不把委派当作答案。"""
    with tempfile.TemporaryDirectory() as directory, tracing.Lab(tracing.chain) as lab, \
            reports.udp_server(lambda q: plain.answer_response(q, "A")) as first, \
            reports.udp_server(lambda q: plain.answer_response(q, "A")) as second:
        output, doc = invoke(Path(directory), [target("one", "udp", first), target("two", "udp", second)],
                             expected=1, extra=with_trace(lab, "--max-queries", "1", "--total-timeout-ms", "500"))
        require(doc["diagnosis"]["valid_responses"] == 2 and len(doc["trace_report"]["results"]) == 1, "原证据丢失")
        require(doc["trace_report"]["trace"]["status"] == "query_limit", "追踪状态错误")
        require(doc["trace_comparison"] == {"step_indices": [], "groups": [
            {"code": "trace_incomplete", "result_indices": [0, 1]}]}, str(doc["trace_comparison"]))
        require("追踪未完成，无法对照" in output.stdout, output.stdout)


@case
def diagnose_trace_timeout_keeps_diagnosis():
    """独立全程预算耗尽后，仍可读取原始诊断、超时步骤和报告选项。"""
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as silent, \
            reports.udp_server(lambda q: plain.answer_response(q, "AAAA")) as first, \
            reports.udp_server(lambda q: plain.answer_response(q, "AAAA")) as second:
        _, doc = invoke(Path(directory), [target("one", "udp", first), target("two", "udp", second)], expected=1,
                        extra=["--trace", "--root", plain.endpoint(silent), "--total-timeout-ms", "100", "-t", "AAAA"])
        trace = doc["trace_report"]
        require(trace["trace"]["status"] == "timeout" and trace["query"]["type"] == 28, str(trace))
        require(trace["options"]["total_timeout_ms"] == 100 and trace["options"]["timeout_ms"] == 1000, "独立预算错误")
        require(trace["results"][0]["transport_status"] == "timeout", "丢失超时步骤")
        require(doc["diagnosis"]["valid_responses"] == 2, "丢失原始诊断")


@case
def diagnose_preflight_never_queries_valid_prefix():
    """后置无效目标和含糊 JSON 均不能让前置目标收到请求。"""
    with tempfile.TemporaryDirectory() as directory, plain.bind_socket(socket.SOCK_DGRAM) as server:
        valid = target("first", "udp", plain.endpoint(server))
        invalid = [target("bad", "doh", "http://bad.example"),
                   target("first", "tcp", "127.0.0.1:53"),
                   target("duplicate", "udp", plain.endpoint(server)),
                   target("bad", "dot", "dns.example", ca_file="missing-ca.pem"),
                   target("bad", "udp", "127.0.0.1", misspelled=True)]
        for item in invalid:
            invoke(Path(directory), [valid, item], expected=2)
        local = plain.endpoint(server)
        for extra in (["--root", local], ["--verbose"], ["--max-depth", "2"],
                      ["--trace", "--root", local, "--root", local],
                      ["--trace", "--root", local, "--max-queries", "0"],
                      ["--trace", "--root", local, "--authority-port", "65536"],
                      ["--trace", "--root", local, "--total-timeout-ms", "99"],
                      ["--trace", "--root", local, "--trace"],
                      ["--trace", *[arg for i in range(27) for arg in ("--root", f"127.0.0.1:{1053+i}")]]):
            invoke(Path(directory), [valid, target("second", "tcp", local)], expected=2, extra=extra, timeout=100)
        for raw in ['{"version":1,"version":2,"targets":[]}', '[]', '{',
                    '{"version":true,"targets":[]}', '[' * 40 + '0' + ']' * 40]:
            invoke(Path(directory), [], expected=2, raw=raw)
        server.settimeout(0.1)
        try:
            server.recvfrom(65535)
        except TimeoutError:
            pass
        else:
            raise AssertionError("预检失败仍发起了查询")


@case
def diagnose_report_overwrite_protection():
    """诊断复用报告原子保存与显式覆盖语义。"""
    with tempfile.TemporaryDirectory() as directory, \
            reports.udp_server(lambda q: plain.answer_response(q, "A"), count=2) as one, \
            reports.udp_server(lambda q: plain.answer_response(q, "A"), count=2) as two:
        root = Path(directory)
        report = root / "诊断报告.json"
        report.write_bytes(b"original")
        targets = [target("one", "udp", one), target("two", "udp", two)]
        invoke(root, targets, expected=3)
        require(report.read_bytes() == b"original", "默认覆盖了已有报告")
        invoke(root, targets, extra=["--force"])
        reports.no_temporary_files(root)


def main():
    """运行共享套件入口，支持全部案例及单案例调试。"""
    from cli_test_runner import run_suite
    return run_suite(sys.modules[__name__])


if __name__ == "__main__":
    sys.exit(main())
