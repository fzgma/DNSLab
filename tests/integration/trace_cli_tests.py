"""本地模拟根、TLD、权威与地址依赖，验收非递归追踪和证据报告。"""

import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
import plain_query_cli_tests as plain
import report_cli_tests as reports
from jsonschema import Draft202012Validator

EXECUTABLE = None
CASES = {}
require = plain.require
SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "trace-v1.schema.json"
VALIDATOR = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
Draft202012Validator.check_schema(VALIDATOR.schema)


def case(function):
    """登记离线追踪验收场景。"""
    CASES[function.__name__] = function
    return function


def wire(name):
    """编码测试名称，不借用产品名称编码器。"""
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".") if label) + b"\0"


def rr(owner, kind, data, ttl=60):
    """编码资源记录并保留独立 RDATA 长度。"""
    return wire(owner) + struct.pack("!HHIH", kind, 1, ttl, len(data)) + data


def ns(zone, server):
    """编码名称服务器记录。"""
    return rr(zone, 2, wire(server))


def address(owner, ip):
    """编码 IPv4/IPv6 地址记录。"""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return rr(owner, 28 if family == socket.AF_INET6 else 1, socket.inet_pton(family, ip))


def soa(zone):
    """编码权威否定证据。"""
    return rr(zone, 6, wire("ns." + zone) + wire("hostmaster." + zone) + struct.pack("!IIIII", 2026120301, 3600, 600, 86400, 60))


def packet(query, answers=(), authority=(), additional=(), aa=False, rcode=0, tc=False):
    """构造原问题匹配的非递归响应。"""
    return query[:2] + struct.pack("!HHHHH", 0x8000 | (0x0400 if aa else 0) | (0x0200 if tc else 0) | rcode,
                                   1, len(answers), len(authority), len(additional)) + query[12:] + b"".join((*answers, *authority, *additional))


def parse_question(query):
    """独立验证 RD=0、单问题及空记录区，提取名称与类型。"""
    require(len(query) >= 17, "问题报文过短")
    _, flags, qd, an, au, ad = struct.unpack("!HHHHHH", query[:12])
    require(flags == 0 and (qd, an, au, ad) == (1, 0, 0, 0), "追踪问题必须 RD=0")
    position = 12
    labels = []
    while query[position]:
        size = query[position]
        labels.append(query[position + 1:position + 1 + size].decode("ascii"))
        position += size + 1
    kind, cls = struct.unpack("!HH", query[position + 1:])
    require(cls == 1 and kind in (1, 28, 15, 16), "内部地址问题类型或类别错误")
    return ".".join(labels), kind


class Lab:
    """用一条可停止的线程服务多个独立回环地址和可选 TCP 端点。"""

    def __init__(self, handler, tcp=False):
        """准备根、TLD、权威、区域外 NS 及失败候选地址。"""
        self.handler = handler
        self.tcp = tcp
        self.stop = threading.Event()
        self.sockets = []
        self.requests = []
        self.errors = []

    def __enter__(self):
        """绑定共享实验端口并启动工作线程，准备失败时清理已创建套接字。"""
        try:
            for last in (1, 2, 3, 4, 99):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self.sockets.append(sock)
                sock.bind((f"127.0.0.{last}", getattr(self, "port", 0)))
                self.port = sock.getsockname()[1]
            if self.tcp:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.sockets.append(listener)
                listener.bind(("127.0.0.3", self.port))
                listener.listen(2)
            self.thread = threading.Thread(target=self.serve, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            for sock in self.sockets:
                sock.close()
            raise

    def __exit__(self, exception_type, exception, tb):
        """有界停止线程，保留主失败并附加服务错误。"""
        self.stop.set()
        self.thread.join(2)
        for sock in self.sockets:
            sock.close()
        if exception_type is None:
            require(not self.thread.is_alive(), "追踪实验线程未停止")
            require(not self.errors, str(self.errors))

    def serve(self):
        """处理全部地址的请求，每次调用场景处理器决定响应或保持静默。"""
        try:
            while not self.stop.is_set():
                readable, _, _ = select.select(self.sockets, [], [], 0.03)
                for sock in readable:
                    host = sock.getsockname()[0]
                    if sock.type == socket.SOCK_STREAM:
                        with sock.accept()[0] as stream:
                            query = plain.read_frame(stream, time.monotonic() + 1)
                            qname, kind = parse_question(query)
                            self.requests.append((host, qname, kind, "tcp", query))
                            response = self.handler(host, qname, kind, query, "tcp")
                            if response is not None:
                                plain.send_frame(stream, response)
                    else:
                        query, sender = sock.recvfrom(65535)
                        qname, kind = parse_question(query)
                        self.requests.append((host, qname, kind, "udp", query))
                        response = self.handler(host, qname, kind, query, "udp")
                        if response is not None:
                            sock.sendto(response, sender)
        except BaseException as error:
            self.errors.append(error)


def chain(host, qname, kind, query, transport):
    """提供根到 com 再到 example.com 的完整委派链。"""
    if host.endswith(".99"):
        return None
    if host.endswith(".1"):
        return packet(query, authority=[ns("com", "ns.com")], additional=[address("ns.com", "127.0.0.2")])
    if host.endswith(".2"):
        return packet(query, authority=[ns("example.com", "ns.example.com")], additional=[address("ns.example.com", "127.0.0.3")])
    return packet(query, answers=[address(qname, "192.0.2.10" if kind == 1 else "2001:db8::10")], aa=True)


def invoke(lab, directory, *, qname="www.example.com", kind="A", extra=(), expected=0, report_name="追踪.json", output=True):
    """运行真实追踪命令，验证 Schema 和索引引用的路径一致性。"""
    path = Path(directory) / report_name
    arguments = [str(EXECUTABLE), "trace", qname, "--root", f"127.0.0.1:{lab.port}",
                 "--authority-port", str(lab.port), "--timeout-ms", "100", "-t", kind]
    if "--total-timeout-ms" not in extra:
        arguments += ["--total-timeout-ms", "3000"]
    if output:
        arguments += ["-o", str(path)]
    result = subprocess.run([*arguments, *extra], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7)
    require(result.returncode == expected, f"预期 {expected}，实际 {result.returncode}\n{result.stdout}\n{result.stderr}")
    if expected in (0, 1) and output:
        document = json.loads(path.read_text(encoding="utf-8"))
        VALIDATOR.validate(document)
        trace = document["trace"]
        require(len(trace["steps"]) == len(document["results"]), "步骤和响应数量不同")
        for index, step in enumerate(trace["steps"]):
            for key in ("parent", "address_step"):
                require(step[key] is None or 0 <= step[key] < index, "步骤索引不是先前证据")
        require(trace["final_step"] is None or 0 <= trace["final_step"] < len(trace["steps"]), "终点索引越界")
        return result, document
    return result, None


@case
def trace_mx_txt_answers():
    """验证 MX/TXT 委派追踪、最终类型显示及既有报告契约。"""
    for kind, code in (("MX", 15), ("TXT", 16)):
        data = struct.pack("!H", 10) + wire("mail.example.com") if code == 15 else b"\x03one\x03two"

        def handler(host, qname, requested, query, transport):
            """根和 TLD 返回委派，权威返回与请求类型一致的答案。"""
            if not host.endswith(".3"):
                return chain(host, qname, requested, query, transport)
            return packet(query, answers=[rr(qname, code, data)], aa=True)

        with tempfile.TemporaryDirectory() as directory, Lab(handler) as lab:
            output, document = invoke(lab, directory, kind=kind)
            require(f"www.example.com. {kind}：" in output.stdout, output.stdout)
            require(document["trace"]["status"] == "answer", document)
            answer = document["results"][-1]["answers"][0]
            require(answer["type"] == code and answer["value"]["hex"] == data.hex(), answer)


@case
def trace_root_tld_authority_and_aaaa():
    """真实 UDP 委派链支持 A/AAAA 并保留结构化 NS。"""
    with tempfile.TemporaryDirectory(prefix="dnslab-追踪-") as directory, Lab(chain) as lab:
        for kind in ("A", "AAAA"):
            output, document = invoke(lab, directory, kind=kind, report_name=kind + ".json")
            require("事务 ID:" not in output.stdout and "尝试:" not in output.stdout, "默认追踪仍重复完整查询上下文")
            require(len(output.stdout.splitlines()) <= 10, output.stdout)
            require(("192.0.2.10" if kind == "A" else "2001:db8::10") in output.stdout, "摘要缺少最终答案")
            trace = document["trace"]
            require(trace["status"] == "answer" and len(trace["steps"]) == 3, str(trace))
            require([s["zone"] for s in trace["steps"]] == [".", "com.", "example.com."], str(trace))
            require(document["results"][0]["authority"][0]["rdata_kind"] == "name", "NS 未结构化")
            require(trace["steps"][2]["address_step"] == 1, "glue 证据未关联")
        verbose, document = invoke(lab, directory, extra=["--verbose"], report_name="verbose.json")
        require("事务 ID:" in verbose.stdout and "尝试:" in verbose.stdout and "地址来源" in verbose.stdout, "详细模式缺少原始过程")
        require(document["trace"]["status"] == "answer" and len(document["trace"]["steps"]) == 3, "输出模式改变追踪行为")


@case
def trace_missing_glue_and_outside_address():
    """区域外 glue 不直接使用，NS 地址单独从根到 net 权威解析。"""
    def handler(host, qname, kind, query, transport):
        """提供 main 委派和独立的 NS 地址解析分支。"""
        if qname == "ns.external.net":
            if host.endswith(".1"):
                return packet(query, authority=[ns("net", "ns.net")], additional=[address("ns.net", "127.0.0.4")])
            require(host.endswith(".4"), "NS 地址解析未使用 net 权威")
            return packet(query, answers=[address(qname, "127.0.0.3")], aa=True)
        if host.endswith(".2"):
            return packet(query, authority=[ns("example.com", "ns.external.net")], additional=[address("ns.external.net", "127.0.0.99")])
        return chain(host, qname, kind, query, transport)
    with tempfile.TemporaryDirectory() as directory, Lab(handler) as lab:
        _, document = invoke(lab, directory)
        trace = document["trace"]
        require(trace["status"] == "answer" and len(trace["steps"]) == 5, str(trace))
        require(trace["steps"][-1]["address_source"] == "ns_resolution", str(trace))
        require(any(e["code"] == "ignored_out_of_bailiwick_glue" for e in trace["events"]), "缺少 glue 拒绝证据")
        require(not any(r[0].endswith(".99") for r in lab.requests), "使用了区域外附加地址")


@case
def trace_cname_and_authoritative_negative():
    """跨区域 CNAME 从根重启，NXDOMAIN 指向最终名称而非别名原名称。"""
    def handler(host, qname, kind, query, transport):
        """别名响应包含 NXDOMAIN，目标区域仍须独立追踪。"""
        if qname == "missing.other.net":
            if host.endswith(".1"):
                return packet(query, authority=[ns("net", "ns.net")], additional=[address("ns.net", "127.0.0.4")])
            return packet(query, authority=[soa("net")], aa=True, rcode=3)
        if host.endswith(".3"):
            return packet(query, answers=[rr(qname, 5, wire("missing.other.net"))], authority=[soa("example.com")], aa=True, rcode=3)
        return chain(host, qname, kind, query, transport)
    with tempfile.TemporaryDirectory() as directory, Lab(handler) as lab:
        _, document = invoke(lab, directory, qname="alias.example.com")
        trace = document["trace"]
        require(trace["status"] == "nxdomain" and trace["final_name"] == "missing.other.net.", str(trace))
        require(trace["steps"][2]["decision"] == "cname" and trace["steps"][3]["zone"] == ".", str(trace))
        final = document["results"][trace["final_step"]]["authority"][0]
        require(final["rdata_kind"] == "soa" and final["value"]["serial"] == 2026120301, str(final))


@case
def trace_nodata_requires_matching_soa():
    """NOERROR 无答案必须附带当前区域的权威 SOA。"""
    def handler(host, qname, kind, query, transport):
        """在权威端返回无该类型答案的否定响应。"""
        if host.endswith(".3"):
            return packet(query, authority=[soa("example.com")], aa=True)
        return chain(host, qname, kind, query, transport)
    with tempfile.TemporaryDirectory() as directory, Lab(handler) as lab:
        _, document = invoke(lab, directory, kind="AAAA")
        require(document["trace"]["status"] == "nodata", str(document["trace"]))


@case
def trace_candidate_timeout_and_tcp_fallback():
    """失败候选不取消同级服务器，截断回退复用 RD=0 和事务 ID。"""
    def handler(host, qname, kind, query, transport):
        """根返回一个静默候选，权威端通过 TCP 返回最终答案。"""
        if host.endswith(".1"):
            return packet(query, authority=[ns("com", "bad.com"), ns("com", "ns.com")],
                          additional=[address("bad.com", "127.0.0.99"), address("ns.com", "127.0.0.2")])
        if host.endswith(".3") and transport == "udp":
            return packet(query, tc=True)
        return chain(host, qname, kind, query, transport)
    with tempfile.TemporaryDirectory() as directory, Lab(handler, tcp=True) as lab:
        output, document = invoke(lab, directory)
        require(document["trace"]["status"] == "answer", str(document["trace"]))
        require("UDP→TCP" in output.stdout and "查询超时" in output.stdout, "摘要隐藏了回退或失败原因")
        require(not output.stderr, "已恢复的候选失败不应重复写入错误流")
        require(document["results"][1]["transport_status"] == "timeout", "未保留失败候选")
        final = document["results"][-1]
        require(final["transport_used"] == "tcp" and len(final["attempts"]) == 2, str(final))
        exchanges = [r for r in lab.requests if r[0].endswith(".3")]
        require(exchanges[0][-1] == exchanges[1][-1], "TCP 回退改变了报文或事务 ID")


@case
def trace_loops_and_resource_limits():
    """循环、查询次数、深度和全程预算均有可检查的终止证据。"""
    with tempfile.TemporaryDirectory() as directory, Lab(chain) as lab:
        _, document = invoke(lab, directory, extra=["--max-queries", "1"], expected=1)
        require(document["trace"]["status"] == "query_limit" and len(document["results"]) == 1, str(document["trace"]))
    def loop(host, qname, kind, query, transport):
        """权威别名直接指向自身，不能再次发出相同主问题。"""
        return packet(query, answers=[rr(qname, 5, wire(qname))], aa=True)
    with tempfile.TemporaryDirectory() as directory, Lab(loop) as lab:
        _, document = invoke(lab, directory, expected=1)
        require(document["trace"]["status"] == "dependency_cycle" and len(lab.requests) == 1, str(document["trace"]))
    with tempfile.TemporaryDirectory() as directory, Lab(chain) as lab:
        _, document = invoke(lab, directory, extra=["--max-depth", "1", "--max-queries", "10"], expected=1)
        require(any(e["code"] == "depth_limit" for e in document["trace"]["events"]), "缺少深度终止证据")
    with tempfile.TemporaryDirectory() as directory, Lab(lambda *_: None) as lab:
        start = time.monotonic()
        _, document = invoke(lab, directory, extra=["--total-timeout-ms", "100"], expected=1)
        require(document["trace"]["status"] == "timeout", str(document["trace"]))
        require(time.monotonic() - start < 2, "全程预算被重置")


@case
def trace_invalid_referrals_and_preflight():
    """同级委派不能形成递归循环，所有参数在发包前检查。"""
    def handler(host, qname, kind, query, transport):
        """返回不推进的根委派。"""
        return packet(query, authority=[ns(".", "ns.example.com")], additional=[address("ns.example.com", "127.0.0.99")])
    with tempfile.TemporaryDirectory() as directory, Lab(handler) as lab:
        _, document = invoke(lab, directory, expected=1)
        require(len(lab.requests) == 1 and document["trace"]["steps"][0]["decision"] == "invalid_referral", str(document["trace"]))
        lab.requests.clear()
        for extra in (["--root", "invalid.example"], ["--root", f"127.0.0.1:{lab.port}"],
                      ["--max-queries", "0"], ["--max-depth", "65"], ["--authority-port", "65536"],
                      ["--total-timeout-ms", "99"]):
            invoke(lab, directory, extra=extra, expected=2)
        require(not lab.requests, "参数预检失败仍查询根服务器")


@case
def trace_report_protection_and_legacy_records():
    """追踪报告保护旧文件，既有报告仍按原 Schema 保存 NS/SOA 字节。"""
    with tempfile.TemporaryDirectory() as directory, Lab(chain) as lab:
        invoke(lab, directory)
        path = Path(directory) / "追踪.json"
        original = path.read_bytes()
        invoke(lab, directory, expected=3)
        require(path.read_bytes() == original, "默认覆盖了追踪报告")
        invoke(lab, directory, extra=["--force"])
        reports.no_temporary_files(Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        reports.EXECUTABLE = EXECUTABLE
        path = Path(directory) / "legacy.json"
        def reply(query):
            """将新增解析类型放入旧 query 的权威区。"""
            return plain.response(query, authority=[ns("example.com", "ns.example.com"), soa("example.com")])
        reports.udp_query(path, reply=reply)
        document = reports.load_report(path)
        records = document["results"][0]["authority"]
        require(all(r["rdata_kind"] == "opaque" and r["value"]["length"] > 0 for r in records), str(records))


def main():
    """运行共享套件入口，支持全部案例及单案例调试。"""
    from cli_test_runner import run_suite
    return run_suite(sys.modules[__name__])


if __name__ == "__main__":
    sys.exit(main())
