"""使用本地回环服务器验证邮件体检命令、国际化域名输入和体检报告。

CTest 使用 --all 运行套件；--list-cases 和 --case 用于单案例调试。
"""

from contextlib import contextmanager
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
import traceback

sys.dont_write_bytecode = True
import plain_query_cli_tests as plain
from jsonschema import Draft202012Validator

EXECUTABLE = None
CASES = {}
require = plain.require
SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "mail-v1.schema.json"
VALIDATOR = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
Draft202012Validator.check_schema(VALIDATOR.schema)

A, MX, TXT, AAAA = 1, 15, 16, 28
IDN_ASCII = "xn--fsqu00a.xn--fiqs8s"


def case(function):
    """登记一个可单独调试的测试场景。"""
    CASES[function.__name__] = function
    return function


def wire(name):
    """编码测试名称，不借用产品名称编码器。"""
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".") if label) + b"\0"


def txt(text):
    """按 255 字节分段编码 TXT 数据，长记录会拆成多段。"""
    data = text.encode("latin-1")
    return b"".join(bytes([len(data[start:start + 255])]) + data[start:start + 255]
                    for start in range(0, len(data), 255))


def mx(preference, host):
    """编码 MX 数据，交换机名称不使用压缩。"""
    return struct.pack("!H", preference) + wire(host)


def address(ip):
    """编码 IPv4 或 IPv6 地址数据。"""
    return socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)


def question(query):
    """从请求中取出小写查询名和类型。"""
    labels, offset = [], 12
    while query[offset]:
        length = query[offset]
        labels.append(query[offset + 1:offset + 1 + length].decode("ascii").lower())
        offset += length + 1
    kind, _ = struct.unpack("!HH", query[offset + 1:offset + 5])
    return ".".join(labels), kind


def reply(query, zone, missing):
    """按区域数据应答；missing 中的名称返回 NXDOMAIN。"""
    name, kind = question(query)
    rcode = 3 if name in missing else 0
    answers = [] if rcode else [
        b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 300, len(data)) + data
        for data in zone.get((name, kind), ())]
    header = query[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(answers), 0, 0)
    return header + query[12:] + b"".join(answers)


@contextmanager
def server(zone, missing=(), tcp_zone=None):
    """在回环端口持续应答 UDP 查询，按需在同一端口提供 TCP；返回端点和收到的查询。"""
    seen, failures, stop = [], [], threading.Event()
    tcp = None
    if tcp_zone is not None:
        tcp = plain.bind_socket(socket.SOCK_STREAM)
        tcp.listen(8)
    udp = plain.bind_socket(socket.SOCK_DGRAM, tcp.getsockname()[1] if tcp else 0)

    def serve():
        """轮询两个套接字直到测试结束，异常交由主线程报告。"""
        try:
            while not stop.is_set():
                readable, _, _ = select.select([item for item in (udp, tcp) if item], [], [], 0.05)
                for ready in readable:
                    if ready is udp:
                        try:
                            query, sender = udp.recvfrom(65535)
                        except ConnectionResetError:
                            continue  # Windows 会把上一次发送的端口不可达报告给下一次接收。
                        seen.append((*question(query), "udp"))
                        udp.sendto(reply(query, zone, missing), sender)
                    else:
                        connection, _ = tcp.accept()
                        with connection:
                            query = plain.read_frame(connection, time.monotonic() + 3)
                            seen.append((*question(query), "tcp"))
                            plain.send_frame(connection, reply(query, tcp_zone, missing))
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=serve, name="dnslab-mail-cli-server", daemon=True)
    thread.start()
    try:
        yield plain.endpoint(udp), seen
    finally:
        stop.set()
        thread.join(4)
        udp.close()
        if tcp:
            tcp.close()
        require(not thread.is_alive(), "本地服务器线程未在预算内结束")
        if failures:
            raise AssertionError(f"本地服务器失败: {failures[0]}") from failures[0]


def run(*arguments, expected=0, stdin=None):
    """运行真实命令并收集退出码及 UTF-8 输出。"""
    result = subprocess.run([EXECUTABLE, *arguments], input=stdin, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=30)
    require(result.returncode == expected,
            f"预期退出码 {expected}，实际为 {result.returncode}\n"
            f"标准输出:\n{result.stdout}\n标准错误:\n{result.stderr}")
    return result


def healthy(domain="example.com"):
    """各项配置都正确的区域数据；DKIM 公钥足够长，覆盖 TXT 分段拼接和终端截断。"""
    return {
        (domain, MX): [mx(20, f"mx2.{domain}"), mx(10, f"mx1.{domain}")],
        (f"mx1.{domain}", A): [address("192.0.2.1")],
        (f"mx1.{domain}", AAAA): [address("2001:db8::1")],
        (f"mx2.{domain}", A): [address("192.0.2.2")],
        (domain, TXT): [txt("google-site-verification=abc"), txt(f"v=spf1 include:_spf.{domain} -all")],
        (f"_spf.{domain}", TXT): [txt("v=spf1 ip4:192.0.2.0/24 a mx -all")],
        (f"_dmarc.{domain}", TXT): [txt(f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}")],
        (f"s1._domainkey.{domain}", TXT): [txt("v=DKIM1; k=rsa; p=" + "QUJD" * 100)],
        (f"_mta-sts.{domain}", TXT): [txt("v=STSv1; id=20240101T000000;")],
        (f"_smtp._tls.{domain}", TXT): [txt(f"v=TLSRPTv1; rua=mailto:tls@{domain}")],
    }


def findings(document):
    """按稳定标识索引报告中的全部发现。"""
    return {item["code"]: item for part in document["mail"]["sections"] for item in part["findings"]}


@case
def mail_healthy_domain_and_report():
    """配置正确的域名各分区通过，报告符合 Schema 且发现能回指查询证据。"""
    with tempfile.TemporaryDirectory(prefix="dnslab-邮件 ") as directory, server(healthy()) as (endpoint, seen):
        path = Path(directory) / "体检 报告.json"
        result = run("mail", "example.com", "-s", endpoint, "--selector", "s1", "--no-guess", "-o", str(path))
        require(not result.stderr, f"成功体检出现错误输出: {result.stderr}")
        for expected in ("邮件体检: example.com.", f"DNS 服务器: {endpoint}",
                         "记录: 10 mx1.example.com. -> 192.0.2.1, 2001:db8::1",
                         "记录: 20 mx2.example.com. -> 192.0.2.2", "[通过] 2 个 MX 主机均有地址记录",
                         "记录: v=spf1 include:_spf.example.com -all", "求值最多需要 3 次 DNS 查询",
                         "[通过] p=reject", "[通过] 选择器 s1：公钥已发布（rsa，Base64 长度 400）",
                         "...（共 ", "[通过] 已发布 TLS 报告地址",
                         "小结: 错误 0，警告 0，提示 1，通过 6；DNS 查询 11 次", "报告已保存:"):
            require(expected in result.stdout, f"缺少输出 {expected!r}:\n{result.stdout}")
        require(result.stdout.index("\nMX\n") < result.stdout.index("\nSPF\n") < result.stdout.index("\nDMARC\n")
                < result.stdout.index("\nDKIM\n") < result.stdout.index("\nMTA-STS\n")
                < result.stdout.index("\nTLS-RPT\n"), "分区顺序不符合预期")
        require(len(seen) == 11 and all(item[2] == "udp" for item in seen), f"查询序列不符合预期: {seen}")
        require(seen[0] == ("example.com", MX, "udp"), f"首个查询应为 MX: {seen[0]}")
        require(("s1._domainkey.example.com", TXT, "udp") in seen, "没有查询指定的 DKIM 选择器")

        document = json.loads(path.read_text(encoding="utf-8"))
        VALIDATOR.validate(document)
        require(document["command"] == "mail" and document["query"] == {"name": "example.com.", "type": 15, "class": 1},
                "报告的命令或问题不符合预期")
        require(document["options"]["server"] == endpoint and document["options"]["selectors"] == ["s1"]
                and document["options"]["guess_selectors"] is False, f"报告选项错误: {document['options']}")
        require(document["mail"]["summary"] == {"pass": 6, "info": 1, "warning": 0, "error": 0},
                f"小结计数错误: {document['mail']['summary']}")
        require(len(document["results"]) == len(document["mail"]["lookups"]) == 11, "查询证据数量不一致")
        for index, lookup in enumerate(document["mail"]["lookups"]):
            require(document["results"][index]["questions"] == [lookup["query"]], f"第 {index} 项证据与问题不对应")
        found = findings(document)
        dkim = found["dkim.key_present"]
        require([document["mail"]["lookups"][index]["purpose"] for index in dkim["lookups"]] == ["dkim"],
                "DKIM 发现没有指向 DKIM 查询")
        records = next(part for part in document["mail"]["sections"] if part["id"] == "dkim")["records"]
        require(records == ["s1: v=DKIM1; k=rsa; p=" + "QUJD" * 100], "报告应保留完整且已拼接的 DKIM 记录")


@case
def mail_problems_exit_one_and_guess_selectors():
    """错误级发现使退出码为 1；猜测选择器未命中只给提示，通配 TXT 不算命中。"""
    zone = {
        ("example.com", MX): [mx(10, "lost.example.com")],
        ("example.com", TXT): [txt("v=spf1 +all")],
        ("default._domainkey.example.com", TXT): [txt("v=spf1 -all")],
    }
    with server(zone, missing={"lost.example.com"}) as (endpoint, seen):
        result = run("mail", "example.com", "-s", endpoint, expected=1)
    for expected in ("[错误] MX 主机 lost.example.com 没有 A/AAAA 地址", "[错误] +all 允许任何主机以该域名发信",
                     "[警告] 未发布 DMARC 记录", "[提示] 常见选择器均未找到公钥", "[提示] 未启用 MTA-STS",
                     "小结: 错误 2，警告 1，提示 3，通过 1；DNS 查询 16 次"):
        require(expected in result.stdout, f"缺少输出 {expected!r}:\n{result.stdout}")
    selectors = [name.split("._domainkey.")[0] for name, _, _ in seen if "._domainkey." in name]
    require(selectors == ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "dkim", "mail"],
            f"猜测的选择器不符合预期: {selectors}")


@case
def mail_nxdomain_stops_after_first_query():
    """域名不存在时只发出一次查询并跳过其余分区。"""
    with server({}, missing={"example.com"}) as (endpoint, seen):
        result = run("mail", "example.com", "-s", endpoint, expected=1)
    require("域名不存在（NXDOMAIN）" in result.stdout and "\nSPF\n" not in result.stdout, result.stdout)
    require(seen == [("example.com", MX, "udp")], f"NXDOMAIN 后仍有查询: {seen}")


@case
def mail_spf_confirmed_over_tcp_when_udp_answer_lacks_it():
    """UDP 响应被裁剪时用 TCP 复查；无法复查则报告未能确认而不是未发布。"""
    trimmed = healthy()
    complete = dict(trimmed)
    trimmed[("example.com", TXT)] = [txt("google-site-verification=abc")]
    options = ("--selector", "s1", "--no-guess", "--timeout-ms", "500")

    with server(trimmed, tcp_zone=complete) as (endpoint, seen):
        result = run("mail", "example.com", "-s", endpoint, *options)
        require("[通过] -all：未列出的主机判为失败" in result.stdout and "未能通过 TCP 复查" not in result.stdout,
                result.stdout)
        require([item for item in seen if item[2] == "tcp"] == [("example.com", TXT, "tcp")],
                f"TCP 复查次数不符合预期: {seen}")
        seen.clear()
        result = run("mail", "example.com", "-s", endpoint, "-T", "udp", *options)
        require("[警告] UDP 响应中没有 SPF 记录，但未能通过 TCP 复查" in result.stdout
                and "未发布 SPF 记录" not in result.stdout, result.stdout)
        require(all(item[2] == "udp" for item in seen), "指定 UDP 后不应发起 TCP 查询")

    with server(trimmed) as (endpoint, _):
        result = run("mail", "example.com", "-s", endpoint, *options)
    require("未能通过 TCP 复查" in result.stdout and "原因: " in result.stdout
            and "未发布 SPF 记录" not in result.stdout, result.stdout)


@case
def mail_and_query_accept_internationalized_names():
    """中文域名和中文句号转换为 xn-- 形式发出，终端同时展示 Unicode 形式。"""
    zone = healthy(IDN_ASCII)
    zone[(IDN_ASCII, A)] = [address("192.0.2.7")]
    with server(zone) as (endpoint, seen):
        result = run("mail", "例子。中国", "-s", endpoint, "--selector", "s1", "--no-guess")
        require(f"邮件体检: {IDN_ASCII}. (例子.中国.)" in result.stdout and "错误 0，警告 0" in result.stdout,
                result.stdout)
        require(seen[0] == (IDN_ASCII, MX, "udp") and (f"_dmarc.{IDN_ASCII}", TXT, "udp") in seen,
                f"发出的名称不是 ASCII 形式: {seen}")
        seen.clear()
        result = run("query", "例子.中国", "-s", endpoint)
        require(f"问题: {IDN_ASCII}. (例子.中国.) IN A" in result.stdout and "192.0.2.7" in result.stdout,
                result.stdout)
        require(seen == [(IDN_ASCII, A, "udp")], f"查询名称不符合预期: {seen}")
        seen.clear()
        result = run("interactive", stdin=f"server {endpoint}\n例子.中国\nexit\n")
        require(f"({'例子.中国.'})" in result.stdout and seen == [(IDN_ASCII, A, "udp")],
                f"交互模式没有按国际化域名查询: {result.stdout}\n{seen}")
        seen.clear()
        for name in ("例子-.中国", "例子..中国"):
            result = run("query", name, "-s", endpoint, expected=2)
            require("国际化域名无效" in result.stderr, result.stderr)
        require(not seen, f"无效国际化域名仍发出了查询: {seen}")


@case
def mail_invalid_arguments_do_not_use_the_network():
    """非法参数在发出任何查询前被拒绝。"""
    with plain.bind_socket(socket.SOCK_DGRAM) as udp:
        endpoint = plain.endpoint(udp)
        many = [option for index in range(17) for option in ("--selector", f"s{index}")]
        for arguments, message in (
                ((".",), "不能使用根名称"),
                (("192.0.2.1",), "DNS 查询名称无效"),
                (("under_score.example.com",), "DNS 查询名称无效"),
                (("example.com", "--selector", "bad..selector"), "第 1 个 --selector"),
                (("example.com", "--selector", "ok", "--selector", "."), "第 2 个 --selector"),
                (("example.com", *many), "最多可指定 16 个"),
                (("example.com", "-t", "MX"), "参数错误:"),
                (("example.com", "--no-guess", "--no-guess"), "参数错误:"),
                ((), "参数错误:")):
            result = run("mail", *arguments, "-s", endpoint, expected=2)
            require(message in result.stderr, f"{arguments}: {result.stderr}")
        readable, _, _ = select.select([udp], [], [], 0.05)
        require(not readable, "非法参数仍发出了 UDP 查询")


@case
def mail_runs_inside_interactive_session():
    """交互模式复用 mail 命令及其帮助。"""
    with server(healthy()) as (endpoint, _):
        result = run("interactive", stdin=f"server {endpoint}\nmail example.com --selector s1 --no-guess\nhelp mail\nexit\n")
    require("邮件体检: example.com." in result.stdout and "小结: 错误 0" in result.stdout, result.stdout)
    require("--selector" in result.stdout and "--no-guess" in result.stdout, "help mail 没有显示命令帮助")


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
