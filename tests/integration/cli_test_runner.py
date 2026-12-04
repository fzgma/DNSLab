"""统一离线 CLI 套件入口，保留单案例调试和逐案例失败诊断。"""

import argparse
from contextlib import nullcontext
from pathlib import Path
import sys
import traceback

sys.dont_write_bytecode = True


class ChineseArgumentParser(argparse.ArgumentParser):
    """统一测试入口的中文用法与错误信息。"""

    def format_usage(self):
        """本地化用法提示。"""
        return super().format_usage().replace("usage: ", "用法: ", 1)

    def format_help(self):
        """本地化完整帮助。"""
        return super().format_help().replace("usage: ", "用法: ", 1)

    def error(self, message):
        """用稳定中文错误替代 argparse 内置英文。"""
        self.print_usage(sys.stderr)
        self.exit(2, "参数错误: 请指定 --executable 并选择 --all 或 --case；可用 --help 查看用法。\n")


def run_suite(module, context=nullcontext):
    """运行全部或单个已登记案例，失败后继续收集诊断，套件资源只创建一次。"""
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    parser = ChineseArgumentParser(description=module.__doc__)
    parser.add_argument("--list-cases", action="store_true", help="列出逻辑案例")
    parser.add_argument("--executable", type=Path, help="待验证程序")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--case", choices=sorted(module.CASES), help="运行单个案例")
    selection.add_argument("--all", action="store_true", help="运行整个套件")
    args = parser.parse_args()
    if args.list_cases:
        print("\n".join(sorted(module.CASES)))
        return 0
    if args.executable is None or not (args.all or args.case):
        parser.error("缺少程序或案例选择")
    module.EXECUTABLE = args.executable.resolve()
    if not module.EXECUTABLE.is_file():
        parser.error("程序不存在")
    selected = sorted(module.CASES) if args.all else [args.case]
    if not selected:
        parser.error("套件没有登记案例")
    failures = []
    try:
        with context():
            for name in selected:
                print(f"运行 {name}", flush=True)
                try:
                    module.CASES[name]()
                except Exception:
                    failures.append(name)
                    print(f"失败 {name}", file=sys.stderr, flush=True)
                    traceback.print_exc()
                else:
                    print(f"通过 {name}", flush=True)
    except Exception:
        traceback.print_exc()
        return 1
    print(f"逻辑案例 {len(selected)} 项，通过 {len(selected) - len(failures)} 项，失败 {len(failures)} 项。")
    return 1 if failures else 0
