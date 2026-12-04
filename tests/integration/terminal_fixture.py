"""使用 Windows ConPTY 或 POSIX PTY 驱动真实终端，验证按键与控制信号。"""

import os
import subprocess
import sys
import threading
import time


class TerminalProcess:
    """创建独立伪终端，持续排空输出并在退出时回收进程和句柄。"""

    def __init__(self, executable):
        """启动无参数进程以同时验证终端自动进入交互模式。"""
        self.output = bytearray()
        self.process = None
        if os.name == "nt":
            self._windows_start(executable)
        else:
            import pty
            self.master, slave = pty.openpty()
            self.process = subprocess.Popen([sys.executable, str(__file__), str(executable)], stdin=slave, stdout=slave, stderr=slave,
                                            start_new_session=True)
            os.close(slave)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _windows_start(self, executable):
        """绑定 ConPTY 属性启动进程，不打开可见控制台窗口。"""
        import ctypes as c
        from ctypes import wintypes as w
        self.c = c
        self.k = c.WinDLL("kernel32", use_last_error=True)
        handle = w.HANDLE
        size = c.c_size_t

        class Coord(c.Structure):
            _fields_ = [("X", c.c_short), ("Y", c.c_short)]

        class Startup(c.Structure):
            _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                        ("x", w.DWORD), ("y", w.DWORD), ("xsize", w.DWORD), ("ysize", w.DWORD),
                        ("xchars", w.DWORD), ("ychars", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                        ("show", w.WORD), ("reserved_size", w.WORD), ("reserved_data", c.c_void_p),
                        ("stdin", handle), ("stdout", handle), ("stderr", handle)]

        class StartupEx(c.Structure):
            _fields_ = [("base", Startup), ("attributes", c.c_void_p)]

        class Process(c.Structure):
            _fields_ = [("process", handle), ("thread", handle), ("pid", w.DWORD), ("tid", w.DWORD)]

        self.k.CreatePipe.argtypes = [c.POINTER(handle), c.POINTER(handle), c.c_void_p, w.DWORD]
        self.k.CreatePseudoConsole.argtypes = [Coord, handle, handle, w.DWORD, c.POINTER(handle)]
        self.k.CreatePseudoConsole.restype = c.c_long
        self.k.ClosePseudoConsole.argtypes = [handle]
        self.k.CloseHandle.argtypes = [handle]
        self.k.InitializeProcThreadAttributeList.argtypes = [c.c_void_p, w.DWORD, w.DWORD, c.POINTER(size)]
        self.k.UpdateProcThreadAttribute.argtypes = [c.c_void_p, w.DWORD, size, c.c_void_p, size, c.c_void_p, c.c_void_p]
        self.k.DeleteProcThreadAttributeList.argtypes = [c.c_void_p]
        self.k.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p, w.BOOL, w.DWORD,
                                        c.c_void_p, w.LPCWSTR, c.POINTER(StartupEx), c.POINTER(Process)]
        self.k.ReadFile.argtypes = [handle, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
        self.k.WriteFile.argtypes = [handle, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
        self.k.WaitForSingleObject.argtypes = [handle, w.DWORD]
        self.k.WaitForSingleObject.restype = w.DWORD
        self.k.GetExitCodeProcess.argtypes = [handle, c.POINTER(w.DWORD)]
        self.k.TerminateProcess.argtypes = [handle, w.UINT]
        self.input = handle()
        self.read_handle = handle()
        input_read, output_write, self.console = handle(), handle(), handle()
        attributes = None
        try:
            if not self.k.CreatePipe(c.byref(input_read), c.byref(self.input), None, 0):
                raise c.WinError(c.get_last_error())
            if not self.k.CreatePipe(c.byref(self.read_handle), c.byref(output_write), None, 0):
                raise c.WinError(c.get_last_error())
            status = self.k.CreatePseudoConsole(Coord(100, 30), input_read, output_write, 0, c.byref(self.console))
            if status != 0:
                raise OSError(f"创建 ConPTY 失败: {status}")
            required = size()
            self.k.InitializeProcThreadAttributeList(None, 1, 0, c.byref(required))
            storage = c.create_string_buffer(required.value)
            attributes = c.cast(storage, c.c_void_p)
            if not self.k.InitializeProcThreadAttributeList(attributes, 1, 0, c.byref(required)):
                raise c.WinError(c.get_last_error())
            if not self.k.UpdateProcThreadAttribute(attributes, 0, 0x20016, self.console, c.sizeof(handle), None, None):
                raise c.WinError(c.get_last_error())
            startup = StartupEx()
            startup.base.cb = c.sizeof(startup)
            startup.attributes = attributes
            info = Process()
            # 子启动器以读写方式打开控制台设备，避免继承运行器重定向的标准流。
            launcher = sys.executable
            command = c.create_unicode_buffer(subprocess.list2cmdline([launcher, str(__file__), str(executable)]))
            if not self.k.CreateProcessW(launcher, command, None, None, False, 0x80000, None, None,
                                         c.byref(startup), c.byref(info)):
                raise c.WinError(c.get_last_error())
            self.process = info.process
            self.k.CloseHandle(info.thread)
        except BaseException:
            if self.console:
                self.k.ClosePseudoConsole(self.console)
            for item in (self.input, self.read_handle):
                if item:
                    self.k.CloseHandle(item)
            raise
        finally:
            if attributes:
                self.k.DeleteProcThreadAttributeList(attributes)
            for item in (input_read, output_write):
                if item:
                    self.k.CloseHandle(item)

    def _read(self):
        """持续排空终端输出，防止长查询输出堵塞 ConPTY。"""
        try:
            if os.name == "nt":
                buffer = self.c.create_string_buffer(8192)
                count = self.c.c_ulong()
                while self.k.ReadFile(self.read_handle, buffer, len(buffer), self.c.byref(count), None) and count.value:
                    self.output.extend(buffer.raw[:count.value])
            else:
                while True:
                    chunk = os.read(self.master, 8192)
                    if not chunk:
                        break
                    self.output.extend(chunk)
        except OSError:
            pass

    def send(self, text):
        """将 UTF-8 文本或终端控制序列写入伪终端。"""
        data = text.encode("utf-8")
        if os.name == "nt":
            written = self.c.c_ulong()
            if not self.k.WriteFile(self.input, data, len(data), self.c.byref(written), None) or written.value != len(data):
                raise self.c.WinError(self.c.get_last_error())
        else:
            os.write(self.master, data)

    def expect(self, text, start=0, timeout=5):
        """等待指定输出，超时给出自该检查点开始的完整终端记录。"""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            output = bytes(self.output[start:]).decode("utf-8", errors="replace")
            if text in output:
                return len(self.output)
            time.sleep(0.01)
        raise AssertionError(f"终端未输出 {text!r}: {bytes(self.output[start:]).decode('utf-8', errors='replace')}")

    def wait(self, timeout=5):
        """有界等待进程正常退出并返回退出码。"""
        if os.name != "nt":
            return self.process.wait(timeout)
        if self.k.WaitForSingleObject(self.process, int(timeout * 1000)) != 0:
            raise TimeoutError("终端程序未退出")
        code = self.c.c_ulong()
        self.k.GetExitCodeProcess(self.process, self.c.byref(code))
        return code.value

    def __enter__(self):
        """返回终端测试会话。"""
        return self

    def __exit__(self, *_):
        """回收终端、进程与输出线程，即使用例失败也不遗留后台进程。"""
        if os.name == "nt":
            if self.k.WaitForSingleObject(self.process, 0) != 0:
                self.k.TerminateProcess(self.process, 3)
                self.k.WaitForSingleObject(self.process, 2000)
            self.k.ClosePseudoConsole(self.console)
            self.k.CloseHandle(self.input)
            self.reader.join(2)
            self.k.CloseHandle(self.read_handle)
            self.k.CloseHandle(self.process)
        else:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(2)
            os.close(self.master)
            self.reader.join(2)


if __name__ == "__main__":
    if os.name != "nt":
        import fcntl
        import termios
        # setsid 后显式取得控制终端，保证查询期间 Ctrl+C 发给该子进程组。
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        os.execv(sys.argv[1], [sys.argv[1]])
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGBREAK, signal.SIG_IGN)
    # 同一 ConPTY 中打开真正的控制台句柄，子进程可读控制台模式并处理 Unicode。
    terminal_input = os.open("CONIN$", os.O_RDWR)
    terminal_output = os.open("CONOUT$", os.O_RDWR)
    try:
        sys.exit(subprocess.call([sys.argv[1]], stdin=terminal_input, stdout=terminal_output, stderr=terminal_output))
    finally:
        os.close(terminal_input)
        os.close(terminal_output)
