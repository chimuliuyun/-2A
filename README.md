# 软件与系统安全 · 实验 2A：栈溢出与 ROP 利用

用 pwntools 在 32 位与 64 位 Linux 上复现栈溢出与 ROP 的五种典型利用：`ret2text`、`ret2shellcode`、`ret2syscall`、`ret2libc1`，以及中级题 **HITCON level5**（`ret2csu`）。五个目标程序均为关闭 PIE、没有 Canary 的靶机程序，最终都返回 `uid=1000(water)` 的 shell。

## 目录结构

```
.
├── 01_ret2text/
│   ├── ret2text            目标程序（32 位 ELF）
│   ├── ret2text.c          源码
│   └── exp1.py             利用脚本
├── 02_ret2shellcode/
│   ├── ret2shellcode
│   ├── ret2shellcode.c
│   └── exp2.py
├── 03_ret2syscall/
│   ├── rop
│   ├── rop.c
│   └── exp3.py
├── 04_ret2libc1/
│   ├── ret2libc1
│   ├── ret2libc1.c
│   └── exp4.py
└── 05_level5/
    ├── level5              目标程序（64 位 ELF）
    ├── level5.c
    └── exp5.py
```

每个题目文件夹内放三样东西：编译好的 ELF、对应的 C 源码、可直接运行的 pwntools 脚本。

## 环境

| 项目 | 版本 |
| --- | --- |
| 系统 | CentOS 7.9 x86_64（VMware 虚拟机） |
| 内核 / libc | Linux 3.10 / glibc 2.17 |
| 调试 | gdb 7.6（未装 peda，用 `info proc mappings` 代替 `vmmap`） |
| 利用 | pwntools 4.9.0、Python 3.6.9 |
| 工具 | gcc、objdump、ROPgadget、checksec |

32 位程序需要额外的运行时：

```bash
yum -y install glibc-devel.i686 libgcc.i686
pip3 install pwntools==4.9.0
```

## 题目一览

| # | 题目 | 架构 | 保护关键项 | 偏移 | 关键地址 | 利用方式 |
| --- | --- | --- | --- | --- | --- | --- |
| 01 | ret2text | i386 | NX 开 / 无 PIE | 112 | `0x0804863a` | 跳入程序已有的 `system("/bin/sh")` 调用序列 |
| 02 | ret2shellcode | i386 | NX 关 / RWX | 112 | `buf2 = 0x0804a080` | shellcode 写入 `.bss` 后跳转执行 |
| 03 | ret2syscall | i386 | NX 开 / 无 PIE | 112 | `0x080bb196` / `0x0806eb90` / `0x08049421` / `0x080be408` | ROP 拼 `execve("/bin/sh", 0, 0)` + `int 0x80` |
| 04 | ret2libc1 | i386 | NX 开 / 无 PIE | 112 | `system@plt = 0x08048460`、`/bin/sh = 0x08048720` | 拼 `system("/bin/sh")` |
| 05 | level5 | amd64 | NX 开 / 无 PIE | 136 | csu `0x400600` / `0x40061a` | `write` 泄漏 libc → `read` 写 `.bss` → `execve` |

五题的偏移都用 `pwn cyclic` 定位，随后用 `gdb` 复核。32 位题的缓冲区是 `char buf[100]`，编译器按栈对齐把帧开到 `0x70`，所以偏移是 112 而不是 100；level5 是 `0x80` 缓冲区加 8 字节保存的 `rbp`，即 136。

## 快速开始

```bash
git clone <repo>
cd <repo>

# 以第一题为例
cd 01_ret2text
checksec ./ret2text
python3 exp1.py     # 出现 $ 后执行 id、whoami
```

其余四题把目录和脚本名换掉即可：`python3 exp2.py` … `python3 exp5.py`。

几点注意：

- 脚本用 `process('./xxx')` 以相对路径启动程序，**必须在对应题目目录内运行**；如果仓库是在 Windows 上提交的，克隆后 ELF 可能丢失可执行位，先 `chmod +x 0*/*` 再运行。
- **ret2shellcode 需要关闭 SELinux**，否则可写页上的执行会被拦截：`setenforce 0`。
- 五个程序都没有开启 PIE，脚本里的地址是固定值；换到其他发行版或重新编译后，`system@plt`、`buf2`、gadget 的地址都可能变化，需要重新用 `objdump` / `ROPgadget` 确认。

## 各题要点

### 01 ret2text

程序里已经有 `system("/bin/sh")`。`objdump -d -M intel ./ret2text | grep -B2 'system@plt'` 可以看到：

```asm
 804863a: mov DWORD PTR [esp],0x8048760   ; "/bin/sh"
 8048641: call 8048490 <system@plt>
```

应跳到压参数的那条（`0x0804863a`），而不是 `call` 本身——否则 `[esp]` 上是返回地址之后的 4 字节，`system` 的参数变成垃圾值。

### 02 ret2shellcode

`checksec` 显示 NX disabled 且有 RWX 段。`buf2` 是全局数组（`0x0804a080`），程序把 `gets` 读到的前 100 字节 `strncpy` 进去；把 `shellcraft.sh()` 放在输入开头，返回地址指向 `buf2` 即可执行。用 `grep rwx /proc/$(pgrep -n ret2shellcode)/maps` 可以确认该页带执行权限。

### 03 ret2syscall

既没有 `system` 也没有可执行段，只能拼系统调用：`eax=11`、`ebx=&"/bin/sh"`、`ecx=0`、`edx=0`，最后 `int 0x80`。注意 `pop edx ; pop ecx ; pop ebx` 的弹出顺序与参数的自然顺序相反，写反是本题最常见的失败原因。

### 04 ret2libc1

没有直接调用 `system` 的代码路径，但 PLT 里有 `system`、只读数据里有 `/bin/sh`。按 cdecl 约定依次放 `system@plt`、假返回地址 `0xdeadbeef`、参数 `0x08048720`。漏掉那 4 字节假返回地址会导致参数错位。

### 05 level5（ret2csu）

64 位、参数走寄存器、没有 `system` 也没有 `syscall` 指令。利用 `__libc_csu_init` 里编译器自动生成的两段代码：

```asm
 400600: mov rdx,r13 ; mov rsi,r14 ; mov edi,r15d ; call [r12+rbx*8]
 40060d: add rbx,1 ; cmp rbx,rbp ; jnz 400600
 400616: add rsp,8
 40061a: pop rbx ; pop rbp ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret
```

令 `rbx=0`、`rbp=1` 让循环只走一次，`r12` 放函数指针地址（如 `write_got`），`r13→rdx`、`r14→rsi`、`r15d→edi`。整条链由三次调用组成，每次调用后返回 `main` 换取下一轮输入：

1. `write(1, write_got, 8)` 泄漏 `write` 真实地址，减去 libc 偏移得到基址；
2. `read(0, bss, 16)` 把 `execve` 地址与 `/bin/sh` 写入 `.bss`；
3. `execve(bss+8, 0, 0)` 拿到 shell。

几个容易踩的坑：`read` 等待数据时必须用 `send` 而不是 `sendline`；泄漏要用 `recvn(8)` 精确取 8 字节再 `recvuntil`；每次调用的 `last` 必须是 `main`；`csu_front` 之后要补 `0x38` 字节（`add rsp,8` 加 6 个 `pop`）。

## 结果

| 题目 | 验证方式 | 结果 |
| --- | --- | --- |
| ret2text | `id` / `whoami` | `uid=1000(water)` / `water` |
| ret2shellcode | 同上 | `uid=1000(water)` / `water` |
| ret2syscall | 同上 | `uid=1000(water)` / `water` |
| ret2libc1 | 出现 `RET2LIBC >_<` 后 `id` | `uid=1000(water)` |
| level5 | 同上 | `uid=1000(water)` / `water` |

拿到的是 `water` 用户的 shell，不是 root——这符合预期：栈溢出只继承了靶机进程的权限。

## 相关材料

完整的分析、地址推导过程与运行截图见课程提交包中的实验报告（`*_report.pdf`），演示录屏为 `*_play.mp4`。本仓库只保留可复现的源码与利用脚本。

## 参考

- [CTF-Wiki · 基本 ROP](https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/basic-rop/)
- [CTF-Wiki · 中级 ROP](https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/medium-rop/)
- [pwntools 文档](https://docs.pwntools.com/)
- 《软件与系统安全》实验 2A & 2B 讲解，2026

## 声明

仓库中的目标程序是课程与 CTF-Wiki 提供的、**故意留有漏洞**的靶机程序，仅用于在隔离环境中学习栈溢出与 ROP 原理。请勿将相关技术用于任何未授权的目标。
