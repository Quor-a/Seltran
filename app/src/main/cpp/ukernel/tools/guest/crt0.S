	.text
	.globl	_start
	.type	_start, %function
_start:
	mov	x0, sp
	bl	__uk_start
	brk	#0
	.size	_start, .-_start
	.section	.note.GNU-stack,"",%progbits
