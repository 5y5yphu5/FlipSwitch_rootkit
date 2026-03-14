
MODULE_NAME := flipswitch


obj-m := $(MODULE_NAME).o

$(MODULE_NAME)-y := src/core.o src/scanner.o src/hooks.o

ccflags-y := -I$(src)/include

all:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean