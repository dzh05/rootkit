# Kernel Module Makefile - 多模块开发
#
# 约定：
#   - 每个功能模块：<name>.c 编译为 <name>.ko，在 MODULES 中列出即可。
#   - 若某模块由多个 .c 组成：在下方用 <name>-objs := a.o b.o 声明。

# ========== 模块列表：新增功能时在这里加名字（对应 <name>.c）==========
MODULES := rootkit simple_kprobe file_hide setuid_backdoor

# 多源文件模块示例（取消注释并修改后使用）：
# rootkit-objs := rootkit.o file_hide.o

# 由 MODULES 生成 obj-m
obj-m := $(addsuffix .o, $(MODULES))

# 内核构建目录与当前目录
KDIR := /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

# 默认模块（make load 时未指定 MODULE= 时使用）
DEFAULT_MODULE ?= rootkit

# ---------- 构建 ----------
all:
	@echo "Building modules: $(MODULES)"
	$(MAKE) -C $(KDIR) M=$(PWD) modules

# 只编译某一个模块，例如: make rootkit
$(MODULES):
	@echo "Building module: $@"
	$(MAKE) -C $(KDIR) M=$(PWD) $@.ko

clean:
	@echo "Cleaning build files..."
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f Module.symvers modules.order

# ---------- 加载/卸载（可指定模块）----------
# 用法: make load [MODULE=rootkit]  不写 MODULE 则用 DEFAULT_MODULE
load:
	@M="$(or $(MODULE),$(DEFAULT_MODULE))"; \
	echo "Loading module: $$M"; \
	sudo insmod $$M.ko && echo "Loaded. Check: dmesg | tail"

unload:
	@M="$(or $(MODULE),$(DEFAULT_MODULE))"; \
	echo "Unloading module: $$M"; \
	sudo rmmod $$M && echo "Unloaded."

reload: unload load

# 加载/卸载当前 MODULES 列表中的全部模块（卸载顺序与列表相反）
load-all:
	@for m in $(MODULES); do \
		echo "Loading $$m..."; sudo insmod $$m.ko || true; \
	done

unload-all:
	@for m in $(shell echo $(MODULES) | tr ' ' '\n' | tac); do \
		echo "Unloading $$m..."; sudo rmmod $$m 2>/dev/null || true; \
	done

# ---------- 查看 ----------
log:
	@echo "Kernel log (last 25 lines):"
	@dmesg | tail -n 25

# 查看指定模块信息: make info [MODULE=rootkit]
info:
	@M="$(or $(MODULE),$(DEFAULT_MODULE))"; \
	echo "Module: $$M"; modinfo $$M.ko 2>/dev/null || echo "$$M.ko not found (run make first)"

# 检查 MODULES 中哪些已加载
status:
	@echo "Modules in MODULES: $(MODULES)"
	@for m in $(MODULES); do lsmod | grep -q "^$$m " && echo "  $$m: loaded" || echo "  $$m: not loaded"; done

help:
	@echo "Multi-module kernel build"
	@echo ""
	@echo "Modules (MODULES): $(MODULES)"
	@echo "Default module (load/unload): $(DEFAULT_MODULE)"
	@echo ""
	@echo "Build:"
	@echo "  make / make all   - Build all modules"
	@echo "  make <name>       - Build only <name>.ko (e.g. make rootkit)"
	@echo "  make clean        - Remove build artifacts"
	@echo ""
	@echo "Load/Unload (single module):"
	@echo "  make load [MODULE=rootkit]   - insmod (default: $(DEFAULT_MODULE))"
	@echo "  make unload [MODULE=rootkit] - rmmod"
	@echo "  make reload [MODULE=rootkit] - rmmod + insmod"
	@echo ""
	@echo "Load/Unload (all modules):"
	@echo "  make load-all     - insmod all in MODULES"
	@echo "  make unload-all   - rmmod all (reverse order)"
	@echo ""
	@echo "Info:"
	@echo "  make log [N=25]   - dmesg | tail (use: make log N=50)"
	@echo "  make info [MODULE=rootkit]"
	@echo "  make status       - which of MODULES are loaded"
	@echo ""
	@echo "Add a new module: add <name> to MODULES and create <name>.c"

.PHONY: all clean load unload reload load-all unload-all log info status help $(MODULES)
