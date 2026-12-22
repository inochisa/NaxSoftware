TOOLCHAIN_PREFIX ?= riscv64-elf
CC := $(TOOLCHAIN_PREFIX)-gcc
OBJCOPY := $(TOOLCHAIN_PREFIX)-objcopy
OBJDUMP := $(TOOLCHAIN_PREFIX)-objdump
SPIKE ?= ../../../riscv-isa-sim/build/spike

SUITE ?= dirtygen
PERF_WP_BACKEND ?= wp-dirty
PERF_WP_BACKEND_ID_wp-dirty := 0
PERF_WP_BACKEND_ID_shdlt := 1
PERF_WP_BACKEND_ID := $(PERF_WP_BACKEND_ID_$(PERF_WP_BACKEND))

PERF_MC_HARTS ?= 1
PERF_MC_WORKLOAD ?= private-strong
PERF_MC_BASELINE ?= 0
PERF_MC_ACCESS ?= 0
PERF_MC_WORKLOAD_ID_private-strong := 0
PERF_MC_WORKLOAD_ID_private-weak := 1
PERF_MC_WORKLOAD_ID_same-pte := 2
ifneq ($(filter perf-mc-wp-epoch-v2-measurement,$(SUITE) $(MAKECMDGOALS)),)
PERF_MC_WORKLOAD_ID_repeat-private := 4
PERF_MC_WORKLOAD_ID_repeat-shared := 5
endif
ifeq ($(PERF_MC_ACCESS),1)
PERF_MC_WORKLOAD_ID_unique-private := 6
PERF_MC_WORKLOAD_ID_unique-shared := 7
endif
PERF_MC_WORKLOAD_ID := $(PERF_MC_WORKLOAD_ID_$(PERF_MC_WORKLOAD))

ifeq ($(PERF_MC_ACCESS),1)
ifeq ($(filter perf-mc-wp-epoch-v2-measurement,$(SUITE) $(MAKECMDGOALS)),)
$(error PERF_MC_ACCESS requires perf-mc-wp-epoch-v2-measurement)
endif
ifneq ($(words $(PERF_MC_WORKLOAD_ID)),1)
$(error PERF_MC_ACCESS requires one workload)
endif
ifeq ($(filter 0 1,$(PERF_WP_BACKEND_ID)),)
$(error PERF_MC_ACCESS requires wp-dirty or shdlt)
endif
ifeq ($(filter 1 2 4,$(PERF_MC_HARTS)),)
$(error PERF_MC_HARTS must be 1, 2, or 4)
endif
ifeq ($(filter 4 5 6 7,$(PERF_MC_WORKLOAD_ID)),)
$(error PERF_MC_ACCESS requires repeat-private/shared or unique-private/shared)
endif
# H1 has one physical selection per pattern, independent of its display label.
MC_ACCESS_ID := $(PERF_MC_WORKLOAD_ID)
ifeq ($(PERF_MC_HARTS),1)
MC_ACCESS_ID := $(if $(filter 4 5,$(PERF_MC_WORKLOAD_ID)),4,6)
endif
MC_ACCESS_NAME := $(if $(filter 6 7,$(MC_ACCESS_ID)),unique,repeat)-$(if $(filter 4 6,$(MC_ACCESS_ID)),private,shared)
ifneq ($(filter 6 7,$(MC_ACCESS_ID)),)
MC_ACCESS_PARAMETER := PERF_MC_UNIQUE_PAGES
else
MC_ACCESS_PARAMETER := PERF_MC_REPEAT_OPERATIONS
endif
MC_ACCESS_VALUE := $($(MC_ACCESS_PARAMETER))
ifneq ($(words $(MC_ACCESS_VALUE)),1)
$(error $(MC_ACCESS_PARAMETER) requires one per-hart value)
endif
ifeq ($(filter 1 2 4 8 16 32 64,$(MC_ACCESS_VALUE)),)
$(error $(MC_ACCESS_PARAMETER) must be 1, 2, 4, 8, 16, 32, or 64 for MC ACCESS)
endif
else ifneq ($(PERF_MC_ACCESS),0)
$(error PERF_MC_ACCESS must be 0 or 1)
endif
ifneq ($(strip $(PERF_MC_UNIQUE_PAGES)),)
ifeq ($(filter 6 7,$(MC_ACCESS_ID)),)
$(error PERF_MC_UNIQUE_PAGES requires an MC access UNIQUE selection)
endif
endif

RANDOM_PATTERN ?= uniform_random
RANDOM_WORKLOAD_SEED ?= 2
RANDOM_INPUT_ROOT ?= $(shell python3 tools/shared/input_files.py random.phase1)
RANDOM_INPUT_DIR := $(RANDOM_INPUT_ROOT)/$(RANDOM_PATTERN)-ws$(RANDOM_WORKLOAD_SEED)
RANDOM_SEQUENCE_BIN := $(RANDOM_INPUT_DIR)/page_ids.bin

ifeq ($(SUITE),phase1)
BUILD_DIR ?= build/phase1
IMAGE_NAME := dirtygen_phase1
SUITE_CPPFLAGS := -DDIRTYGEN_PHASE1
C_SOURCES := \
  src/phase1.c \
  src/page_table.c
else ifeq ($(SUITE),phase6)
BUILD_DIR ?= build/phase6
IMAGE_NAME := dirtygen_phase6
SUITE_CPPFLAGS := -DDIRTYGEN_PHASE6
C_SOURCES := \
  src/phase6.c \
  src/page_table.c
else ifeq ($(SUITE),phase6-level)
BUILD_DIR ?= build/phase6-level
IMAGE_NAME := dirtygen_phase6_level
SUITE_CPPFLAGS := -DDIRTYGEN_PHASE6 -DDIRTYGEN_PHASE6_LEVEL
C_SOURCES := \
  src/phase6.c \
  src/page_table.c
else ifeq ($(SUITE),perf)
BUILD_DIR ?= build/perf
IMAGE_NAME := dirtygen_perf
PERF_CONFIG_MASK ?= 0xffffffff
SUITE_CPPFLAGS := -DDIRTYGEN_PERF \
                  -DDIRTYGEN_PERF_CONFIG_MASK=$(PERF_CONFIG_MASK)
ifneq ($(strip $(PERF_ISOLATED_CONFIG)),)
ifneq ($(strip $(PERF_SCHEDULE_ID)),)
$(error PERF_ISOLATED_CONFIG and PERF_SCHEDULE_ID are mutually exclusive)
endif
SUITE_CPPFLAGS += -DDIRTYGEN_PERF_ISOLATED
endif
ifneq ($(strip $(PERF_SCHEDULE_ID)),)
SUITE_CPPFLAGS += -DDIRTYGEN_PERF_SCHEDULE_ID=$(PERF_SCHEDULE_ID)
endif
C_SOURCES := \
  src/dirtygen_perf.c \
  src/dirty_log_check.c \
  src/page_table.c
ifneq ($(strip $(PERF_ISOLATED_CONFIG)),)
C_SOURCES += src/dirtygen_perf_selection.c
endif
else ifeq ($(SUITE),perf-wp-no-tracking)
BUILD_DIR ?= build/perf-wp-no-tracking-v1-unique-p1
IMAGE_NAME := dirtygen_perf_wp_no_tracking
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_ISOLATED \
                  -DDIRTYGEN_PERF_NO_TRACKING
C_SOURCES := \
  src/dirtygen_perf.c \
  src/dirtygen_perf_selection.c \
  src/dirty_log_check.c \
  src/page_table.c
else ifeq ($(SUITE),perf-wp-epoch)
BUILD_DIR ?= build/perf-wp-epoch-v1-unique-p1-wp-dirty
IMAGE_NAME := dirtygen_perf_wp_epoch
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_PATTERN=$(PERF_EPOCH_PATTERN_ID) \
                  -DDIRTYGEN_PERF_WP_PAGES=$(PERF_EPOCH_PAGES) \
                  -DDIRTYGEN_PERF_WP_OPERATIONS=$(PERF_EPOCH_OPERATIONS) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
C_SOURCES := \
  src/dirtygen_perf_wp_epoch.c \
  src/dirtygen_perf_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/page_table.c
else ifeq ($(SUITE),perf-wp-epoch-v2)
BUILD_DIR ?= build/perf-wp-epoch-v2-unique-p1-wp-dirty
IMAGE_NAME := dirtygen_perf_wp_epoch_v2
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_PATTERN=$(PERF_EPOCH_PATTERN_ID) \
                  -DDIRTYGEN_PERF_WP_PAGES=$(PERF_EPOCH_PAGES) \
                  -DDIRTYGEN_PERF_WP_OPERATIONS=$(PERF_EPOCH_OPERATIONS) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
C_SOURCES := \
  src/dirtygen_perf_wp_epoch.c \
  src/dirtygen_perf_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c \
  src/page_table.c
else ifeq ($(SUITE),perf-wp-epoch-v2-measurement)
BUILD_DIR ?= build/perf-wp-epoch-v2-measurement-unique-p1-wp-dirty
IMAGE_NAME := dirtygen_perf_wp_epoch_v2_measurement
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_MEASUREMENT \
                  -DDIRTYGEN_PERF_WP_PATTERN=$(PERF_EPOCH_PATTERN_ID) \
                  -DDIRTYGEN_PERF_WP_PAGES=$(PERF_EPOCH_PAGES) \
                  -DDIRTYGEN_PERF_WP_OPERATIONS=$(PERF_EPOCH_OPERATIONS) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
C_SOURCES := \
  src/dirtygen_perf_wp_epoch.c \
  src/dirtygen_perf_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c \
  src/page_table.c
else ifeq ($(SUITE),perf-wp-epoch-v2-measurement-rearm-opt)
BUILD_DIR ?= build/perf-wp-epoch-v2-measurement-rearm-opt-unique-p1-wp-dirty
IMAGE_NAME := dirtygen_perf_wp_epoch_v2_measurement_rearm_opt
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_MEASUREMENT \
                  -DDIRTYGEN_PERF_WP_REARM_OPTIMIZED \
                  -DDIRTYGEN_PERF_WP_PATTERN=$(PERF_EPOCH_PATTERN_ID) \
                  -DDIRTYGEN_PERF_WP_PAGES=$(PERF_EPOCH_PAGES) \
                  -DDIRTYGEN_PERF_WP_OPERATIONS=$(PERF_EPOCH_OPERATIONS) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
C_SOURCES := \
  src/dirtygen_perf_wp_epoch.c \
  src/dirtygen_perf_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c \
  src/page_table.c
else ifeq ($(SUITE),perf-wp-random-epoch)
BUILD_DIR ?= build/perf-wp-random-epoch-v1-$(RANDOM_PATTERN)-ws$(RANDOM_WORKLOAD_SEED)-$(PERF_WP_BACKEND)
IMAGE_NAME := dirtygen_perf_wp_random_epoch
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_LDFLAGS := -Wl,--section-start=.data=0x80004000
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_MEASUREMENT \
                  -DDIRTYGEN_PERF_WP_REARM_OPTIMIZED \
                  -DDIRTYGEN_PERF_RANDOM \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID) \
                  -DDIRTYGEN_RANDOM_SEQUENCE_BIN='"$(abspath $(RANDOM_SEQUENCE_BIN))"' \
                  -I$(BUILD_DIR)
C_SOURCES := \
  src/dirtygen_perf_wp_epoch.c \
  src/dirtygen_perf_random_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c \
  src/page_table.c
else ifeq ($(SUITE),perf-wp-random-no-tracking)
BUILD_DIR ?= build/perf-wp-random-no-tracking-v1-$(RANDOM_PATTERN)-ws$(RANDOM_WORKLOAD_SEED)
IMAGE_NAME := dirtygen_perf_wp_random_no_tracking
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_LDFLAGS := -Wl,--section-start=.data=0x80004000
SUITE_CPPFLAGS := -DDIRTYGEN_PERF -DDIRTYGEN_PERF_ISOLATED \
                  -DDIRTYGEN_PERF_NO_TRACKING \
                  -DDIRTYGEN_PERF_RANDOM \
                  -DDIRTYGEN_PERF_RANDOM_REFERENCE \
                  -DDIRTYGEN_RANDOM_SEQUENCE_BIN='"$(abspath $(RANDOM_SEQUENCE_BIN))"' \
                  -I$(BUILD_DIR)
C_SOURCES := \
  src/dirtygen_perf.c \
  src/dirtygen_perf_random_selection.c \
  src/dirty_log_check.c \
  src/page_table.c
else ifeq ($(SUITE),perf-mc)
BUILD_DIR ?= build/perf-mc-v2-h1-private-strong-b0
IMAGE_NAME := dirtygen_perf_mc
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
LINKER_SCRIPT := linker_perf_mc.ld
C_SOURCES := \
  src/dirtygen_perf_mc.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_selection.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_guest.S
else ifeq ($(SUITE),perf-mc-wp-no-tracking)
BUILD_DIR ?= build/perf-mc-wp-no-tracking-v1-h1-private-strong
IMAGE_NAME := dirtygen_perf_mc_wp_no_tracking
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_NO_TRACKING
LINKER_SCRIPT := linker_perf_mc.ld
C_SOURCES := \
  src/dirtygen_perf_mc.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_selection.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_guest.S
else ifeq ($(SUITE),perf-mc-wp-epoch)
BUILD_DIR ?= build/perf-mc-wp-epoch-v1-h1-private-strong-wp-dirty
IMAGE_NAME := dirtygen_perf_mc_wp_epoch
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_WP_EPOCH \
                  -DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) \
                  -DDIRTYGEN_PERF_MC_WORKLOAD=$(PERF_MC_WORKLOAD_ID) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
LINKER_SCRIPT := linker_perf_mc_wp.ld
C_SOURCES := \
  src/dirtygen_perf_mc_wp_epoch.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_guest.S
else ifeq ($(SUITE),perf-mc-wp-epoch-v2)
BUILD_DIR ?= build/perf-mc-wp-epoch-v2-h1-private-strong-wp-dirty
IMAGE_NAME := dirtygen_perf_mc_wp_epoch_v2
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) \
                  -DDIRTYGEN_PERF_MC_WORKLOAD=$(PERF_MC_WORKLOAD_ID) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
LINKER_SCRIPT := linker_perf_mc_wp.ld
C_SOURCES := \
  src/dirtygen_perf_mc_wp_epoch.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_guest.S
else ifeq ($(SUITE),perf-mc-random)
BUILD_DIR ?= build/mc-random-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD)-m$(RANDOM_PAGES)-ws$(RANDOM_WORKLOAD_SEED)-$(PERF_WP_BACKEND)
IMAGE_NAME := dirtygen_perf_mc_random
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none -Wl,--section-start=.mc_random_input=0x80040000 \
                 -Wl,--section-start=.perf_mc_selection=0x80008240
LINKER_SCRIPT := linker_perf_mc_random.ld
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_RANDOM -DDIRTYGEN_PERF_MC_ACCESS \
                  -DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) -I$(BUILD_DIR)
ASM_SOURCES := src/dirtygen_perf_mc_startup.S src/dirtygen_perf_mc_guest.S
C_SOURCES := src/dirtygen_perf_mc_random.c src/dirtygen_perf_mc_page_table.c
ifeq ($(PERF_WP_BACKEND),no-tracking)
LINKER_SCRIPT += linker_perf_mc.ld
SUITE_CPPFLAGS += -DDIRTYGEN_PERF_MC_NO_TRACKING
C_SOURCES += src/dirtygen_perf_mc.c
else
ifeq ($(PERF_WP_BACKEND_ID),)
$(error perf-mc-random requires wp-dirty, shdlt or no-tracking)
endif
LINKER_SCRIPT += linker_perf_mc_wp.ld
SUITE_CPPFLAGS += -DDIRTYGEN_PERF_MC_WP_EPOCH -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_MEASUREMENT -DDIRTYGEN_PERF_WP_REARM_OPTIMIZED \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
C_SOURCES += src/dirtygen_perf_mc_wp_epoch.c src/dirtygen_epoch.c \
             src/dirtygen_wp_epoch.c src/dirtygen_wp_timing.c
endif
else ifeq ($(SUITE),perf-mc-wp-epoch-v2-measurement)
ifeq ($(PERF_MC_ACCESS),1)
BUILD_DIR ?= build/$(SUITE)-access-striped-h$(PERF_MC_HARTS)-$(MC_ACCESS_NAME)-$(if $(filter 6 7,$(MC_ACCESS_ID)),p,r)$(MC_ACCESS_VALUE)-$(if $(filter 0,$(PERF_WP_BACKEND_ID)),wp-dirty,shdlt)
else ifneq ($(filter 4 5,$(PERF_MC_WORKLOAD_ID)),)
BUILD_DIR ?= build/perf-mc-wp-epoch-v2-measurement-h$(PERF_MC_HARTS)-$(if $(filter 4,$(PERF_MC_WORKLOAD_ID)),repeat-private,repeat-shared)-r$(PERF_MC_REPEAT_OPERATIONS)-$(if $(filter 0,$(PERF_WP_BACKEND_ID)),wp-dirty,shdlt)
else
BUILD_DIR ?= build/perf-mc-wp-epoch-v2-measurement-h1-private-strong-wp-dirty
endif
IMAGE_NAME := dirtygen_perf_mc_wp_epoch_v2_measurement$(if $(MC_ACCESS_ID),_access)
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_MEASUREMENT \
                  -DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) \
                  -DDIRTYGEN_PERF_MC_WORKLOAD=$(if $(MC_ACCESS_ID),$(MC_ACCESS_ID),$(PERF_MC_WORKLOAD_ID)) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
ifeq ($(PERF_MC_ACCESS),1)
SUITE_CPPFLAGS += -DDIRTYGEN_PERF_MC_ACCESS -DDIRTYGEN_PERF_MC_ACCESS_OPERATIONS=$(MC_ACCESS_VALUE) \
                  -DDIRTYGEN_PERF_WP_REARM_OPTIMIZED
else ifneq ($(filter 4 5,$(PERF_MC_WORKLOAD_ID)),)
SUITE_CPPFLAGS += -DDIRTYGEN_PERF_MC_REPEAT \
                  -DDIRTYGEN_PERF_MC_REPEAT_OPERATIONS=$(PERF_MC_REPEAT_OPERATIONS)
endif
LINKER_SCRIPT := linker_perf_mc_wp.ld
C_SOURCES := \
  src/dirtygen_perf_mc_wp_epoch.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_guest.S
else ifeq ($(SUITE),perf-mc-wp-epoch-v2-measurement-rearm-opt)
BUILD_DIR ?= build/perf-mc-wp-epoch-v2-measurement-rearm-opt-h1-private-strong-wp-dirty
IMAGE_NAME := dirtygen_perf_mc_wp_epoch_v2_measurement_rearm_opt
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_WP_EPOCH \
                  -DDIRTYGEN_PERF_WP_TIMING_V2 \
                  -DDIRTYGEN_PERF_WP_MEASUREMENT \
                  -DDIRTYGEN_PERF_WP_REARM_OPTIMIZED \
                  -DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) \
                  -DDIRTYGEN_PERF_MC_WORKLOAD=$(PERF_MC_WORKLOAD_ID) \
                  -DDIRTYGEN_PERF_WP_BACKEND=$(PERF_WP_BACKEND_ID)
LINKER_SCRIPT := linker_perf_mc_wp.ld
C_SOURCES := \
  src/dirtygen_perf_mc_wp_epoch.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_wp_epoch_selection.c \
  src/dirtygen_epoch.c \
  src/dirtygen_wp_epoch.c \
  src/dirtygen_wp_timing.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_guest.S
else ifeq ($(SUITE),perf-mc-prefilled)
BUILD_DIR ?= build/perf-mc-v2-prefilled-h2-b2
IMAGE_NAME := dirtygen_perf_mc_prefilled
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_PERF_MC_PREFILLED
LINKER_SCRIPT := linker_perf_mc.ld
C_SOURCES := \
  src/dirtygen_perf_mc.c \
  src/dirtygen_perf_mc_page_table.c \
  src/dirtygen_perf_mc_prefilled_selection.c
ASM_SOURCES := \
  src/dirtygen_perf_mc_startup.S \
  src/dirtygen_perf_mc_prefilled_guest.S
else ifeq ($(SUITE),buffer-mc)
BUILD_DIR ?= build/buffer-mc-v1-h2-stale-d-full
IMAGE_NAME := dirtygen_buffer_mc
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DDIRTYGEN_BUFFER_MC_HARTS=$(BUFFER_MC_HARTS)
LINKER_SCRIPT := linker_buffer_mc.ld
C_SOURCES := \
  src/dirtygen_buffer_mc.c \
  src/dirtygen_buffer_mc_page_table.c
ASM_SOURCES := \
  src/dirtygen_buffer_mc_startup.S \
  src/dirtygen_buffer_mc_guest.S
else ifeq ($(SUITE),buffer-boundary)
BUILD_DIR ?= build/buffer-boundary-v1-h1
IMAGE_NAME := dirtygen_buffer_boundary_mc
ARCH_FLAGS := -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany
SUITE_COMMON_FLAGS := -mno-relax -fno-stack-protector
SUITE_LDFLAGS := -Wl,--build-id=none
SUITE_CPPFLAGS := -DBOUNDARY_MC_HARTS=$(BOUNDARY_MC_HARTS) \
                  -DBOUNDARY_MC_PROFILE=$(BOUNDARY_MC_PROFILE)
LINKER_SCRIPT := linker_buffer_boundary_mc.ld
C_SOURCES := \
  src/dirtygen_buffer_boundary_mc.c \
  src/dirtygen_buffer_boundary_mc_page_table.c
ASM_SOURCES := \
  src/dirtygen_buffer_boundary_mc_startup.S \
  src/dirtygen_buffer_boundary_mc_guest.S
else ifeq ($(SUITE),dirtygen)
BUILD_DIR ?= build
IMAGE_NAME := dirtygen
C_SOURCES := \
  src/dirtygen.c \
  src/dirty_log_check.c \
  src/dirty_log_random.c \
  src/page_table.c
else
$(error invalid SUITE)
endif

CASE_FIRST ?= 0
CASE_LIMIT ?= 32

ARCH_FLAGS ?= -march=rv64i_zicsr -mabi=lp64 -mcmodel=medany
CPPFLAGS := -Iinclude -Isrc \
            -DDIRTYGEN_CASE_FIRST=$(CASE_FIRST) \
            -DDIRTYGEN_CASE_LIMIT=$(CASE_LIMIT) \
            $(SUITE_CPPFLAGS)
COMMON_FLAGS := $(ARCH_FLAGS) -Os -ffreestanding -fno-builtin \
                -ffunction-sections -fdata-sections $(SUITE_COMMON_FLAGS)
CFLAGS := $(COMMON_FLAGS) -std=c11 -Wall -Wextra -Werror \
          -Wno-missing-field-initializers
ASFLAGS := $(COMMON_FLAGS)
LDFLAGS := $(ARCH_FLAGS) -nostdlib -nostartfiles -static \
           $(foreach script,$(or $(LINKER_SCRIPT),linker.ld),-Wl,-T,$(script)) \
           -Wl,-Map,$(BUILD_DIR)/dirtygen.map,--gc-sections \
           $(SUITE_LDFLAGS)

ASM_SOURCES ?= src/startup.S
OBJECTS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(C_SOURCES)) \
           $(patsubst src/%.S,$(BUILD_DIR)/%.o,$(ASM_SOURCES))
DEPS := $(OBJECTS:.o=.d)

.PHONY: all phase1 phase6 perf perf-rvls-smoke perf-isolated perf-wp-no-tracking perf-wp-epoch perf-wp-epoch-v2 perf-wp-epoch-v2-measurement perf-wp-epoch-v2-measurement-rearm-opt prepare-h1-random-inputs perf-wp-random-epoch perf-wp-random-no-tracking perf-mc perf-mc-wp-no-tracking perf-mc-wp-epoch perf-mc-wp-epoch-v2 perf-mc-wp-epoch-v2-measurement perf-mc-wp-epoch-v2-measurement-rearm-opt perf-mc-prefilled buffer-mc \
        buffer-boundary-h1 buffer-boundary-mc buffer-boundary-stress clean report \
        perf-report perf-mc-report \
        test-report test-phase1-report test-phase6-report test-shdlt-level-spike \
        test-perf-report test-perf-campaign test-perf-compare \
        test-perf-mc-report test-perf-mc-campaign test-perf-mc-compare \
        test-buffer-mc-report test-buffer-boundary-report test-epoch-common \
        test-wp-epoch-common test-wp-epoch-measurement test-wp-epoch-access test-wp-epoch-rearm-optimized test-wp-epoch-timing \
        test-wp-epoch-tools \
        test-no-tracking-tools test-wp-epoch-comparison \
        test-epoch-tools test-h1-random-tools test-perf

all: $(BUILD_DIR)/$(IMAGE_NAME).elf $(BUILD_DIR)/$(IMAGE_NAME).bin \
     $(BUILD_DIR)/$(IMAGE_NAME).asm

phase1:
	$(MAKE) SUITE=phase1 BUILD_DIR=build/phase1 all

phase6:
	$(MAKE) SUITE=phase6 BUILD_DIR=build/phase6 all

.PHONY: phase6-level
phase6-level:
	$(MAKE) SUITE=phase6-level BUILD_DIR=build/phase6-level all

test-shdlt-level-spike:
	@mkdir -p build/shdlt-level
	@set -eu; for item in 64-0 64-1 64-2 32-0 32-1; do \
		xlen=$${item%-*}; level=$${item#*-}; \
		if [ "$$xlen" = 64 ]; then abi=lp64; else abi=ilp32; fi; \
		$(CC) -march=rv$${xlen}iah_zicsr -mabi=$$abi -nostdlib -nostartfiles \
			-static -fno-pie -no-pie -Wl,--no-relax,--build-id=none \
			-Wl,-T,tests/isa/spike/link.ld -DLEVEL=$$level \
			tests/isa/spike/shdlt_level.S -o build/shdlt-level/rv$${xlen}-l$${level}.elf; \
		timeout 20 $(SPIKE) --isa=rv$${xlen}iah_zicsr_svadu_shdlt -m128 \
			build/shdlt-level/rv$${xlen}-l$${level}.elf; \
		echo "PASS rv$${xlen} level $$level"; \
	done
	@$(CC) -march=rv64iah_zicsr -mabi=lp64 -nostdlib -nostartfiles \
		-static -fno-pie -no-pie -Wl,--no-relax,--build-id=none \
		-Wl,-T,tests/isa/spike/link.ld -DLEVEL=0 -DNAPOT=1 \
		tests/isa/spike/shdlt_level.S -o build/shdlt-level/rv64-napot.elf
	@timeout 20 $(SPIKE) --isa=rv64iah_zicsr_svadu_svnapot_shdlt -m128 \
		build/shdlt-level/rv64-napot.elf
	@echo "PASS rv64 NAPOT"

perf:
	$(MAKE) SUITE=perf BUILD_DIR=build/perf \
		PERF_CONFIG_MASK=0xffffffff all

perf-rvls-smoke:
	$(MAKE) SUITE=perf BUILD_DIR=build/perf-rvls-smoke \
		PERF_CONFIG_MASK=0x0f0000f0 all

perf-isolated:
	@test -n "$(PERF_ISOLATED_CONFIG)" || { \
		echo "usage: make perf-isolated PERF_ISOLATED_CONFIG=0..31"; exit 2; }
	$(MAKE) SUITE=perf \
		BUILD_DIR=build/perf-isolated-c$(PERF_ISOLATED_CONFIG) \
		PERF_ISOLATED_CONFIG=$(PERF_ISOLATED_CONFIG) all

PERF_NO_TRACKING_CONFIG_unique_1 := 0
PERF_NO_TRACKING_CONFIG_unique_8 := 4
PERF_NO_TRACKING_CONFIG_unique_32 := 8
PERF_NO_TRACKING_CONFIG_unique_128 := 12
PERF_NO_TRACKING_CONFIG_repeat_1 := 16
PERF_NO_TRACKING_CONFIG_repeat_8 := 20
PERF_NO_TRACKING_CONFIG_repeat_128 := 24
PERF_NO_TRACKING_CONFIG_repeat_4096 := 28

perf-wp-no-tracking:
	@case "$(PERF_EPOCH_PATTERN):$(PERF_EPOCH_VALUE)" in \
		unique:1|unique:8|unique:32|unique:128|repeat:1|repeat:8|repeat:128|repeat:4096) ;; \
		*) echo "invalid PERF_EPOCH_PATTERN/PERF_EPOCH_VALUE combination"; exit 2;; esac
	$(MAKE) SUITE=perf-wp-no-tracking \
		BUILD_DIR=build/perf-wp-no-tracking-v1-$(PERF_EPOCH_PATTERN)-$(if $(filter unique,$(PERF_EPOCH_PATTERN)),p,o)$(PERF_EPOCH_VALUE) \
		PERF_ISOLATED_CONFIG=$(PERF_NO_TRACKING_CONFIG_$(PERF_EPOCH_PATTERN)_$(PERF_EPOCH_VALUE)) all

PERF_EPOCH_PATTERN ?= unique
PERF_EPOCH_VALUE ?= 1
PERF_EPOCH_PATTERN_ID_unique := 0
PERF_EPOCH_PATTERN_ID_repeat := 1
PERF_EPOCH_PATTERN_ID := $(PERF_EPOCH_PATTERN_ID_$(PERF_EPOCH_PATTERN))

perf-wp-epoch:
	@test -n "$(PERF_EPOCH_PATTERN_ID)" || { \
		echo "PERF_EPOCH_PATTERN must be unique or repeat"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	@case "$(PERF_EPOCH_PATTERN):$(PERF_EPOCH_VALUE)" in \
		unique:1|unique:8|unique:32|unique:128|repeat:1|repeat:8|repeat:128|repeat:4096) ;; \
		*) echo "invalid PERF_EPOCH_PATTERN/PERF_EPOCH_VALUE combination"; exit 2;; esac
	$(MAKE) SUITE=perf-wp-epoch \
		BUILD_DIR=build/perf-wp-epoch-v1-$(PERF_EPOCH_PATTERN)-$(if $(filter unique,$(PERF_EPOCH_PATTERN)),p,o)$(PERF_EPOCH_VALUE)-$(PERF_WP_BACKEND) \
		PERF_EPOCH_PATTERN_ID=$(PERF_EPOCH_PATTERN_ID) \
		PERF_EPOCH_PAGES=$(if $(filter unique,$(PERF_EPOCH_PATTERN)),$(PERF_EPOCH_VALUE),1) \
		PERF_EPOCH_OPERATIONS=$(PERF_EPOCH_VALUE) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-wp-epoch-v2:
	@test -n "$(PERF_EPOCH_PATTERN_ID)" || { \
		echo "PERF_EPOCH_PATTERN must be unique or repeat"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	@case "$(PERF_EPOCH_PATTERN):$(PERF_EPOCH_VALUE)" in \
		unique:1|unique:8|unique:32|unique:128|repeat:1|repeat:8|repeat:128|repeat:4096) ;; \
		*) echo "invalid PERF_EPOCH_PATTERN/PERF_EPOCH_VALUE combination"; exit 2;; esac
	$(MAKE) SUITE=perf-wp-epoch-v2 \
		BUILD_DIR=build/perf-wp-epoch-v2-$(PERF_EPOCH_PATTERN)-$(if $(filter unique,$(PERF_EPOCH_PATTERN)),p,o)$(PERF_EPOCH_VALUE)-$(PERF_WP_BACKEND) \
		PERF_EPOCH_PATTERN_ID=$(PERF_EPOCH_PATTERN_ID) \
		PERF_EPOCH_PAGES=$(if $(filter unique,$(PERF_EPOCH_PATTERN)),$(PERF_EPOCH_VALUE),1) \
		PERF_EPOCH_OPERATIONS=$(PERF_EPOCH_VALUE) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-wp-epoch-v2-measurement:
	@test -n "$(PERF_EPOCH_PATTERN_ID)" || { \
		echo "PERF_EPOCH_PATTERN must be unique or repeat"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	@case "$(PERF_EPOCH_PATTERN):$(PERF_EPOCH_VALUE)" in \
		unique:1|unique:8|unique:32|unique:128|repeat:1|repeat:8|repeat:128|repeat:4096) ;; \
		*) echo "invalid PERF_EPOCH_PATTERN/PERF_EPOCH_VALUE combination"; exit 2;; esac
	$(MAKE) SUITE=perf-wp-epoch-v2-measurement \
		BUILD_DIR=build/perf-wp-epoch-v2-measurement-$(PERF_EPOCH_PATTERN)-$(if $(filter unique,$(PERF_EPOCH_PATTERN)),p,o)$(PERF_EPOCH_VALUE)-$(PERF_WP_BACKEND) \
		PERF_EPOCH_PATTERN_ID=$(PERF_EPOCH_PATTERN_ID) \
		PERF_EPOCH_PAGES=$(if $(filter unique,$(PERF_EPOCH_PATTERN)),$(PERF_EPOCH_VALUE),1) \
		PERF_EPOCH_OPERATIONS=$(PERF_EPOCH_VALUE) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-wp-epoch-v2-measurement-rearm-opt:
	@test -n "$(PERF_EPOCH_PATTERN_ID)" || { \
		echo "PERF_EPOCH_PATTERN must be unique or repeat"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	@case "$(PERF_EPOCH_PATTERN):$(PERF_EPOCH_VALUE)" in \
		unique:1|unique:8|unique:32|unique:128|repeat:1|repeat:8|repeat:128|repeat:4096) ;; \
		*) echo "invalid PERF_EPOCH_PATTERN/PERF_EPOCH_VALUE combination"; exit 2;; esac
	$(MAKE) SUITE=perf-wp-epoch-v2-measurement-rearm-opt \
		BUILD_DIR=build/perf-wp-epoch-v2-measurement-rearm-opt-$(PERF_EPOCH_PATTERN)-$(if $(filter unique,$(PERF_EPOCH_PATTERN)),p,o)$(PERF_EPOCH_VALUE)-$(PERF_WP_BACKEND) \
		PERF_EPOCH_PATTERN_ID=$(PERF_EPOCH_PATTERN_ID) \
		PERF_EPOCH_PAGES=$(if $(filter unique,$(PERF_EPOCH_PATTERN)),$(PERF_EPOCH_VALUE),1) \
		PERF_EPOCH_OPERATIONS=$(PERF_EPOCH_VALUE) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

prepare-h1-random-inputs:
	@test -n "$(RANDOM_INPUT_PLAN)" || { echo "RANDOM_INPUT_PLAN is required"; exit 2; }
	@test ! -e "$(RANDOM_INPUT_ROOT)" || { \
		echo "refusing to overwrite $(RANDOM_INPUT_ROOT)"; exit 2; }
	mkdir -p $(dir $(RANDOM_INPUT_ROOT))
	python3 tools/inputs/h1_random_sequences.py \
		--inputs $(RANDOM_INPUT_PLAN) --output-root $(RANDOM_INPUT_ROOT)

perf-wp-random-epoch:
	@case "$(RANDOM_PATTERN)" in uniform_random|round_robin_burst|random_burst) ;; \
		*) echo "invalid RANDOM_PATTERN"; exit 2;; esac
	@case "$(RANDOM_WORKLOAD_SEED)" in 2|17|101) ;; \
		*) echo "invalid RANDOM_WORKLOAD_SEED"; exit 2;; esac
	@test -n "$(PERF_WP_BACKEND_ID)" || { echo "invalid PERF_WP_BACKEND"; exit 2; }
	$(MAKE) SUITE=perf-wp-random-epoch \
		RANDOM_PATTERN=$(RANDOM_PATTERN) RANDOM_WORKLOAD_SEED=$(RANDOM_WORKLOAD_SEED) \
		BUILD_DIR=build/perf-wp-random-epoch-v1-$(RANDOM_PATTERN)-ws$(RANDOM_WORKLOAD_SEED)-$(PERF_WP_BACKEND) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-wp-random-no-tracking:
	@case "$(RANDOM_PATTERN)" in uniform_random|round_robin_burst|random_burst) ;; \
		*) echo "invalid RANDOM_PATTERN"; exit 2;; esac
	@case "$(RANDOM_WORKLOAD_SEED)" in 2|17|101) ;; \
		*) echo "invalid RANDOM_WORKLOAD_SEED"; exit 2;; esac
	$(MAKE) SUITE=perf-wp-random-no-tracking \
		RANDOM_PATTERN=$(RANDOM_PATTERN) RANDOM_WORKLOAD_SEED=$(RANDOM_WORKLOAD_SEED) \
		BUILD_DIR=build/perf-wp-random-no-tracking-v1-$(RANDOM_PATTERN)-ws$(RANDOM_WORKLOAD_SEED) all

ifneq ($(filter 4 5,$(PERF_MC_WORKLOAD_ID)),)
ifneq ($(PERF_MC_ACCESS),1)
ifeq ($(filter perf-mc-wp-epoch-v2-measurement,$(SUITE) $(MAKECMDGOALS)),)
$(error MC REPEAT requires perf-mc-wp-epoch-v2-measurement)
endif
ifeq ($(filter 1 8 128 4096,$(PERF_MC_REPEAT_OPERATIONS)),)
$(error PERF_MC_REPEAT_OPERATIONS must be 1, 8, 128, or 4096)
endif
ifneq ($(words $(PERF_MC_REPEAT_OPERATIONS)),1)
$(error PERF_MC_REPEAT_OPERATIONS must be one operation count)
endif
endif
else ifneq ($(strip $(PERF_MC_REPEAT_OPERATIONS)),)
$(error PERF_MC_REPEAT_OPERATIONS requires repeat-private or repeat-shared)
endif

perf-mc:
	@case "$(PERF_MC_HARTS)" in 1|2|4) ;; *) \
		echo "PERF_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	@test -n "$(PERF_MC_WORKLOAD_ID)" || { \
		echo "PERF_MC_WORKLOAD must be private-strong, private-weak, or same-pte"; exit 2; }
	@case "$(PERF_MC_BASELINE)" in 0|1|2|3) ;; *) \
		echo "PERF_MC_BASELINE must be 0, 1, 2, or 3"; exit 2;; esac
	$(MAKE) SUITE=perf-mc \
		BUILD_DIR=build/perf-mc-v2-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD)-b$(PERF_MC_BASELINE) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_WORKLOAD_ID=$(PERF_MC_WORKLOAD_ID) \
		PERF_MC_BASELINE=$(PERF_MC_BASELINE) all

perf-mc-wp-no-tracking:
	@case "$(PERF_MC_HARTS)" in 1|2|4) ;; *) \
		echo "PERF_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	@test -n "$(PERF_MC_WORKLOAD_ID)" || { \
		echo "PERF_MC_WORKLOAD must be private-strong, private-weak, or same-pte"; exit 2; }
	$(MAKE) SUITE=perf-mc-wp-no-tracking \
		BUILD_DIR=build/perf-mc-wp-no-tracking-v1-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_WORKLOAD_ID=$(PERF_MC_WORKLOAD_ID) \
		PERF_MC_BASELINE=0 all

perf-mc-wp-epoch:
	@case "$(PERF_MC_HARTS)" in 1|2|4) ;; *) \
		echo "PERF_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	@test -n "$(PERF_MC_WORKLOAD_ID)" || { \
		echo "PERF_MC_WORKLOAD must be private-strong, private-weak, or same-pte"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	$(MAKE) SUITE=perf-mc-wp-epoch \
		BUILD_DIR=build/perf-mc-wp-epoch-v1-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD)-$(PERF_WP_BACKEND) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_WORKLOAD_ID=$(PERF_MC_WORKLOAD_ID) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-mc-wp-epoch-v2:
	@case "$(PERF_MC_HARTS)" in 1|2|4) ;; *) \
		echo "PERF_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	@test -n "$(PERF_MC_WORKLOAD_ID)" || { \
		echo "PERF_MC_WORKLOAD must be private-strong, private-weak, or same-pte"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	$(MAKE) SUITE=perf-mc-wp-epoch-v2 \
		BUILD_DIR=build/perf-mc-wp-epoch-v2-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD)-$(PERF_WP_BACKEND) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_WORKLOAD_ID=$(PERF_MC_WORKLOAD_ID) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-mc-wp-epoch-v2-measurement:
ifeq ($(PERF_MC_ACCESS),1)
	$(MAKE) SUITE=$@ all
else
	@case "$(PERF_MC_HARTS)" in 1|2|4) ;; *) \
		echo "PERF_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	@test -n "$(PERF_MC_WORKLOAD_ID)" || { \
		echo "PERF_MC_WORKLOAD must be private-strong, private-weak, same-pte, repeat-private, or repeat-shared"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	$(MAKE) SUITE=perf-mc-wp-epoch-v2-measurement \
		BUILD_DIR=build/perf-mc-wp-epoch-v2-measurement-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD)$(if $(filter 4 5,$(PERF_MC_WORKLOAD_ID)),-r$(PERF_MC_REPEAT_OPERATIONS))-$(PERF_WP_BACKEND) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_WORKLOAD_ID=$(PERF_MC_WORKLOAD_ID) \
		$(if $(filter 4 5,$(PERF_MC_WORKLOAD_ID)),PERF_MC_REPEAT_OPERATIONS=$(PERF_MC_REPEAT_OPERATIONS)) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all
endif

perf-mc-wp-epoch-v2-measurement-rearm-opt:
	@case "$(PERF_MC_HARTS)" in 1|2|4) ;; *) \
		echo "PERF_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	@test -n "$(PERF_MC_WORKLOAD_ID)" || { \
		echo "PERF_MC_WORKLOAD must be private-strong, private-weak, or same-pte"; exit 2; }
	@test -n "$(PERF_WP_BACKEND_ID)" || { \
		echo "PERF_WP_BACKEND must be wp-dirty or shdlt"; exit 2; }
	$(MAKE) SUITE=perf-mc-wp-epoch-v2-measurement-rearm-opt \
		BUILD_DIR=build/perf-mc-wp-epoch-v2-measurement-rearm-opt-h$(PERF_MC_HARTS)-$(PERF_MC_WORKLOAD)-$(PERF_WP_BACKEND) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_WORKLOAD_ID=$(PERF_MC_WORKLOAD_ID) \
		PERF_WP_BACKEND_ID=$(PERF_WP_BACKEND_ID) all

perf-mc-prefilled:
	@case "$(PERF_MC_HARTS)" in 2|4) ;; *) \
		echo "PERF_MC_HARTS must be 2 or 4 for prefilled SAME_PTE"; exit 2;; esac
	@case "$(PERF_MC_BASELINE)" in 2|3) ;; *) \
		echo "PERF_MC_BASELINE must be 2 or 3 for prefilled SAME_PTE"; exit 2;; esac
	$(MAKE) SUITE=perf-mc-prefilled \
		BUILD_DIR=build/perf-mc-v2-prefilled-h$(PERF_MC_HARTS)-b$(PERF_MC_BASELINE) \
		PERF_MC_HARTS=$(PERF_MC_HARTS) \
		PERF_MC_BASELINE=$(PERF_MC_BASELINE) all

BUFFER_MC_HARTS ?= 2

buffer-mc:
	@case "$(BUFFER_MC_HARTS)" in 2|4) ;; *) \
		echo "the Phase-4 minimal gate requires BUFFER_MC_HARTS=2 or 4"; exit 2;; esac
	$(MAKE) SUITE=buffer-mc \
		BUILD_DIR=build/buffer-mc-v1-h$(BUFFER_MC_HARTS)-stale-d-full \
		BUFFER_MC_HARTS=$(BUFFER_MC_HARTS) all

buffer-boundary-h1:
	$(MAKE) SUITE=buffer-boundary \
		BUILD_DIR=build/buffer-boundary-v1-h1 \
		BOUNDARY_MC_HARTS=1 BOUNDARY_MC_PROFILE=1 all

BOUNDARY_MC_HARTS ?= 2

buffer-boundary-mc:
	@case "$(BOUNDARY_MC_HARTS)" in 2|4) ;; *) \
		echo "BOUNDARY_MC_HARTS must be 2 or 4"; exit 2;; esac
	$(MAKE) SUITE=buffer-boundary \
		BUILD_DIR=build/buffer-boundary-v1-h$(BOUNDARY_MC_HARTS) \
		BOUNDARY_MC_HARTS=$(BOUNDARY_MC_HARTS) BOUNDARY_MC_PROFILE=2 all

buffer-boundary-stress:
	@case "$(BOUNDARY_MC_HARTS)" in 1|2|4) ;; *) \
		echo "BOUNDARY_MC_HARTS must be 1, 2, or 4"; exit 2;; esac
	$(MAKE) SUITE=buffer-boundary \
		BUILD_DIR=build/buffer-boundary-stress-v2-h$(BOUNDARY_MC_HARTS) \
		BOUNDARY_MC_HARTS=$(BOUNDARY_MC_HARTS) BOUNDARY_MC_PROFILE=3 all

test-buffer-mc-report:
	python3 -m unittest -v tests.test_buffer_mc_report

test-buffer-boundary-report:
	python3 -m unittest -v tests.test_buffer_boundary_report \
		tests.test_buffer_stress

HOST_CC ?= cc

.PHONY: test-mc-access-rearm-mini
test-mc-access-rearm-mini: build/mc-access-rearm-mini/rearm.elf

build/mc-access-rearm-mini/rearm.elf: tests/dirtygen_mc_access_rearm_mini.c \
		src/dirtygen_perf_mc_startup.S src/dirtygen_perf_mc_wp_epoch.c \
		src/dirtygen_perf_mc_epoch.c src/dirtygen_wp_epoch.c linker_perf_mc_wp.ld \
		include/dirtygen*epoch*.h include/dirtygen_perf_mc.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(CC) -Iinclude -Isrc -march=rv64ia_zicsr -mabi=lp64 -mcmodel=medany -Os \
		-mno-relax -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror \
		-ffunction-sections -fdata-sections -nostdlib -nostartfiles -static \
		-Wl,-T,linker_perf_mc_wp.ld,--gc-sections,--build-id=none \
		-DDIRTYGEN_PERF_MC_WP_EPOCH -DDIRTYGEN_PERF_WP_TIMING_V2 -DDIRTYGEN_PERF_WP_MEASUREMENT \
		-DDIRTYGEN_PERF_MC_ACCESS -DDIRTYGEN_PERF_WP_REARM_OPTIMIZED -DDIRTYGEN_MC_REARM_MINI \
		-DDIRTYGEN_PERF_MC_WORKLOAD=6 -DDIRTYGEN_PERF_MC_ACCESS_OPERATIONS=64 \
		src/dirtygen_perf_mc_startup.S $< src/dirtygen_wp_epoch.c -o $@

test-epoch-common: build/epoch-host-test/dirtygen_epoch_common_test
	$<

test-wp-epoch-common: build/wp-epoch-host-test/dirtygen_wp_epoch_common_test
	$<

test-wp-epoch-measurement: build/wp-epoch-host-test/dirtygen_wp_epoch_measurement_test
	ASAN_OPTIONS=detect_leaks=0 $<

test-wp-epoch-access: build/wp-epoch-host-test/dirtygen_wp_epoch_access_test
	ASAN_OPTIONS=detect_leaks=0 $<

test-wp-epoch-rearm-optimized: \
		build/wp-epoch-host-test/dirtygen_wp_rearm_legacy_test \
		build/wp-epoch-host-test/dirtygen_wp_rearm_optimized_test \
		build/wp-epoch-host-test/dirtygen_wp_rearm_mc_access_test
	ASAN_OPTIONS=detect_leaks=0 build/wp-epoch-host-test/dirtygen_wp_rearm_legacy_test
	ASAN_OPTIONS=detect_leaks=0 build/wp-epoch-host-test/dirtygen_wp_rearm_optimized_test
	ASAN_OPTIONS=detect_leaks=0 build/wp-epoch-host-test/dirtygen_wp_rearm_mc_access_test

test-wp-epoch-timing: build/wp-epoch-host-test/dirtygen_wp_timing_test
	$<

test-wp-epoch-tools:
	python3 -m unittest -v tests.test_analysis_inputs tests.test_audit_inputs tests.test_wp_epoch \
		tests.test_wp_single_oracle \
		tests.test_wp_epoch_timing \
		tests.test_wp_epoch_compare \
		tests.test_wp_mc_accounting \
		tests.test_mc_access_firmware \
		tests.test_mc_repeat_firmware \
		tests.test_mc_repeat_tools \
		tests.test_mc_access_tools \
		tests.test_mc_random \
		tests.test_wp_measurement \
		tests.test_wp_validation_overhead \
		tests.test_wp_rearm_optimized \
		tests.test_wp_rearm_optimization \
		tests.test_wp_epoch_regression_matrix

test-wp-epoch-comparison:
	python3 -m unittest -v tests.test_wp_epoch_compare

test-no-tracking-tools:
	python3 -m unittest -v tests.test_no_tracking

test-h1-random-tools:
	python3 -m unittest -v tests.test_h1_random_sequences \
		tests.test_h1_random_firmware_tools \
		tests.test_h1_random_gate \
		tests.test_h1_random_campaign \
		tests.test_h1_random_analysis \
		tests.test_h1_random_ptw_tlb

test-epoch-tools:
	python3 -m unittest -v tests.test_epoch_report

.PHONY: test-offline
test-offline:
	python3 -m unittest discover -s tests -t . -p 'test_*.py'
	python3 -m unittest tests.svadu.test_pmp_pte_fault tests.svadu.test_shared_pte_observer

build/epoch-host-test/dirtygen_epoch_common_test: \
		src/dirtygen_epoch.c tests/dirtygen_epoch_common_test.c \
		include/dirtygen_epoch.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		src/dirtygen_epoch.c tests/dirtygen_epoch_common_test.c -o $@

build/wp-epoch-host-test/dirtygen_wp_epoch_common_test: \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_epoch_common_test.c \
		include/dirtygen_wp_epoch.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_epoch_common_test.c -o $@

build/wp-epoch-host-test/dirtygen_wp_epoch_measurement_test: \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_epoch_measurement_test.c \
		include/dirtygen_wp_epoch.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		-fsanitize=address -fno-omit-frame-pointer \
		-DDIRTYGEN_PERF_WP_MEASUREMENT \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_epoch_measurement_test.c -o $@

build/wp-epoch-host-test/dirtygen_wp_epoch_access_test: \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_epoch_access_test.c \
		include/dirtygen_wp_epoch.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		-fsanitize=address -fno-omit-frame-pointer \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_epoch_access_test.c -o $@

build/wp-epoch-host-test/dirtygen_wp_rearm_legacy_test: \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_rearm_enumeration_test.c \
		include/dirtygen_wp_epoch.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		-fsanitize=address -fno-omit-frame-pointer \
		-DDIRTYGEN_WP_REARM_TEST_VISIT -DDIRTYGEN_PERF_WP_MEASUREMENT \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_rearm_enumeration_test.c -o $@

build/wp-epoch-host-test/dirtygen_wp_rearm_mc_access_test: REARM_TEST_FLAGS = -DDIRTYGEN_PERF_MC_ACCESS -fsanitize=undefined -fno-sanitize-recover=all
build/wp-epoch-host-test/dirtygen_wp_rearm_optimized_test \
build/wp-epoch-host-test/dirtygen_wp_rearm_mc_access_test: \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_rearm_enumeration_test.c \
		include/dirtygen_wp_epoch.h include/dirtygen_tracking_capacity.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		-fsanitize=address -fno-omit-frame-pointer \
		-DDIRTYGEN_WP_REARM_TEST_VISIT -DDIRTYGEN_PERF_WP_MEASUREMENT \
		-DDIRTYGEN_PERF_WP_REARM_OPTIMIZED $(REARM_TEST_FLAGS) \
		src/dirtygen_wp_epoch.c tests/dirtygen_wp_rearm_enumeration_test.c -o $@

build/wp-epoch-host-test/dirtygen_wp_timing_test: \
		src/dirtygen_wp_timing.c tests/dirtygen_wp_timing_test.c \
		include/dirtygen_wp_timing.h
	mkdir -p $(@D)
	$(HOST_CC) -std=c11 -Wall -Wextra -Werror -Iinclude \
		src/dirtygen_wp_timing.c tests/dirtygen_wp_timing_test.c -o $@

$(BUILD_DIR)/$(IMAGE_NAME).elf: $(OBJECTS) $(or $(LINKER_SCRIPT),linker.ld) | $(BUILD_DIR)
	$(CC) $(OBJECTS) $(LDFLAGS) -lgcc -o $@

$(BUILD_DIR)/$(IMAGE_NAME).bin: $(BUILD_DIR)/$(IMAGE_NAME).elf
	$(OBJCOPY) -O binary $< $@

$(BUILD_DIR)/$(IMAGE_NAME).asm: $(BUILD_DIR)/$(IMAGE_NAME).elf
	$(OBJDUMP) -S -d $< > $@

ifeq ($(SUITE),perf-mc-random)
$(OBJECTS): $(BUILD_DIR)/mc_random_input.h
$(BUILD_DIR)/mc_random_input.h: tools/inputs/mc_random.py tools/inputs/h1_random_sequences.py | $(BUILD_DIR)
	python3 -m tools.inputs.mc_random --workload $(PERF_MC_WORKLOAD) --harts $(PERF_MC_HARTS) \
		--pages $(RANDOM_PAGES) $(if $(filter-out none,$(RANDOM_WORKLOAD_SEED)),--seed $(RANDOM_WORKLOAD_SEED)) --output $@
endif

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

ifneq ($(strip $(PERF_ISOLATED_CONFIG)),)
$(BUILD_DIR)/dirtygen_perf_selection.o: src/dirtygen_perf_selection.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) \
		-DDIRTYGEN_PERF_ISOLATED_CONFIG=$(PERF_ISOLATED_CONFIG) \
		-MMD -MP -c $< -o $@
endif

ifneq ($(filter $(SUITE),perf-mc perf-mc-wp-no-tracking),)
$(BUILD_DIR)/dirtygen_perf_mc_selection.o: src/dirtygen_perf_mc_selection.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) \
		-DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) \
		-DDIRTYGEN_PERF_MC_WORKLOAD=$(PERF_MC_WORKLOAD_ID) \
		-DDIRTYGEN_PERF_MC_BASELINE=$(PERF_MC_BASELINE) \
		-MMD -MP -c $< -o $@
endif

ifeq ($(SUITE),perf-mc-prefilled)
$(BUILD_DIR)/dirtygen_perf_mc_prefilled_selection.o: src/dirtygen_perf_mc_prefilled_selection.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) \
		-DDIRTYGEN_PERF_MC_HARTS=$(PERF_MC_HARTS) \
		-DDIRTYGEN_PERF_MC_BASELINE=$(PERF_MC_BASELINE) \
		-MMD -MP -c $< -o $@
endif

$(BUILD_DIR)/%.o: src/%.S | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(ASFLAGS) -MMD -MP -c $< -o $@

ifneq ($(filter $(SUITE),perf-wp-random-epoch perf-wp-random-no-tracking),)
$(BUILD_DIR)/dirtygen_random_input.h: $(RANDOM_INPUT_DIR)/input.json $(RANDOM_SEQUENCE_BIN) tools/inputs/h1_random_input.py | $(BUILD_DIR)
	python3 tools/inputs/h1_random_input.py \
		--input-dir $(RANDOM_INPUT_DIR) --pattern $(RANDOM_PATTERN) \
		--seed $(RANDOM_WORKLOAD_SEED) --output $@

$(BUILD_DIR)/dirtygen_perf_random_selection.o: $(BUILD_DIR)/dirtygen_random_input.h
$(BUILD_DIR)/startup.o: $(RANDOM_SEQUENCE_BIN)
endif

$(BUILD_DIR):
	mkdir -p $@

report perf-report perf-mc-report:
	@test -n "$(PARSE_INPUTS)" -a -n "$(PARSE_ROOT)" || { echo "usage: make report PARSE_INPUTS=/path/to/plan.yaml PARSE_ROOT=/path/to/workspace"; exit 2; }
	python3 -m tools.reporting.parse --inputs "$(PARSE_INPUTS)" --root "$(PARSE_ROOT)"

test-report:
	python3 -m unittest -v tests/test_report.py

test-phase1-report:
	python3 -m unittest -v tests/test_fault_atomicity.py

test-phase6-report:
	python3 -m unittest -v tests/test_implicit_vs_pte.py

test-perf-report:
	python3 -m unittest -v tests/test_perf_report.py

test-perf-campaign:
	python3 -m unittest -v tests/test_perf_campaign.py

test-perf-compare:
	python3 -m unittest -v tests/test_perf_compare.py

test-perf-mc-report:
	python3 -m unittest -v tests/test_perf_mc_report.py

test-perf-mc-campaign:
	python3 -m unittest -v tests/test_perf_mc_campaign.py

test-perf-mc-compare:
	python3 -m unittest -v tests/test_perf_mc_compare.py

.PHONY: test-isa-consistency
test-isa-consistency:
	python3 -m unittest discover -s tests -p 'test_shdlt_isa.py'
	python3 -m unittest discover -s tests -p 'test_perf_mc*.py'

test-perf: test-perf-report test-perf-campaign test-perf-compare \
	           test-perf-mc-report test-perf-mc-campaign test-perf-mc-compare

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
