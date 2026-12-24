# Included by the Lightning project. Keep the two ABIs and the public packages separate.
TCSEC_DIR := usr/src/tc_module/tc_security
TCSEC_MAKEFILES := Makefile $(TCSEC_DIR)/tc_security.mk
TCSEC_BUILD := $(BUILD_DIR)/tc_security
TCSEC_PACKAGE := $(TCSEC_BUILD)/leon5
TCSEC_LIB := $(TCSEC_PACKAGE)/libtc_security.a
TCSEC_OBJ := $(TCSEC_BUILD)/leon5-obj
TCSEC_HOST := $(TCSEC_BUILD)/host
TCSEC_HOST_LIB := $(TCSEC_HOST)/libtc_security.a
TCSEC_HOST_OBJ := $(TCSEC_BUILD)/host-obj
TCSEC_HOST_CC ?= $(KIT_DIR)/mingw32_1150/bin/gcc
TCSEC_HOST_AR ?= $(KIT_DIR)/mingw32_1150/bin/ar

TCSEC_CORE := tc_security.o next_validation.o selftest.o sm4.o gcm.o kdf.o
TCSEC_FLAGS = -std=c11 $(OPT) -ffreestanding -fno-builtin -fno-inline -Wall -Wextra \
              -I$(TCSEC_DIR)/include -I$(TCSEC_DIR)/src -MMD -MP
TCSEC_TARGET_FLAGS = $(MCU) -Wa,-Aleon $(TCSEC_FLAGS)
TCSEC_DISABLED := $(TCSEC_DIR)/integration/next_disabled.c
MISSION_POLICY ?= $(TCSEC_DISABLED)
TCSEC_EXAMPLES := $(TCSEC_DIR)/examples
TCSEC_TEST_DIR := $(TCSEC_DIR)/tests
TCSEC_TEST_ENTRY := $(TCSEC_TEST_DIR)/tc_security_example_runner.c
TCSEC_TEST_SOURCES := $(addprefix $(TCSEC_TEST_DIR)/,tc_security_test_platform.c \
    tc_security_exception_cases.c tc_security_current_cases.c tc_security_rotation_cases.c \
    tc_security_storage_cases.c tc_security_test_store.c)
TCSEC_TEST_HEADER := $(TCSEC_TEST_DIR)/tc_security_example_tests.h
TCSEC_TEST_FIXTURES := $(TCSEC_TEST_DIR)/tc_security_test_fixtures.h
TCSEC_NORMAL_CASE := $(TCSEC_TEST_DIR)/tc_security_normal_case.c
TCSEC_COMMISSIONING_FIXTURES := $(TCSEC_TEST_DIR)/tc_security_test_commissioning.h
TCSEC_PRODUCTION_DEMO := $(TCSEC_EXAMPLES)/tc_security_demo.c
TCSEC_COMMISSIONING_DEMO := $(TCSEC_EXAMPLES)/tc_security_commissioning_demo.c
TCSEC_COMMISSIONING_CHECK := $(TCSEC_TEST_DIR)/tc_security_commissioning_demo_test.c
TCSEC_TEST_CPPFLAGS := -DTCSEC_ENABLE_TESTS

# The Lightning project lists the entry. Add test cases only to a debug board image.
TCSEC_BOARD_SCENARIO := production
ifeq ($(filter -UDEBUG,$(UDEFS)),)
ifneq ($(filter -DDEBUG -DDEBUG=%,$(DEFS)),)
TCSEC_BOARD_SCENARIO := test
endif
endif
ifeq ($(TCSEC_BOARD_SCENARIO),test)
C_SOURCES += $(TCSEC_TEST_ENTRY) $(TCSEC_TEST_SOURCES)
$(BUILD_DIR)/tc_security_example_runner.o $(BUILD_DIR)/tc_security_smoke.o: private CFLAGS += $(TCSEC_TEST_CPPFLAGS)
endif
# Lightning already lists the production runtime source.
C_SOURCES += $(TCSEC_COMMISSIONING_DEMO)
# Lightning adds the common VPATH before including this file.
vpath tc_security_%.c $(TCSEC_EXAMPLES) $(TCSEC_TEST_DIR)

# Rebuild the shared entry and startup call when a board build changes scenario.
TCSEC_SCENARIO_STAMP := $(BUILD_DIR)/tc-security-demo-mode.txt
ifneq ($(strip $(file <$(TCSEC_SCENARIO_STAMP))),$(TCSEC_BOARD_SCENARIO))
.PHONY: tcsec-demo-mode-changed
$(TCSEC_SCENARIO_STAMP): tcsec-demo-mode-changed
endif
$(TCSEC_SCENARIO_STAMP): | $(BUILD_DIR)
	@echo $(TCSEC_BOARD_SCENARIO)>$@
$(BUILD_DIR)/tc_security_example_runner.o $(BUILD_DIR)/tc_security_smoke.o $(BUILD_DIR)/SYSMain.o: $(TCSEC_SCENARIO_STAMP) $(TCSEC_MAKEFILES)

.PHONY: tc-security tc-security-smoke tc-security-host-smoke tc-security-smoke-elf clean-tc-security
tc-security: $(TCSEC_LIB) $(TCSEC_PACKAGE)/tc_security.h

# Order-only: build the package before any application compilation, including make -j.
$(OBJECTS): | $(TCSEC_LIB) $(TCSEC_PACKAGE)/tc_security.h
# Keep and check all four API symbols even before live TC dispatch is connected.
TCSEC_API := tcsec_init tcsec_reset tcsec_receive tcsec_get_runtime_status
TCSEC_LINK = $(foreach api,$(TCSEC_API),-Wl,--require-defined=$(api)) $(TCSEC_LIB)

$(TCSEC_BUILD): | $(BUILD_DIR)
$(TCSEC_PACKAGE) $(TCSEC_OBJ) $(TCSEC_HOST) $(TCSEC_HOST_OBJ): | $(TCSEC_BUILD)
$(TCSEC_BUILD) $(TCSEC_PACKAGE) $(TCSEC_OBJ) $(TCSEC_HOST) $(TCSEC_HOST_OBJ):
	cmd /C if not exist "$(subst /,\,$@)" mkdir "$(subst /,\,$@)"

$(TCSEC_PACKAGE)/tc_security.h: | $(TCSEC_PACKAGE)
$(TCSEC_HOST)/tc_security.h: | $(TCSEC_HOST)
$(TCSEC_PACKAGE)/tc_security.h $(TCSEC_HOST)/tc_security.h: $(TCSEC_DIR)/include/tc_security.h
	cmd /C copy /Y "$(subst /,\,$<)" "$(subst /,\,$@)" >nul

$(TCSEC_OBJ)/%.o: $(TCSEC_DIR)/src/%.c $(TCSEC_MAKEFILES) | $(TCSEC_OBJ)
	$(CC) $(TCSEC_TARGET_FLAGS) -c $< -o $@

$(TCSEC_HOST_OBJ)/%.o: $(TCSEC_DIR)/src/%.c $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_FLAGS) -c $< -o $@

# A switch to an older policy source must also invalidate the previous object.
TCSEC_POLICY_ID := $(COMPILE_MODE) $(MISSION_POLICY)
ifneq ($(strip $(file <$(TCSEC_OBJ)/policy.path)),$(TCSEC_POLICY_ID))
.PHONY: tcsec-policy-changed
$(TCSEC_OBJ)/policy.o $(TCSEC_LIB): tcsec-policy-changed
TCSEC_FORCE_POLICY := tcsec-policy-changed
else
-include $(TCSEC_OBJ)/policy.d
endif

$(TCSEC_OBJ)/policy.o: $(MISSION_POLICY) $(TCSEC_MAKEFILES) | $(TCSEC_OBJ)
	$(CC) $(TCSEC_TARGET_FLAGS) $(if $(filter fsrdebugupload,$(COMPILE_MODE)),-DTCSEC_INTEGRATION) -c $(MISSION_POLICY) -o $@
	@echo $(TCSEC_POLICY_ID)>$(TCSEC_OBJ)/policy.path

$(TCSEC_HOST_OBJ)/policy.o: $(TCSEC_DISABLED) $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_FLAGS) -DTCSEC_INTEGRATION -c $< -o $@

# Start fresh and omit member timestamps so identical inputs give a stable archive hash.
$(TCSEC_LIB): $(addprefix $(TCSEC_OBJ)/,$(TCSEC_CORE) policy.o) | $(TCSEC_PACKAGE)
	@if exist "$(subst /,\,$@)" del /Q "$(subst /,\,$@)"
	$(AR) rcsD $@ $(filter %.o,$^)

$(TCSEC_HOST_LIB): $(addprefix $(TCSEC_HOST_OBJ)/,$(TCSEC_CORE) policy.o) | $(TCSEC_HOST)
	@if exist "$(subst /,\,$@)" del /Q "$(subst /,\,$@)"
	$(TCSEC_HOST_AR) rcsD $@ $^

TCSEC_TEST := $(TCSEC_DIR)/tests/tc_security_smoke.c
TCSEC_VECTORS := $(TCSEC_DIR)/tests/tc_security_vectors.h
TCSEC_LIFECYCLE_VECTORS := $(TCSEC_DIR)/tests/tc_security_lifecycle_vectors.h
TCSEC_HOST_CASES := $(TCSEC_DIR)/tests/tc_security_host_cases.c
TCSEC_HOST_TEST_POLICY := $(TCSEC_HOST_OBJ)/test_next_policy.o
TCSEC_HOST_CHECK_FLAGS = -std=c11 $(OPT) -Wall -Wextra -Werror -I$(TCSEC_HOST)
TCSEC_IDE_ELF := $(BUILD_DIR)/$(TARGET).elf
$(TCSEC_IDE_ELF) $(TCSEC_IDE_ELF:.elf=.bin) $(TCSEC_IDE_ELF:.elf=.hex): $(TCSEC_FORCE_POLICY)

tc-security-smoke: tc-security-host-smoke tc-security-host-cases tc-security-smoke-elf
tc-security-host-smoke: $(TCSEC_HOST_OBJ)/tc_security_smoke.exe
	$<

$(TCSEC_HOST_OBJ)/tc_security_smoke.exe: $(TCSEC_TEST) $(TCSEC_VECTORS) $(TCSEC_HOST)/tc_security.h $(TCSEC_HOST_LIB) $(TCSEC_MAKEFILES)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) $(TCSEC_TEST_CPPFLAGS) $< $(TCSEC_HOST_LIB) -o $@

.PHONY: tc-security-demo tc-security-normal-cases tc-security-exception-cases tc-security-demo-sim \
    tc-security-production-demo tc-security-commissioning-demo tc-security-lifecycle-demo
TCSEC_PRODUCTION_OBJECTS := $(addprefix $(TCSEC_HOST_OBJ)/,tc_security_demo.o tc_security_commissioning_demo.o)
tc-security-production-demo: $(TCSEC_PRODUCTION_OBJECTS)

# Compile the production example without enabling tests or linking an NVM substitute.
$(TCSEC_HOST_OBJ)/tc_security_demo.o: $(TCSEC_PRODUCTION_DEMO) $(TCSEC_PRODUCTION_DEMO:.c=.h) $(TCSEC_HOST)/tc_security.h $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) -c $< -o $@

$(TCSEC_HOST_OBJ)/tc_security_commissioning_demo.o: $(TCSEC_COMMISSIONING_DEMO) $(TCSEC_COMMISSIONING_DEMO:.c=.h) $(TCSEC_PRODUCTION_DEMO:.c=.h) $(TCSEC_HOST)/tc_security.h $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) -c $< -o $@

tc-security-commissioning-demo: $(TCSEC_HOST_OBJ)/tc_security_commissioning_demo.exe
	$<

tc-security-normal-cases: $(TCSEC_HOST_OBJ)/tc_security_commissioning_demo.exe
	$< --normal

tc-security-lifecycle-demo: $(TCSEC_HOST_OBJ)/tc_security_commissioning_demo.exe
	$< --lifecycle

$(TCSEC_HOST_OBJ)/tc_security_normal_case.o: $(TCSEC_NORMAL_CASE) $(TCSEC_COMMISSIONING_FIXTURES) \
    $(TCSEC_TEST_FIXTURES) $(TCSEC_COMMISSIONING_DEMO:.c=.h) $(TCSEC_PRODUCTION_DEMO:.c=.h) \
    $(TCSEC_VECTORS) $(TCSEC_LIFECYCLE_VECTORS) $(TCSEC_HOST)/tc_security.h $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) -c $< -o $@

$(TCSEC_HOST_OBJ)/tc_security_commissioning_demo.exe: $(TCSEC_COMMISSIONING_CHECK) \
    $(TCSEC_PRODUCTION_OBJECTS) $(TCSEC_HOST_OBJ)/tc_security_normal_case.o \
    $(TCSEC_HOST_OBJ)/tc_security_test_store.o $(TCSEC_COMMISSIONING_FIXTURES) $(TCSEC_TEST_FIXTURES) \
    $(TCSEC_VECTORS) $(TCSEC_LIFECYCLE_VECTORS) $(TCSEC_HOST_TEST_POLICY) $(TCSEC_HOST_LIB)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) $(TCSEC_TEST_CPPFLAGS) $(filter %.c %.o %.a,$^) -o $@

tc-security-demo: tc-security-normal-cases tc-security-exception-cases $(TCSEC_HOST_OBJ)/tc_security_demo_next.exe
	$(TCSEC_HOST_OBJ)/tc_security_demo_next.exe

tc-security-exception-cases: $(TCSEC_HOST_OBJ)/tc_security_demo.exe tc-security-commissioning-demo
	$<

# Both test executables use the same cases and production adapter.
TCSEC_TEST_SCENARIO_OBJECTS := $(addprefix $(TCSEC_HOST_OBJ)/,$(notdir $(TCSEC_TEST_SOURCES:.c=.o)))
TCSEC_TEST_BODY_OBJECTS := $(TCSEC_TEST_SCENARIO_OBJECTS) $(TCSEC_HOST_OBJ)/tc_security_demo.o
TCSEC_TEST_ENTRIES := $(addprefix $(TCSEC_HOST_OBJ)/,tc_security_test_demo_entry.o tc_security_test_demo_next_entry.o)
$(TCSEC_HOST_OBJ)/tc_security_test_demo_next_entry.o: private TCSEC_DEMO_EXPECT := -DTCSEC_DEMO_EXPECT_PROMOTION
$(TCSEC_TEST_ENTRIES): $(TCSEC_TEST_ENTRY) $(TCSEC_TEST_HEADER) $(TCSEC_HOST)/tc_security.h $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) $(TCSEC_TEST_CPPFLAGS) $(TCSEC_DEMO_EXPECT) -c $< -o $@

$(TCSEC_TEST_SCENARIO_OBJECTS): $(TCSEC_HOST_OBJ)/%.o: $(TCSEC_TEST_DIR)/%.c $(TCSEC_TEST_HEADER) $(TCSEC_TEST_FIXTURES) $(TCSEC_PRODUCTION_DEMO:.c=.h) $(TCSEC_VECTORS) $(TCSEC_HOST)/tc_security.h $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) -c $< -o $@

$(TCSEC_HOST_OBJ)/tc_security_demo.exe: $(TCSEC_HOST_OBJ)/tc_security_test_demo_entry.o $(TCSEC_TEST_BODY_OBJECTS) $(TCSEC_HOST_LIB)
	$(TCSEC_HOST_CC) $^ -o $@

$(TCSEC_HOST_TEST_POLICY): $(TCSEC_DIR)/tests/tc_security_test_next_policy.c $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_FLAGS) -c $< -o $@

$(TCSEC_HOST_OBJ)/tc_security_demo_next.exe: $(TCSEC_HOST_OBJ)/tc_security_test_demo_next_entry.o $(TCSEC_TEST_BODY_OBJECTS) $(TCSEC_HOST_TEST_POLICY) $(TCSEC_HOST_LIB)
	$(TCSEC_HOST_CC) $^ -o $@

# Exercise rare returns in a separate executable. Never archive the test object.
.PHONY: tc-security-host-cases
tc-security-host-cases: $(TCSEC_HOST_OBJ)/tc_security_host_cases.exe
	$<

$(TCSEC_HOST_OBJ)/fault_core.o: $(TCSEC_DIR)/src/tc_security.c $(TCSEC_MAKEFILES) | $(TCSEC_HOST_OBJ)
	$(TCSEC_HOST_CC) $(TCSEC_FLAGS) -Dtcsec_crypto_self_test=test_self_test \
	    -Dtcsec_derive_ordinary_key=test_derive -c $< -o $@

$(TCSEC_HOST_OBJ)/tc_security_host_cases.exe: $(TCSEC_HOST_CASES) $(TCSEC_VECTORS) $(TCSEC_HOST)/tc_security.h \
    $(TCSEC_HOST_OBJ)/fault_core.o $(TCSEC_HOST_TEST_POLICY) $(TCSEC_HOST_LIB) $(TCSEC_MAKEFILES)
	$(TCSEC_HOST_CC) $(TCSEC_HOST_CHECK_FLAGS) -I$(TCSEC_DIR)/src -I$(TCSEC_DIR)/include \
	    $< $(TCSEC_HOST_OBJ)/fault_core.o $(TCSEC_HOST_TEST_POLICY) $(TCSEC_HOST_LIB) -o $@

# Check the exact image downloaded by Lightning.
tc-security-smoke-elf: $(TCSEC_IDE_ELF)
	@$(subst /,\,$(NM)) $< | findstr /C:" T tc_security_smoke" >nul || (echo Missing tc_security_smoke. Rebuild with -DDEBUG. & exit /b 1)
	$(SZ) $<

.PHONY: tc-security-sim
TCSEC_SIM_PYTHON := $(subst \,/,$(LOCALAPPDATA))/$(NAME)/tc-security-sim/Scripts/python.exe
TCSEC_PYTHON ?= $(if $(wildcard $(TCSEC_SIM_PYTHON)),"$(TCSEC_SIM_PYTHON)",py -3)
tc-security-sim: $(TCSEC_IDE_ELF)
	$(TCSEC_PYTHON) $(TCSEC_DIR)/tests/run_sparc_smoke.py $<

tc-security-demo-sim: $(TCSEC_IDE_ELF)
	$(TCSEC_PYTHON) $(TCSEC_DIR)/tests/run_sparc_smoke.py $< --demo

TCSEC_GENERATED = $(wildcard $(TCSEC_LIB) $(TCSEC_HOST_LIB) $(TCSEC_PACKAGE)/tc_security.h \
    $(TCSEC_HOST)/tc_security.h $(TCSEC_OBJ)/policy.path $(TCSEC_HOST_OBJ)/tc_security_smoke.exe \
    $(TCSEC_SCENARIO_STAMP) $(TCSEC_HOST_OBJ)/tc_security_commissioning_demo.exe \
    $(TCSEC_HOST_OBJ)/tc_security_host_cases.exe $(TCSEC_HOST_OBJ)/tc_security_demo.exe \
    $(TCSEC_HOST_OBJ)/tc_security_demo_next.exe \
    $(TCSEC_OBJ)/*.o $(TCSEC_OBJ)/*.d $(TCSEC_HOST_OBJ)/*.o $(TCSEC_HOST_OBJ)/*.d)
clean-tc-security:
	$(if $(TCSEC_GENERATED),del /Q $(subst /,\,$(TCSEC_GENERATED)))

-include $(filter-out $(TCSEC_OBJ)/policy.d,$(wildcard $(TCSEC_OBJ)/*.d $(TCSEC_HOST_OBJ)/*.d))
