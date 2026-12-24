"""Run one linked SPARC example. No board, OS startup or UART emulation."""
import argparse
from functools import lru_cache

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_SPARC, UC_MODE_SPARC32, UC_MODE_BIG_ENDIAN, UC_HOOK_BLOCK
from unicorn.sparc_const import (
    UC_CPU_SPARC32_LEON3, UC_SPARC_REG_I0, UC_SPARC_REG_I7, UC_SPARC_REG_L0,
    UC_SPARC_REG_L7, UC_SPARC_REG_O0, UC_SPARC_REG_O1, UC_SPARC_REG_O2,
    UC_SPARC_REG_O7, UC_SPARC_REG_SP,
)


def simulate(path, demo=False):
    cpu = Uc(UC_ARCH_SPARC, UC_MODE_SPARC32 | UC_MODE_BIG_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_SPARC32_LEON3)
    # LINKARAM_V8: load data at its runtime address, with zero-initialized BSS.
    cpu.mem_map(0x83800000, 0x400000)
    cpu.mem_map(0, 0x200000)
    cpu.reg_write(UC_SPARC_REG_SP, 0x1ff000)
    with open(path, "rb") as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or elf.little_endian or elf["e_machine"] != "EM_SPARC":
            raise SystemExit("Expected a big-endian SPARC32 ELF")
        symbols = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_LOAD":
                cpu.mem_write(segment["p_vaddr"], segment.data())

    entry = "tc_security_demo" if demo else "tc_security_smoke"
    if entry not in symbols:
        raise SystemExit(f"Missing {entry}. Rebuild the project with -DDEBUG.")

    # Stub print2 in simulated RAM only (retl; nop), so progress calls return.
    cpu.mem_write(symbols["print2"], bytes.fromhex("81c3e008 01000000"))
    return_address = 0x1ff800
    cpu.reg_write(UC_SPARC_REG_O7, return_address - 8)

    # Without SpaceOS trap handlers, nested SAVE instructions can wrap the
    # hardware register windows. Preserve each caller's locals and inputs by
    # stack address. Outputs (including the return value) belong to the CPU.
    regs = (*range(UC_SPARC_REG_L0, UC_SPARC_REG_L7 + 1),
            *range(UC_SPARC_REG_I0, UC_SPARC_REG_I7 + 1))
    windows = {}

    @lru_cache(maxsize=None)
    def saves_window(address, size):
        code = cpu.mem_read(address, size)
        # BCC function prologue: save %sp, simm13, %sp
        return any(code[i:i+2] == b"\x9d\xe3" for i in range(0, size, 4))

    messages = []

    def read_string(reg):
        return bytes(cpu.mem_read(cpu.reg_read(reg), 128)).split(b"\0", 1)[0]

    def on_block(machine, address, size, _):
        if address == symbols["print2"]:
            msg = read_string(UC_SPARC_REG_O0).strip()
            if b"%s" in msg:
                msg = msg.replace(b"%s", read_string(UC_SPARC_REG_O1), 1)
                if b"%d" in msg:
                    msg %= machine.reg_read(UC_SPARC_REG_O2)
            elif b"%d" in msg:
                msg %= machine.reg_read(UC_SPARC_REG_O1)
            messages.append(msg)
            print(msg.decode("ascii"))
        sp = machine.reg_read(UC_SPARC_REG_SP)
        if sp in windows:
            for reg, value in zip(regs, windows.pop(sp)):
                machine.reg_write(reg, value)
        if saves_window(address, size):
            windows[sp] = [machine.reg_read(reg) for reg in regs]

    cpu.hook_add(UC_HOOK_BLOCK, on_block)
    cpu.emu_start(symbols[entry], return_address, timeout=60_000_000)
    if demo:
        rc = cpu.reg_read(UC_SPARC_REG_O0)
        expected = [
            b"TC_SECURITY_DEMO Not commissioned PASS",
            b"TC_SECURITY_DEMO Test snapshot load PASS",
            b"TC_SECURITY_DEMO Cold restart replay blocked PASS",
            b"TC_SECURITY_DEMO Current PASS",
            b"TC_SECURITY_DEMO Business rejection PASS",
            b"TC_SECURITY_DEMO Recovery PASS",
            b"TC_SECURITY_DEMO Next PASS (policy rejected)",
            b"TC_SECURITY_DEMO Storage recovery PASS (write failed)",
            b"TC_SECURITY_DEMO Storage recovery PASS (confirmation lost)",
            b"TC_SECURITY_DEMO PASS",
        ]
        if rc or messages != expected:
            raise SystemExit(f"TC_SECURITY_DEMO FAIL (SPARC ELF) result={rc}, print2={messages!r}")
        print("TC_SECURITY_DEMO PASS (SPARC ELF)")
        return
    result = int.from_bytes(cpu.mem_read(symbols["tcsec_smoke_result"], 4), "big", signed=True)
    stages = [b"[TCSEC] %d/8 " % n for n in range(1, 9)]
    if (result != 0 or len(messages) != len(stages) + 2 or messages[0] != b"[TCSEC] START"
            or not all(msg.startswith(prefix) for msg, prefix in zip(messages[1:-1], stages))
            or messages[-1] != b"TC_SECURITY_SMOKE PASS"):
        raise SystemExit(f"TC_SECURITY_SMOKE FAIL (SPARC ELF) result={result}, print2={messages!r}")
    print("TC_SECURITY_SMOKE PASS (SPARC ELF)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    simulate(args.elf, args.demo)
