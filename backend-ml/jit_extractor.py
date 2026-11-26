#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════════
JIT PAYLOAD ANALYZER — Frida-Based JIT Extraction Engine
═══════════════════════════════════════════════════════════════════════════════

Module 2: The "Bomb Squad Chamber" — JIT Code Deobfuscation & Extraction

This script executes a suspicious binary inside a sandboxed environment and
uses Frida (dynamic instrumentation) + Unicorn Engine (CPU emulation) to:

  1. Attach to the spawned malware process
  2. Hook memory allocation APIs (VirtualAlloc, mmap, mprotect)
  3. Intercept dynamically generated executable code (+RWX pages)
  4. Monitor decryption/deobfuscation routines in real-time
  5. Dump the raw, unencrypted instructions from memory
  6. Optionally emulate extracted shellcode via Unicorn for safe analysis

The extracted "naked" code is saved for downstream classification by the
PyTorch neural network (classifier.py).

Usage:
    python jit_extractor.py --target /app/payloads/suspicious.exe --output /app/dumps/suspicious.dump

═══════════════════════════════════════════════════════════════════════════════
"""

import argparse
import hashlib
import json
import logging
import os
import struct
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import frida
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSI,
    UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9,
)
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

# ─────────────────────────────────────────────────────────────────────────────
# Configuration & Constants
# ─────────────────────────────────────────────────────────────────────────────

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s — %(message)s"
MAX_DUMP_SIZE = 10 * 1024 * 1024   # 10 MB max dump size
MAX_HOOKS = 500                     # Maximum hook events before termination
EMULATION_TIMEOUT = 30              # Seconds before killing emulation
ENTROPY_THRESHOLD = 7.0             # Shannon entropy threshold for encrypted data

logger = logging.getLogger("jit_extractor")


# ─────────────────────────────────────────────────────────────────────────────
# Data Models
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class MemoryRegion:
    """Represents a captured memory region from the target process."""
    address: int
    size: int
    protection: str        # e.g., "rwx", "r-x"
    data: bytes = field(repr=False)
    timestamp: float = 0.0
    api_call: str = ""     # Which API allocated this region
    entropy: float = 0.0   # Shannon entropy of the data
    sha256: str = ""

    def __post_init__(self):
        if self.data:
            self.sha256 = hashlib.sha256(self.data).hexdigest()
            self.entropy = self._calculate_entropy()

    def _calculate_entropy(self) -> float:
        """Calculate Shannon entropy of the memory region data."""
        if not self.data:
            return 0.0
        byte_counts = [0] * 256
        for byte in self.data:
            byte_counts[byte] += 1
        length = len(self.data)
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                probability = count / length
                entropy -= probability * (probability and __import__('math').log2(probability))
        return round(entropy, 4)


@dataclass
class ExtractionReport:
    """Complete report from a JIT extraction session."""
    target_file: str
    target_sha256: str
    pid: int = 0
    start_time: str = ""
    end_time: str = ""
    total_hooks: int = 0
    regions_captured: int = 0
    total_bytes_dumped: int = 0
    suspicious_apis: list = field(default_factory=list)
    memory_regions: list = field(default_factory=list)
    disassembly_preview: list = field(default_factory=list)
    errors: list = field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# Frida Instrumentation Script (JavaScript)
# ─────────────────────────────────────────────────────────────────────────────

# This JavaScript is injected into the target process by Frida.
# It hooks key Windows/Linux APIs to intercept dynamic code generation.
FRIDA_HOOK_SCRIPT = """
'use strict';

// ═══ Hook State ═══
const hooks = {
    allocations: [],
    apiCalls: [],
    hookCount: 0,
    maxHooks: """ + str(MAX_HOOKS) + """
};

// ═══ Windows API Hooks ═══

// Hook VirtualAlloc — primary API for dynamic code allocation
const virtualAlloc = Module.findExportByName('kernel32.dll', 'VirtualAlloc');
if (virtualAlloc) {
    Interceptor.attach(virtualAlloc, {
        onEnter(args) {
            this.lpAddress = args[0];
            this.dwSize = args[1].toInt32();
            this.flProtect = args[3].toInt32();
        },
        onLeave(retval) {
            if (retval.isNull()) return;
            if (hooks.hookCount >= hooks.maxHooks) return;
            hooks.hookCount++;

            const protection = this.flProtect;
            const isExecutable = (protection & 0x10) || (protection & 0x20) || 
                                 (protection & 0x40) || (protection & 0x80);

            if (isExecutable && this.dwSize > 0) {
                const regionInfo = {
                    api: 'VirtualAlloc',
                    address: retval.toString(),
                    size: this.dwSize,
                    protection: protection,
                    protectionStr: decodeProtection(protection),
                    timestamp: Date.now(),
                    hookIndex: hooks.hookCount
                };

                hooks.allocations.push(regionInfo);

                send({
                    type: 'allocation',
                    data: regionInfo
                });

                // Schedule a delayed memory dump to capture decrypted content
                setTimeout(() => {
                    try {
                        const data = Memory.readByteArray(retval, Math.min(this.dwSize, 4096));
                        if (data) {
                            send({ type: 'memory_dump', address: retval.toString(), size: this.dwSize }, data);
                        }
                    } catch (e) {
                        send({ type: 'error', message: 'Failed to read memory at ' + retval.toString() });
                    }
                }, 500);
            }
        }
    });
    send({ type: 'hook_installed', api: 'VirtualAlloc' });
}

// Hook VirtualProtect — detects when regions are made executable post-write
const virtualProtect = Module.findExportByName('kernel32.dll', 'VirtualProtect');
if (virtualProtect) {
    Interceptor.attach(virtualProtect, {
        onEnter(args) {
            this.lpAddress = args[0];
            this.dwSize = args[1].toInt32();
            this.flNewProtect = args[2].toInt32();
        },
        onLeave(retval) {
            if (retval.isNull()) return;
            if (hooks.hookCount >= hooks.maxHooks) return;
            hooks.hookCount++;

            const isRWX = (this.flNewProtect & 0x40) !== 0;  // PAGE_EXECUTE_READWRITE
            if (isRWX && this.dwSize > 0) {
                send({
                    type: 'protect_change',
                    data: {
                        api: 'VirtualProtect',
                        address: this.lpAddress.toString(),
                        size: this.dwSize,
                        newProtection: this.flNewProtect,
                        protectionStr: 'PAGE_EXECUTE_READWRITE',
                        timestamp: Date.now()
                    }
                });

                // Dump the newly executable memory
                setTimeout(() => {
                    try {
                        const data = Memory.readByteArray(this.lpAddress, Math.min(this.dwSize, 4096));
                        if (data) {
                            send({ type: 'memory_dump', address: this.lpAddress.toString(), size: this.dwSize }, data);
                        }
                    } catch (e) {}
                }, 200);
            }
        }
    });
    send({ type: 'hook_installed', api: 'VirtualProtect' });
}

// Hook CreateThread — catches shellcode execution via thread creation
const createThread = Module.findExportByName('kernel32.dll', 'CreateThread');
if (createThread) {
    Interceptor.attach(createThread, {
        onEnter(args) {
            this.startAddress = args[2];
            const startAddr = this.startAddress;

            send({
                type: 'thread_created',
                data: {
                    api: 'CreateThread',
                    startAddress: startAddr.toString(),
                    timestamp: Date.now()
                }
            });

            // Dump memory at the thread start address (likely shellcode)
            try {
                const data = Memory.readByteArray(startAddr, 4096);
                if (data) {
                    send({ type: 'memory_dump', address: startAddr.toString(), size: 4096, source: 'CreateThread' }, data);
                }
            } catch (e) {}
        }
    });
    send({ type: 'hook_installed', api: 'CreateThread' });
}

// ═══ Linux API Hooks (for ELF binaries) ═══

const mmap = Module.findExportByName(null, 'mmap');
if (mmap) {
    Interceptor.attach(mmap, {
        onEnter(args) {
            this.length = args[1].toInt32();
            this.prot = args[2].toInt32();
        },
        onLeave(retval) {
            if (hooks.hookCount >= hooks.maxHooks) return;
            hooks.hookCount++;

            const PROT_EXEC = 0x4;
            if ((this.prot & PROT_EXEC) && this.length > 0) {
                send({
                    type: 'allocation',
                    data: {
                        api: 'mmap',
                        address: retval.toString(),
                        size: this.length,
                        protection: this.prot,
                        protectionStr: decodePosixProt(this.prot),
                        timestamp: Date.now()
                    }
                });

                setTimeout(() => {
                    try {
                        const data = Memory.readByteArray(retval, Math.min(this.length, 4096));
                        if (data) {
                            send({ type: 'memory_dump', address: retval.toString(), size: this.length }, data);
                        }
                    } catch (e) {}
                }, 500);
            }
        }
    });
    send({ type: 'hook_installed', api: 'mmap' });
}

// ═══ Utility Functions ═══

function decodeProtection(prot) {
    const flags = [];
    if (prot & 0x01) flags.push('NOACCESS');
    if (prot & 0x02) flags.push('READONLY');
    if (prot & 0x04) flags.push('READWRITE');
    if (prot & 0x08) flags.push('WRITECOPY');
    if (prot & 0x10) flags.push('EXECUTE');
    if (prot & 0x20) flags.push('EXECUTE_READ');
    if (prot & 0x40) flags.push('EXECUTE_READWRITE');
    if (prot & 0x80) flags.push('EXECUTE_WRITECOPY');
    return flags.join('|') || 'UNKNOWN';
}

function decodePosixProt(prot) {
    const flags = [];
    if (prot & 0x1) flags.push('READ');
    if (prot & 0x2) flags.push('WRITE');
    if (prot & 0x4) flags.push('EXEC');
    return flags.join('|') || 'NONE';
}

send({ type: 'ready', message: 'Frida hooks installed. Monitoring for JIT code generation...' });
"""


# ─────────────────────────────────────────────────────────────────────────────
# Core Extraction Engine
# ─────────────────────────────────────────────────────────────────────────────

class JITExtractor:
    """
    Orchestrates the Frida-based dynamic analysis of a suspicious binary.
    
    Workflow:
      1. Spawn the target process in suspended state
      2. Inject Frida instrumentation hooks
      3. Resume execution and monitor for dynamic code generation
      4. Capture memory dumps of executable regions
      5. Optionally emulate extracted shellcode via Unicorn
      6. Disassemble and save the deobfuscated payload
    """

    def __init__(self, target_path: str, output_path: str, timeout: int = 60):
        self.target_path = Path(target_path).resolve()
        self.output_path = Path(output_path).resolve()
        self.timeout = timeout
        self.session: Optional[frida.core.Session] = None
        self.script: Optional[frida.core.Script] = None
        self.pid: int = 0
        self.captured_regions: list[MemoryRegion] = []
        self.api_events: list[dict] = []
        self.errors: list[str] = []
        self._hook_count = 0

        # Ensure output directory exists
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

    def extract(self) -> ExtractionReport:
        """
        Execute the full JIT extraction pipeline.
        Returns a complete ExtractionReport with all captured data.
        """
        report = ExtractionReport(
            target_file=str(self.target_path),
            target_sha256=self._hash_file(),
            start_time=datetime.now(timezone.utc).isoformat(),
        )

        try:
            logger.info("═" * 60)
            logger.info("  JIT EXTRACTOR — Starting Analysis")
            logger.info("═" * 60)
            logger.info(f"Target:  {self.target_path}")
            logger.info(f"SHA256:  {report.target_sha256}")
            logger.info(f"Output:  {self.output_path}")
            logger.info(f"Timeout: {self.timeout}s")

            # Step 1: Spawn the process in suspended state
            self._spawn_target()
            report.pid = self.pid

            # Step 2: Attach Frida and inject hooks
            self._attach_and_instrument()

            # Step 3: Resume execution and monitor
            self._monitor_execution()

            # Step 4: Process captured regions
            self._process_captures()

            # Step 5: Emulate suspicious shellcode via Unicorn
            self._emulate_shellcode()

            # Step 6: Disassemble the most interesting region
            disasm = self._disassemble_top_region()
            report.disassembly_preview = disasm

            # Step 7: Save the dump
            self._save_dump()

            logger.info(f"✅ Extraction complete: {len(self.captured_regions)} regions captured")

        except frida.ProcessNotFoundError:
            error = "Target process terminated before analysis could complete"
            logger.error(error)
            self.errors.append(error)
        except frida.ServerNotRunningError:
            error = "Frida server not running — ensure frida-server is active in the sandbox"
            logger.error(error)
            self.errors.append(error)
        except Exception as e:
            error = f"Extraction failed: {type(e).__name__}: {e}"
            logger.exception(error)
            self.errors.append(error)
        finally:
            self._cleanup()

        # Populate report
        report.end_time = datetime.now(timezone.utc).isoformat()
        report.total_hooks = self._hook_count
        report.regions_captured = len(self.captured_regions)
        report.total_bytes_dumped = sum(len(r.data) for r in self.captured_regions)
        report.suspicious_apis = list(set(r.api_call for r in self.captured_regions))
        report.memory_regions = [
            {
                "address": hex(r.address),
                "size": r.size,
                "protection": r.protection,
                "entropy": r.entropy,
                "sha256": r.sha256,
                "api_call": r.api_call,
            }
            for r in self.captured_regions
        ]
        report.errors = self.errors

        # Save report as JSON
        report_path = self.output_path.with_suffix(".report.json")
        with open(report_path, "w") as f:
            json.dump(asdict(report), f, indent=2, default=str)
        logger.info(f"Report saved to {report_path}")

        return report

    # ─── Step 1: Process Spawning ─────────────────────────────────────────

    def _spawn_target(self):
        """Spawn the target binary in suspended state using Frida."""
        logger.info("[SPAWN] Spawning target process (suspended)...")

        self.pid = frida.spawn(
            str(self.target_path),
            stdio="pipe",  # Capture stdout/stderr
        )

        logger.info(f"[SPAWN] ✅ Process spawned with PID {self.pid} (suspended)")

    # ─── Step 2: Frida Instrumentation ────────────────────────────────────

    def _attach_and_instrument(self):
        """Attach to the spawned process and inject monitoring hooks."""
        logger.info("[FRIDA] Attaching to process...")

        self.session = frida.attach(self.pid)
        self.session.on("detached", self._on_session_detached)

        logger.info("[FRIDA] Injecting instrumentation script...")
        self.script = self.session.create_script(FRIDA_HOOK_SCRIPT)
        self.script.on("message", self._on_frida_message)
        self.script.load()

        logger.info("[FRIDA] ✅ Hooks injected and active")

    # ─── Step 3: Execution Monitoring ─────────────────────────────────────

    def _monitor_execution(self):
        """Resume the process and monitor for dynamic code generation."""
        logger.info("[MONITOR] Resuming process execution...")
        frida.resume(self.pid)

        start = time.time()
        while time.time() - start < self.timeout:
            if self._hook_count >= MAX_HOOKS:
                logger.warning(f"[MONITOR] Hook limit ({MAX_HOOKS}) reached — stopping")
                break
            time.sleep(0.5)

        elapsed = time.time() - start
        logger.info(f"[MONITOR] Monitoring complete after {elapsed:.1f}s ({self._hook_count} hooks)")

    # ─── Step 4: Process Captured Data ────────────────────────────────────

    def _process_captures(self):
        """Filter and rank captured memory regions by suspiciousness."""
        if not self.captured_regions:
            logger.warning("[PROCESS] No memory regions captured")
            return

        # Sort by entropy (high entropy = likely encrypted/packed data)
        self.captured_regions.sort(key=lambda r: r.entropy, reverse=True)

        for i, region in enumerate(self.captured_regions):
            suspicious = "🔴 HIGH" if region.entropy > ENTROPY_THRESHOLD else "🟡 MEDIUM"
            logger.info(
                f"[REGION {i+1}] addr=0x{region.address:x} size={region.size} "
                f"prot={region.protection} entropy={region.entropy:.2f} {suspicious}"
            )

    # ─── Step 5: Unicorn Emulation ────────────────────────────────────────

    def _emulate_shellcode(self):
        """
        Use the Unicorn Engine to safely emulate extracted shellcode.
        This allows observing what the code would do without actually executing it.
        """
        if not self.captured_regions:
            return

        # Pick the highest-entropy executable region
        target = self.captured_regions[0]
        if target.entropy < 3.0 or len(target.data) < 16:
            logger.info("[UNICORN] No sufficiently interesting shellcode to emulate")
            return

        logger.info(f"[UNICORN] Emulating region at 0x{target.address:x} ({len(target.data)} bytes)")

        try:
            # Initialize x86-64 emulator
            emu = Uc(UC_ARCH_X86, UC_MODE_64)

            # Map memory for the shellcode
            base_address = 0x400000
            stack_address = 0x7FFF0000
            stack_size = 0x10000

            # Align size to page boundary
            code_size = ((len(target.data) + 0xFFF) // 0x1000) * 0x1000

            emu.mem_map(base_address, max(code_size, 0x1000), UC_PROT_ALL)
            emu.mem_map(stack_address, stack_size, UC_PROT_ALL)

            # Write shellcode to memory
            emu.mem_write(base_address, target.data)

            # Set up registers
            emu.reg_write(UC_X86_REG_RSP, stack_address + stack_size - 0x100)
            emu.reg_write(UC_X86_REG_RBP, stack_address + stack_size - 0x100)

            # Emulate with instruction limit
            instruction_count = 0
            max_instructions = 1000

            def hook_code(uc, address, size, user_data):
                nonlocal instruction_count
                instruction_count += 1
                if instruction_count >= max_instructions:
                    emu.emu_stop()

            emu.hook_add(
                __import__('unicorn').UC_HOOK_CODE,
                hook_code,
            )

            # Run emulation (with timeout)
            try:
                emu.emu_start(base_address, base_address + len(target.data), timeout=EMULATION_TIMEOUT * 1000000)
            except Exception as emu_err:
                logger.debug(f"[UNICORN] Emulation stopped: {emu_err}")

            # Read final register state
            rax = emu.reg_read(UC_X86_REG_RAX)
            rcx = emu.reg_read(UC_X86_REG_RCX)
            rdx = emu.reg_read(UC_X86_REG_RDX)
            rip = emu.reg_read(UC_X86_REG_RIP)

            logger.info(f"[UNICORN] Emulated {instruction_count} instructions")
            logger.info(f"[UNICORN] Final state: RAX=0x{rax:x} RCX=0x{rcx:x} RDX=0x{rdx:x} RIP=0x{rip:x}")

            # Read potentially modified memory (self-decrypting code)
            modified_code = bytes(emu.mem_read(base_address, len(target.data)))
            if modified_code != target.data:
                logger.info("[UNICORN] 🔑 Code was self-modifying! Capturing decrypted version...")
                self.captured_regions.insert(0, MemoryRegion(
                    address=base_address,
                    size=len(modified_code),
                    protection="rwx",
                    data=modified_code,
                    timestamp=time.time(),
                    api_call="unicorn_emulation",
                ))

        except Exception as e:
            logger.error(f"[UNICORN] Emulation failed: {e}")
            self.errors.append(f"Unicorn emulation error: {e}")

    # ─── Step 6: Disassembly ──────────────────────────────────────────────

    def _disassemble_top_region(self, max_instructions: int = 30) -> list[dict]:
        """Disassemble the most suspicious memory region using Capstone."""
        if not self.captured_regions:
            return []

        target = self.captured_regions[0]
        logger.info(f"[DISASM] Disassembling top region (0x{target.address:x}, {len(target.data)} bytes)")

        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True

        instructions = []
        for i, insn in enumerate(cs.disasm(target.data, target.address)):
            if i >= max_instructions:
                break
            instructions.append({
                "address": f"0x{insn.address:x}",
                "mnemonic": insn.mnemonic,
                "operands": insn.op_str,
                "bytes": insn.bytes.hex(),
            })
            logger.debug(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")

        logger.info(f"[DISASM] Disassembled {len(instructions)} instructions")
        return instructions

    # ─── Step 7: Save Dump ────────────────────────────────────────────────

    def _save_dump(self):
        """Save all captured memory regions to the output file."""
        if not self.captured_regions:
            logger.warning("[DUMP] No data to save")
            return

        # Concatenate all captured regions with metadata headers
        with open(self.output_path, "wb") as f:
            for i, region in enumerate(self.captured_regions):
                # Write a structured header for each region
                header = struct.pack(
                    "<4sIQQd",
                    b"JDMP",                # Magic bytes
                    i,                       # Region index
                    region.address,          # Base address
                    region.size,             # Region size
                    region.entropy,          # Entropy
                )
                f.write(header)
                f.write(region.data)

        total_size = os.path.getsize(self.output_path)
        logger.info(f"[DUMP] ✅ Saved {len(self.captured_regions)} regions ({total_size:,} bytes) to {self.output_path}")

    # ─── Frida Message Handler ────────────────────────────────────────────

    def _on_frida_message(self, message: dict, data: Optional[bytes]):
        """Handle incoming messages from the Frida instrumentation script."""
        if message["type"] == "send":
            payload = message["payload"]
            msg_type = payload.get("type", "unknown")

            if msg_type == "ready":
                logger.info(f"[FRIDA] {payload['message']}")

            elif msg_type == "hook_installed":
                logger.info(f"[FRIDA] ✅ Hook installed: {payload['api']}")

            elif msg_type == "allocation":
                info = payload["data"]
                self._hook_count += 1
                logger.warning(
                    f"[HOOK #{self._hook_count}] 🚨 {info['api']} → "
                    f"addr={info['address']} size={info['size']} "
                    f"prot={info.get('protectionStr', 'unknown')}"
                )
                self.api_events.append(info)

            elif msg_type == "protect_change":
                info = payload["data"]
                self._hook_count += 1
                logger.warning(
                    f"[HOOK #{self._hook_count}] 🔓 {info['api']} → "
                    f"addr={info['address']} → {info.get('protectionStr', 'RWX')}"
                )
                self.api_events.append(info)

            elif msg_type == "thread_created":
                info = payload["data"]
                self._hook_count += 1
                logger.critical(
                    f"[HOOK #{self._hook_count}] 🧵 CreateThread → "
                    f"start_addr={info['startAddress']} (POSSIBLE SHELLCODE EXEC)"
                )
                self.api_events.append(info)

            elif msg_type == "memory_dump":
                if data:
                    address = int(payload.get("address", "0"), 0)
                    size = payload.get("size", len(data))
                    source = payload.get("source", "hook")

                    region = MemoryRegion(
                        address=address,
                        size=size,
                        protection="rwx",
                        data=data,
                        timestamp=time.time(),
                        api_call=source,
                    )

                    if len(self.captured_regions) < 100:  # Cap total captures
                        self.captured_regions.append(region)
                        logger.info(
                            f"[CAPTURE] 💾 Memory dump: addr=0x{address:x} "
                            f"size={len(data)} entropy={region.entropy:.2f} "
                            f"sha256={region.sha256[:16]}..."
                        )

            elif msg_type == "error":
                logger.error(f"[FRIDA] {payload.get('message', 'Unknown error')}")
                self.errors.append(payload.get("message", ""))

        elif message["type"] == "error":
            desc = message.get("description", "Unknown Frida error")
            logger.error(f"[FRIDA ERROR] {desc}")
            self.errors.append(desc)

    def _on_session_detached(self, reason: str, crash):
        """Handle Frida session detachment."""
        logger.warning(f"[FRIDA] Session detached: {reason}")
        if crash:
            logger.error(f"[FRIDA] Crash report: {crash}")

    # ─── Utilities ────────────────────────────────────────────────────────

    def _hash_file(self) -> str:
        """Compute SHA-256 hash of the target file."""
        sha256 = hashlib.sha256()
        with open(self.target_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def _cleanup(self):
        """Clean up Frida session and terminate the target process."""
        try:
            if self.script:
                self.script.unload()
        except Exception:
            pass

        try:
            if self.session:
                self.session.detach()
        except Exception:
            pass

        try:
            if self.pid:
                frida.kill(self.pid)
                logger.info(f"[CLEANUP] Target process {self.pid} terminated")
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="JIT Payload Extractor — Frida-based dynamic code deobfuscation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --target suspicious.exe --output dumps/suspicious.dump
  %(prog)s --target payload.bin --output /app/dumps/payload.dump --timeout 120
        """,
    )
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Path to the suspicious binary to analyze",
    )
    parser.add_argument(
        "--output", "-o",
        required=True,
        help="Path to save the extracted memory dump",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Maximum monitoring time in seconds (default: 60)",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="Logging verbosity (default: INFO)",
    )

    args = parser.parse_args()

    # Configure logging
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format=LOG_FORMAT,
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(f"{args.output}.log", mode="w"),
        ],
    )

    # Validate target exists
    if not os.path.isfile(args.target):
        logger.error(f"Target file not found: {args.target}")
        sys.exit(1)

    # Run extraction
    extractor = JITExtractor(
        target_path=args.target,
        output_path=args.output,
        timeout=args.timeout,
    )

    report = extractor.extract()

    # Print summary
    print("\n" + "═" * 60)
    print("  EXTRACTION SUMMARY")
    print("═" * 60)
    print(f"  Target:           {report.target_file}")
    print(f"  SHA256:           {report.target_sha256[:32]}...")
    print(f"  PID:              {report.pid}")
    print(f"  Hooks Triggered:  {report.total_hooks}")
    print(f"  Regions Captured: {report.regions_captured}")
    print(f"  Total Bytes:      {report.total_bytes_dumped:,}")
    print(f"  Suspicious APIs:  {', '.join(report.suspicious_apis) or 'None'}")
    print(f"  Errors:           {len(report.errors)}")
    print("═" * 60)

    if report.disassembly_preview:
        print("\n  DISASSEMBLY PREVIEW (Top Region):")
        print("  " + "─" * 56)
        for insn in report.disassembly_preview[:15]:
            print(f"  {insn['address']}:  {insn['mnemonic']:<8s} {insn['operands']}")
        print("  " + "─" * 56)

    sys.exit(0 if not report.errors else 1)


if __name__ == "__main__":
    main()
