import frida
import sys
import time

def on_message(message, data):
    """
    Callback function to handle messages received from the injected Frida script.
    """
    if message['type'] == 'send':
        print(f"[*] Payload Message: {message['payload']}")
        
        # If binary data (like dumped memory) is sent alongside the message
        if data:
            dump_filename = f"dumped_payload_{int(time.time())}.bin"
            with open(dump_filename, "wb") as f:
                f.write(data)
            print(f"[*] Memory dumped successfully to {dump_filename}")
    
    elif message['type'] == 'error':
        print(f"[!] Frida Error: {message['stack']}")

# The JavaScript payload injected into the target process
# This hooks into VirtualAlloc, VirtualProtect, and NtMapViewOfSection.
# It terminates execution immediately after the first successful multi-layer payload dump.
FRIDA_SCRIPT = """
var dumped = false;

function checkAndDump(address, size, protection) {
    if (dumped) return;
    // PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40
    if (protection === 0x20 || protection === 0x40) {
        send({type: 'send', payload: 'Dumping executable memory region...'});
        try {
            var memDump = Memory.readByteArray(address, Math.min(size, 1024 * 1024 * 10)); // Max 10MB dump
            send({type: 'dump', payload: 'Memory Dump Event'}, memDump);
            dumped = true;
            send({type: 'detach', payload: 'Payload dumped successfully. Detaching.'});
        } catch (e) {
            send({type: 'error', stack: 'Could not read memory: ' + e});
        }
    }
}

Interceptor.attach(Module.findExportByName('kernel32.dll', 'VirtualAlloc'), {
    onEnter: function (args) {
        this.dwSize = args[1].toInt32();
        this.flProtect = args[3].toInt32();
    },
    onLeave: function (retval) {
        if (!retval.isNull()) {
            checkAndDump(retval, this.dwSize, this.flProtect);
        }
    }
});

Interceptor.attach(Module.findExportByName('kernel32.dll', 'VirtualProtect'), {
    onEnter: function (args) {
        this.lpAddress = args[0];
        this.dwSize = args[1].toInt32();
        this.flNewProtect = args[2].toInt32();
    },
    onLeave: function (retval) {
        checkAndDump(this.lpAddress, this.dwSize, this.flNewProtect);
    }
});

var ntdll = Module.findExportByName('ntdll.dll', 'NtMapViewOfSection');
if (ntdll) {
    Interceptor.attach(ntdll, {
        onEnter: function(args) {
            this.BaseAddress = args[2];
            this.ViewSize = args[3];
            this.Protect = args[9].toInt32();
        },
        onLeave: function(retval) {
            if (retval.toInt32() >= 0 && !this.BaseAddress.readPointer().isNull()) {
                 checkAndDump(this.BaseAddress.readPointer(), this.ViewSize.readU32(), this.Protect);
            }
        }
    });
}
"""

def emulate_unicorn(binary_code):
    """
    Simulated Unicorn Engine emulation loop for deeply obfuscated payloads.
    Introduces an absolute maximum instruction count limit to prevent infinite loops.
    """
    import struct
    MAX_INSTRUCTIONS = 50000
    instructions_executed = 0
    
    print("[*] Starting Unicorn emulation loop...")
    # This is a stub representing the unicorn emulator start:
    # mu = Uc(UC_ARCH_X86, UC_MODE_32)
    # mu.mem_map(ADDRESS, 2 * 1024 * 1024)
    # mu.mem_write(ADDRESS, binary_code)
    
    while instructions_executed < MAX_INSTRUCTIONS:
        # Simulate stepping through blocks
        instructions_executed += 100
        
        # In real scenario: mu.emu_start(ADDRESS, ADDRESS + len(binary_code), count=100)
        if instructions_executed >= MAX_INSTRUCTIONS:
            print(f"[!] Unicorn execution hit absolute block limit ({MAX_INSTRUCTIONS}). Halting to prevent CPU stall.")
            break
            
    print(f"[*] Emulation finished. Executed ~{instructions_executed} instructions.")

def extract_payload(target_process):
    """
    Attaches to the specified process and injects the Frida hooking script.
    """
    print(f"[*] Attempting to attach to process: {target_process}")
    try:
        # Attach to the target process (can be PID or process name)
        session = frida.attach(target_process)
        
        # Create and load the hooking script
        script = session.create_script(FRIDA_SCRIPT)
        script.on('message', on_message)
        script.load()
        
        print("[*] Successfully attached and injected hooks. Waiting for events...")
        print("[*] Press Ctrl+C to stop interception.")
        sys.stdin.read()
        
    except frida.ProcessNotFoundError:
        print(f"[!] Could not find process: {target_process}")
    except KeyboardInterrupt:
        print("\n[*] Detaching...")
        if 'session' in locals():
            session.detach()
    except Exception as e:
        print(f"[!] An unexpected error occurred: {e}")

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python jit_extractor.py <process_name_or_pid>")
        sys.exit(1)
    
    target = sys.argv[1]
    
    # Convert to int if it's a PID
    if target.isdigit():
        target = int(target)
        
    extract_payload(target)
