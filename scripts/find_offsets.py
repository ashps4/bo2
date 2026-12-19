# @category Analysis
from ghidra.program.model.symbol import SourceType

program = getCurrentProgram()
listing = program.getListing()
ref_mgr = program.getReferenceManager()
base_addr = program.getImageBase().getOffset()

print("=== GHIDRA AUTO-RE REPORT ===")
print("Binary: " + program.getName())
print("Image Base: 0x{:X}".format(base_addr))

target_strings = [
    "setclientdvar",
    "EXE_SERVERCOMMANDOVERFLOW",
    "SV_GameSendServerCommand",
    "v %s \"%s\"",
    "cg_fov"
]

data_iter = listing.getDefinedData(True)
while data_iter.hasNext():
    data = data_iter.next()
    val = str(data.getValue())
    for target in target_strings:
        if target.lower() in val.lower():
            addr = data.getAddress()
            print("\n[STRING FOUND] '{}' @ 0x{:X}".format(val, addr.getOffset()))
            refs = ref_mgr.getReferencesTo(addr)
            for ref in refs:
                from_addr = ref.getFromAddress()
                func = getFunctionContaining(from_addr)
                if func is not None:
                    func_entry = func.getEntryPoint().getOffset()
                    rel_offset = func_entry - base_addr
                    print("  -> XREF at 0x{:X} inside Function '{}' (Entry: 0x{:X} | Relative Offset: 0x{:X})".format(
                        from_addr.getOffset(), func.getName(), func_entry, rel_offset
                    ))
