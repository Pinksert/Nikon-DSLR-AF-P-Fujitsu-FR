import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.io.*;

public class DumpRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long start = Long.decode(a[0]);
        long end = a.length > 1 ? Long.decode(a[1]) : start + 0x200;
        String out = a.length > 2 ? a[2] : "D:/gh/out/range.txt";
        Address s = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(start);
        Address e = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(end);
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        Listing lst = currentProgram.getListing();
        AddressSet set = new AddressSet(s, e);
        InstructionIterator it = lst.getInstructions(set, true);
        FunctionManager fm = currentProgram.getFunctionManager();
        while (it.hasNext()) {
            Instruction ins = it.next();
            Address ia = ins.getAddress();
            Function f = fm.getFunctionContaining(ia);
            String fl = (f != null && f.getEntryPoint().equals(ia)) ? "  ; FUNC " + f.getName() : "";
            pw.printf("%08x  %-24s %s%s%n", ia.getOffset(), ins.toString(), "", fl);
        }
        pw.close();
        println("DumpRange -> " + out);
    }
}
