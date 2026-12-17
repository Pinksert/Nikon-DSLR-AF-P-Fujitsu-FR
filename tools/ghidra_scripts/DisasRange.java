import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.io.*;

public class DisasRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long start = Long.decode(a[0]);
        long end = Long.decode(a[1]);
        String out = a.length > 2 ? a[2] : "D:/gh/out/disas.txt";
        Address s = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(start);
        Address e = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(end);
        AddressSet set = new AddressSet(s, e);
        DisassembleCommand cmd = new DisassembleCommand(set, null, true);
        cmd.applyTo(currentProgram, monitor);
        Listing lst = currentProgram.getListing();
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        InstructionIterator it = lst.getInstructions(new AddressSet(s, e), true);
        int n = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            Address ia = ins.getAddress();
            pw.printf("%08x  %-26s len=%d%n", ia.getOffset(), ins.toString(), ins.getLength());
            n++;
        }
        pw.close();
        println("DisasRange: " + n + " insns -> " + out);
    }
}
